package api

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"

	"github.com/neurorune/kaneo/internal/auth"
	"github.com/neurorune/kaneo/internal/config"
	"github.com/neurorune/kaneo/internal/dbx"
	"github.com/neurorune/kaneo/internal/httpx"
	"github.com/neurorune/kaneo/internal/store"
)

// Server wires the HTTP API to PostgreSQL and local storage.
type Server struct {
	Cfg   *config.Config
	DB    *store.DB
	Pool  *dbx.Pool
	Auth  *auth.Service
	Store *auth.Store
	Hub   *Hub
	Web   http.Handler
}

func New(cfg *config.Config, db *store.DB, web http.Handler) *Server {
	svc := &auth.Service{Secret: cfg.AuthSecret, Secure: strings.HasPrefix(cfg.APIURL, "https://")}
	return &Server{
		Cfg:   cfg,
		DB:    db,
		Pool:  db.Pool,
		Auth:  svc,
		Store: auth.NewStore(db.Pool),
		Hub:   NewHub(),
		Web:   web,
	}
}

// identity is the authenticated caller. API keys resolve to their owning user.
type identity struct {
	User       *auth.User
	Session    *auth.Session
	APIKeyID   string
	APIKeyPerm map[string][]string
}

type ctxKey string

const identityKey ctxKey = "identity"

func userFrom(ctx context.Context) *auth.User {
	if v, ok := ctx.Value(identityKey).(identity); ok {
		return v.User
	}
	return nil
}

func identityFrom(ctx context.Context) identity {
	if v, ok := ctx.Value(identityKey).(identity); ok {
		return v
	}
	return identity{}
}

func (s *Server) Router() http.Handler {
	r := chi.NewRouter()
	r.Use(middleware.RealIP)
	r.Use(middleware.Recoverer)
	r.Use(s.cors)
	r.Use(middleware.Timeout(60 * time.Second))

	r.Get("/api/health", func(w http.ResponseWriter, r *http.Request) {
		httpx.WriteJSON(w, 200, map[string]any{"status": "ok"})
	})

	// Public endpoints first (no session required).
	r.Get("/api/config", s.handleConfig)
	r.Get("/api/instance/status", s.handleInstanceStatus)
	r.Get("/api/invitation/{id}", s.handleInvitationDetails)
	r.Get("/api/invitation/public/{id}", s.handleInvitationDetails)
	r.Get("/api/public-project/{id}", s.handlePublicProject)
	r.Get("/api/public-project/{id}/description", s.handlePublicProjectDescription)
	r.Get("/api/public-project/{id}/task/{taskId}", s.handlePublicTask)
	r.Get("/api/public-project/{id}/task/{taskId}/description", s.handlePublicTaskDescription)
	r.Get("/api/calendar-feed/{token}/calendar.ics", s.handleCalendarICS)
	r.Put("/api/upload/*", s.handleUpload)
	r.Get("/api/upload/*", s.handleObjectGet)
	r.With(s.loadIdentity).Get("/api/asset/{id}", s.handleAsset)
	// Avatars are public and immutable: the id changes when the image does.
	r.Get("/api/user/avatar/{id}", s.handleUserAvatarByID)
	// Server-to-server and OAuth metadata endpoints authenticate themselves.
	r.Post("/api/tangled-integration/webhook/{integrationId}", s.handleTangledWebhook)
	r.Get("/api/mcp/authorize", s.handleIntegrationMutation)
	r.Get("/api/mcp/authorize/request/{requestId}", s.handleMcpAuthorizationRequest)
	r.Post("/api/mcp/register", s.handleMcpRegister)

	// Auth endpoints share the identity loader so get-session and the
	// authenticated better-auth routes see the caller.
	r.Route("/api/auth", func(r chi.Router) {
		r.Use(s.loadIdentity)
		s.authRoutes(r)
	})

	// Everything else requires a user.
	r.Group(func(r chi.Router) {
		r.Use(s.loadIdentity)
		r.Use(s.requireIdentity)

		r.Get("/api/invitation/pending", s.handlePendingInvitations)
		r.Get("/api/billing/{workspaceId}", s.handleWorkspaceBilling)
		r.Post("/api/billing/{workspaceId}/checkout", s.handleBillingUnavailable)
		r.Post("/api/billing/{workspaceId}/portal", s.handleBillingUnavailable)
		r.Get("/api/workspace", s.handleListWorkspaces)
		r.Route("/api/workspace/{workspaceId}", func(r chi.Router) {
			r.Get("/", s.handleGetWorkspace)
			r.Get("/capabilities", s.handleCapabilities)
			r.Get("/members", s.handleWorkspaceMembers)
			r.Get("/project-access", s.handleWorkspaceProjectAccess)
			r.Get("/project-access/me", s.handleMyProjectAccess)
			r.Put("/members/{userId}/project-access", s.handleUpdateMemberProjectAccess)
		})

		r.Route("/api/project", func(r chi.Router) {
			r.Get("/", s.handleListProjects)
			r.Post("/", s.handleCreateProject)
			r.Put("/reorder", s.handleReorderProjects)
			r.Route("/{projectId}", func(r chi.Router) {
				r.Get("/", s.handleGetProject)
				r.Put("/", s.handleUpdateProject)
				r.Delete("/", s.handleDeleteProject)
				r.Put("/move", s.handleMoveProject)
				r.Put("/archive", s.handleArchiveProject)
				r.Put("/unarchive", s.handleUnarchiveProject)
				r.Get("/background", s.handleProjectBackground)
				r.Put("/background-upload", s.handleBackgroundUpload)
				r.Post("/background-upload/finalize", s.handleBackgroundFinalize)
				r.Delete("/background", s.handleRemoveBackground)
			})
		})

		r.Route("/api/column", func(r chi.Router) {
			r.Get("/{projectId}", s.handleListColumns)
			r.Post("/{projectId}", s.handleCreateColumn)
			r.Put("/reorder/{projectId}", s.handleReorderColumns)
			r.Put("/{id}", s.handleUpdateColumn)
			r.Delete("/{id}", s.handleDeleteColumn)
		})

		r.Route("/api/task", func(r chi.Router) {
			r.Get("/tasks/{projectId}", s.handleListTasks)
			r.Get("/assigned", s.handleAssignedTasks)
			r.Get("/by-ticket-id/{ticketId}", s.handleTaskByTicketID)
			r.Get("/export/{projectId}", s.handleExportTasks)
			r.Post("/reorder", s.handleReorderTasks)
			r.Put("/reorder", s.handleReorderTasks)
			r.Patch("/bulk", s.handleBulkUpdate)
			// POST creates a task in {id} while GET/PUT/DELETE operate on the
			// task with that id; the upstream API uses one parameter segment
			// for both and distinguishes them by method.
			r.Route("/{id}", func(r chi.Router) {
				r.Post("/", s.handleCreateTask)
				r.Get("/", s.handleGetTask)
				r.Put("/", s.handleUpdateTask)
				r.Patch("/", s.handleUpdateTask)
				r.Delete("/", s.handleDeleteTask)
				r.Get("/description", s.handleTaskDescription)
				r.Put("/status", s.handleUpdateStatus)
				r.Put("/priority", s.handleUpdatePriority)
				r.Put("/assignee", s.handleUpdateAssignee)
				r.Put("/due-date", s.handleUpdateDueDate)
				r.Put("/title", s.handleUpdateTitle)
				r.Put("/description", s.handleUpdateDescription)
				r.Put("/recurrence", s.handleUpdateRecurrence)
				r.Post("/duplicate", s.handleDuplicateTask)
				r.Put("/move", s.handleMoveTask)
			})
			// Field updates use the spec's /task/<field>/{id} shape.
			r.Put("/status/{id}", s.handleUpdateStatus)
			r.Put("/priority/{id}", s.handleUpdatePriority)
			r.Put("/assignee/{id}", s.handleUpdateAssignee)
			r.Put("/due-date/{id}", s.handleUpdateDueDate)
			r.Put("/title/{id}", s.handleUpdateTitle)
			r.Put("/description/{id}", s.handleUpdateDescription)
			r.Put("/recurrence/{id}", s.handleUpdateRecurrence)
			r.Post("/duplicate/{id}", s.handleDuplicateTask)
			r.Put("/move/{id}", s.handleMoveTask)
			r.Put("/image-upload/{id}", s.handleImageUpload)
			r.Post("/image-upload/{id}/finalize", s.handleImageFinalize)
			r.Post("/draft-upload/{projectId}", s.handleDraftUpload)
			r.Post("/draft-upload/{projectId}/finalize", s.handleDraftFinalize)
			r.Post("/import/{projectId}", s.handleImportTasks)
			r.Get("/description-matches/{projectId}", s.handleDescriptionMatches)
			r.Get("/description-pages/{taskId}", s.handleDescriptionPages)
		})

		r.Route("/api/label", func(r chi.Router) {
			r.Post("/", s.handleCreateLabel)
			r.Get("/workspace/{workspaceId}", s.handleWorkspaceLabels)
			r.Get("/task/{taskId}", s.handleTaskLabels)
			r.Get("/{id}", s.handleGetLabel)
			r.Put("/{id}", s.handleUpdateLabel)
			r.Delete("/{id}", s.handleDeleteLabel)
			r.Put("/{id}/task", s.handleAssignLabel)
			r.Delete("/{id}/task", s.handleUnassignLabel)
		})

		r.Get("/api/activity/{taskId}", s.handleListActivity)
		r.Get("/api/activity/workspace/{workspaceId}", s.handleWorkspaceActivity)
		r.Post("/api/activity/comment", s.handleCreateComment)
		r.Put("/api/activity/comment", s.handleUpdateComment)
		r.Put("/api/activity/comment/{id}", s.handleUpdateComment)
		r.Delete("/api/activity/comment", s.handleDeleteComment)
		r.Delete("/api/activity/comment/{id}", s.handleDeleteComment)
		r.Post("/api/activity/create", s.handleCreateActivity)

		r.Get("/api/comment/{taskId}", s.handleListComments)
		r.Post("/api/comment/{taskId}", s.handleCreateComment)
		r.Put("/api/comment/{id}", s.handleUpdateComment)
		r.Delete("/api/comment/{id}", s.handleDeleteComment)

		r.Route("/api/notification", func(r chi.Router) {
			r.Get("/", s.handleListNotifications)
			r.Post("/", s.handleCreateNotification)
			r.Delete("/clear-all", s.handleClearAllNotifications)
			r.Delete("/clear-read", s.handleClearReadNotifications)
			r.Patch("/read-all", s.handleReadAllNotifications)
			r.Patch("/{id}/read", s.handleReadNotification)
			r.Patch("/{id}/unread", s.handleUnreadNotification)
			r.Delete("/{id}", s.handleDeleteNotification)
		})

		r.Get("/api/notification-preferences", s.handleGetNotificationPreferences)
		r.Put("/api/notification-preferences", s.handleUpdateNotificationPreferences)
		r.Put("/api/notification-preferences/workspaces/{workspaceId}", s.handleUpdateWorkspaceNotificationPreferences)
		r.Delete("/api/notification-preferences/workspaces/{workspaceId}", s.handleDeleteWorkspaceNotificationPreferences)

		r.Route("/api/time-entry", func(r chi.Router) {
			r.Post("/", s.handleCreateTimeEntry)
			r.Get("/task/{taskId}", s.handleListTimeEntries)
			r.Get("/{id}", s.handleGetTimeEntry)
			r.Put("/{id}", s.handleUpdateTimeEntry)
			r.Delete("/{id}", s.handleDeleteTimeEntry)
		})

		r.Route("/api/custom-field", func(r chi.Router) {
			r.Post("/", s.handleCreateCustomField)
			r.Get("/project/{projectId}", s.handleListCustomFields)
			r.Get("/project/{projectId}/values", s.handleProjectCustomFieldValues)
			r.Get("/project/{projectId}/filter-values", s.handleCustomFieldFilterValues)
			r.Put("/reorder/{projectId}", s.handleReorderCustomFields)
			r.Put("/value", s.handleSetCustomFieldValue)
			r.Get("/task/{taskId}", s.handleTaskCustomFieldValues)
			r.Put("/{id}", s.handleUpdateCustomField)
			r.Delete("/{id}", s.handleDeleteCustomField)
		})

		r.Route("/api/task-relation", func(r chi.Router) {
			r.Post("/", s.handleCreateRelation)
			r.Get("/project/{projectId}", s.handleProjectRelations)
			r.Get("/{taskId}", s.handleTaskRelations)
			r.Delete("/{id}", s.handleDeleteRelation)
		})

		r.Route("/api/external-link", func(r chi.Router) {
			r.Get("/task/{taskId}", s.handleListExternalLinks)
			r.Post("/task/{taskId}", s.handleCreateExternalLink)
			r.Patch("/task/{taskId}/{id}", s.handleUpdateExternalLink)
			r.Delete("/task/{taskId}/{id}", s.handleDeleteExternalLink)
		})

		r.Get("/api/search", s.handleSearch)
		r.Get("/api/oauth/id-token", s.handleOAuthIDToken)
		r.Get("/api/user/me", s.handleMe)
		r.Put("/api/user/avatar", s.handleUploadAvatar)
		r.Delete("/api/user/avatar", s.handleDeleteAvatar)
		r.Get("/api/user/sessions", s.handleListSessions)
		r.Delete("/api/user/sessions/{sessionId}", s.handleRevokeSession)

		r.Route("/api/workflow-rule/{projectId}", func(r chi.Router) {
			r.Get("/", s.handleListWorkflowRules)
			r.Put("/", s.handleUpsertWorkflowRule)
			r.Delete("/{id}", s.handleDeleteWorkflowRule)
		})
		r.Delete("/api/workflow-rule/{id}", s.handleDeleteWorkflowRuleByID)

		r.Get("/api/calendar-feed/project/{projectId}", s.handleGetCalendarFeed)
		r.Post("/api/calendar-feed/project/{projectId}", s.handleCreateCalendarFeed)
		r.Get("/api/calendar-feed/project/{projectId}/labels", s.handleCalendarFeedLabels)
		r.Delete("/api/calendar-feed/project/{projectId}/{id}", s.handleRevokeCalendarFeed)

		r.Get("/api/pending-label-deletions", s.handlePendingLabelDeletions)
		r.Post("/api/pending-label-deletions/{id}/restore", s.handleRestoreLabel)
		r.Post("/api/pending-label-deletions/{id}/confirm", s.handleConfirmLabel)

		// Instance permissions are readable by every signed-in user; regular
		// API keys are not user sessions and are rejected here.
		r.With(s.requireUserSession).Get("/api/admin/access", s.handleAdminAccess)

		r.Route("/api/admin", func(r chi.Router) {
			r.Use(s.requireAdmin)
			r.Get("/overview", s.handleAdminOverview)
			r.Get("/system", s.handleAdminSystem)
			r.Post("/system/test-email", s.handleAdminTestEmail)
			r.Get("/settings", s.handleAdminSettings)
			r.Patch("/settings", s.handleAdminUpdateSettings)
			r.Get("/users", s.handleAdminUsers)
			r.Post("/users", s.handleAdminCreateUser)
			r.Patch("/users/{userId}", s.handleAdminUpdateUser)
			r.Delete("/users/{userId}", s.handleAdminDeleteUser)
			r.Get("/users/{userId}/sessions", s.handleAdminUserSessions)
			r.Delete("/users/{userId}/sessions", s.handleAdminRevokeUserSessions)
			r.Delete("/users/{userId}/sessions/{sessionId}", s.handleAdminRevokeUserSession)
			r.Get("/users/{userId}/api-keys", s.handleAdminUserAPIKeys)
			r.Delete("/users/{userId}/api-keys/{apiKeyId}", s.handleAdminRevokeUserAPIKey)
			r.Post("/users/{userId}/deactivate", s.handleAdminDeactivateUser)
			r.Post("/users/{userId}/reactivate", s.handleAdminReactivateUser)
			r.Post("/users/{userId}/password-reset-email", s.handleAdminSendPasswordReset)
			r.Post("/users/{userId}/verification-email", s.handleAdminSendVerificationEmail)
			r.Put("/users/{userId}/email-verified", s.handleAdminSetEmailVerified)
			r.Put("/users/{userId}/avatar", s.handleAdminSetAvatar)
			r.Delete("/users/{userId}/avatar", s.handleAdminDeleteAvatar)
			r.Get("/workspaces", s.handleAdminWorkspaces)
			r.Post("/workspaces/{workspaceId}/archive", s.handleAdminArchiveWorkspace)
			r.Post("/workspaces/{workspaceId}/restore", s.handleAdminRestoreWorkspace)
			r.Delete("/workspaces/{workspaceId}", s.handleAdminDeleteWorkspace)
			r.Get("/workspaces/{workspaceId}/members", s.handleAdminWorkspaceMembers)
			r.Post("/workspaces/{workspaceId}/members", s.handleAdminAddWorkspaceMember)
			r.Delete("/workspaces/{workspaceId}/members/{userId}", s.handleAdminRemoveWorkspaceMember)
			r.Put("/workspaces/{workspaceId}/members/{userId}/role", s.handleAdminUpdateWorkspaceMemberRole)
			r.Put("/workspaces/{workspaceId}/owner", s.handleAdminTransferOwner)
			r.Get("/workspaces/{workspaceId}/roles", s.handleAdminWorkspaceRoles)
			r.Get("/roles", s.handleAdminRoles)
			r.Post("/roles", s.handleAdminCreateRole)
			r.Put("/roles/{roleId}", s.handleAdminUpdateRole)
			r.Delete("/roles/{roleId}", s.handleAdminDeleteRole)
			r.Get("/audit-log", s.handleAdminAuditLog)
			r.Get("/webhooks", s.handleAdminWebhooks)
			r.Post("/webhooks", s.handleAdminCreateWebhook)
			r.Put("/webhooks/{webhookId}", s.handleAdminUpdateWebhook)
			r.Delete("/webhooks/{webhookId}", s.handleAdminDeleteWebhook)
			r.Post("/webhooks/{webhookId}/rotate-secret", s.handleAdminRotateWebhookSecret)
			r.Get("/webhooks/{webhookId}/deliveries", s.handleAdminWebhookDeliveries)
			r.Post("/webhooks/{webhookId}/test", s.handleAdminTestWebhook)
		})

		// Realtime sockets accept an authenticated cookie / token.
		r.Get("/api/ws/{projectId}", s.handleProjectWS)
		r.Get("/api/ws/user", s.handleUserWS)

		// Optional integration surfaces degrade gracefully.
		r.Post("/api/import/projects", s.handleUnsupportedIntegration)
		r.Post("/api/import/runs", s.handleUnsupportedIntegration)
		r.Get("/api/import/runs/{workspaceId}", s.handleImportRuns)
		r.Get("/api/import/runs/{workspaceId}/{runId}", s.handleNotFound)
		r.Get("/api/import/trello/authorize-url", s.handleTrelloAuthorize)
		r.Get("/api/import/trello/authorize-url/{workspaceId}", s.handleTrelloAuthorize)
		r.Get("/api/github-integration/app-info", s.handleGithubAppInfo)
		r.Post("/api/github-integration/verify", s.handleUnsupportedIntegration)
		r.Post("/api/gitea-integration/verify", s.handleUnsupportedIntegration)
		r.Post("/api/gitlab-integration/verify", s.handleUnsupportedIntegration)
		r.Post("/api/gitea-integration/repositories", s.handleEmptyList)
		r.Post("/api/gitlab-integration/projects", s.handleEmptyList)
		r.Get("/api/github-integration/repositories/{projectId}", s.handleGithubRepositories)
		r.Post("/api/github-integration/import-issues", s.handleUnsupportedIntegration)
		for _, provider := range []string{"discord", "generic-webhook", "mattermost", "slack", "telegram", "tangled"} {
			prefix := "/api/" + provider + "-integration/project/{projectId}"
			r.Get(prefix, s.handleIntegrationGet)
			r.Post(prefix, s.handleIntegrationMutation)
			r.Patch(prefix, s.handleIntegrationMutation)
			r.Delete(prefix, s.handleIntegrationMutation)
		}
		r.Get("/api/integration-sync/project/{projectId}/{provider}", s.handleIntegrationGet)
		r.Patch("/api/integration-sync/project/{projectId}/{provider}", s.handleIntegrationMutation)
		r.Post("/api/integration-sync/project/{projectId}/{provider}/preview", s.handleEmptyList)
		r.Get("/api/integration-sync/project/{projectId}/{provider}/links/{linkId}/review", s.handleIntegrationSyncReview)
		r.Post("/api/integration-sync/project/{projectId}/{provider}/links/{linkId}/resume", s.handleIntegrationSyncResume)
		r.Get("/api/tangled-integration/project/{projectId}/outcome", s.handleTangledOutcome)
		r.Post("/api/mcp/authorize/request/{requestId}", s.handleMcpAuthorizationRequest)
		r.Post("/api/gitea-integration/import-issues", s.handleUnsupportedIntegration)
		r.Post("/api/gitlab-integration/import-issues", s.handleUnsupportedIntegration)
		r.Route("/api/github-integration/project/{projectId}", func(r chi.Router) {
			r.Get("/", s.handleIntegrationGet)
			r.Post("/", s.handleUnsupportedIntegration)
			r.Patch("/", s.handleUnsupportedIntegration)
			r.Delete("/", s.handleUnsupportedIntegration)
		})
		r.Route("/api/gitea-integration/project/{projectId}", func(r chi.Router) {
			r.Get("/", s.handleIntegrationGet)
			r.Post("/", s.handleUnsupportedIntegration)
			r.Patch("/", s.handleUnsupportedIntegration)
			r.Delete("/", s.handleUnsupportedIntegration)
		})
		r.Route("/api/gitlab-integration/project/{projectId}", func(r chi.Router) {
			r.Get("/", s.handleIntegrationGet)
			r.Post("/", s.handleUnsupportedIntegration)
			r.Patch("/", s.handleUnsupportedIntegration)
			r.Delete("/", s.handleUnsupportedIntegration)
		})
	})

	// Web app (SPA) for any other path.
	r.NotFound(s.serveWeb)
	r.Get("/*", s.serveWeb)
	return r
}

func (s *Server) serveWeb(w http.ResponseWriter, r *http.Request) {
	if s.Web != nil {
		s.Web.ServeHTTP(w, r)
		return
	}
	http.NotFound(w, r)
}

func (s *Server) cors(next http.Handler) http.Handler {
	allowed := map[string]bool{}
	for _, o := range s.Cfg.CORSOrigins {
		allowed[strings.TrimRight(o, "/")] = true
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" && (allowed[origin] || origin == s.Cfg.APIURL) {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.Header().Set("Access-Control-Expose-Headers", "Retry-After, X-RateLimit-Limit, X-RateLimit-Remaining, X-RateLimit-Reset")
			w.Header().Set("Vary", "Origin")
		}
		if r.Method == http.MethodOptions {
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-API-Key, X-Kaneo-Window-Id, X-Invitation-Id, X-Turnstile-Token")
			w.Header().Set("Access-Control-Max-Age", "600")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// loadIdentity resolves a session cookie, bearer session or API key. It never
// rejects unauthenticated callers; banned users and exhausted API keys are the
// exceptions, matching the upstream auth middleware.
func (s *Server) loadIdentity(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		var id identity

		bearer := ""
		if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
			bearer = strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
		}

		// API key authentication (MCP / CLI). The X-API-Key header wins; a
		// Bearer value is also tried as a key for clients that send it there.
		key := strings.TrimSpace(r.Header.Get("X-API-Key"))
		if key == "" && bearer != "" && !strings.HasPrefix(bearer, "ey") {
			key = bearer
		}
		if key != "" {
			keyAuth, status := s.consumeAPIKey(ctx, key)
			switch status {
			case apiKeyValid:
				if u, err := s.Store.FindUserByID(ctx, keyAuth.UserID); err == nil {
					if isBanActive(u) {
						rejectBanned(w)
						return
					}
					id = identity{User: u, APIKeyID: keyAuth.KeyID, APIKeyPerm: keyAuth.Permissions}
					writeRateLimitHeaders(w, keyAuth.RateLimit, false)
				}
			case apiKeyRateLimited:
				writeRateLimitHeaders(w, keyAuth.RateLimit, true)
				httpx.WriteJSON(w, http.StatusTooManyRequests, httpx.NewError(http.StatusTooManyRequests, "Rate limit exceeded"))
				return
			case apiKeyBanned:
				rejectBanned(w)
				return
			}
		}

		// Bearer session tokens (device flow, CLI, MCP).
		if id.User == nil && bearer != "" {
			if sess, user, err := s.Store.GetSession(ctx, bearer); err == nil {
				if isBanActive(user) {
					rejectBanned(w)
					return
				}
				id = identity{User: user, Session: sess}
			}
		}

		if id.User == nil {
			if c, err := r.Cookie(auth.CookieName); err == nil {
				if token, ok := s.Auth.VerifyCookie(c.Value); ok {
					if sess, user, err := s.Store.GetSession(ctx, token); err == nil {
						if isBanActive(user) {
							s.Auth.ClearCookie(w)
							// Sign-in and sign-out still need to run so a
							// banned caller can recover or clear the cookie.
							if !strings.HasPrefix(r.URL.Path, "/api/auth/") {
								rejectBanned(w)
								return
							}
						} else {
							id = identity{User: user, Session: sess}
							// Sliding sessions: refresh activity and extend the
							// expiry about once a day, like better-auth's updateAge.
							if time.Since(sess.UpdatedAt) >= auth.SessionRefreshAge {
								expires := time.Now().UTC().Add(auth.SessionLifetime)
								if err := s.Store.RefreshSession(ctx, sess.ID, expires); err == nil {
									sess.UpdatedAt = time.Now().UTC()
									sess.ExpiresAt = expires
									s.Auth.SetCookie(w, token, expires)
								} else {
									logErr("refresh session", err)
								}
							}
						}
					}
				}
			}
		}

		if id.User != nil {
			ctx = context.WithValue(ctx, identityKey, id)
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

type apiKeyStatus int

const (
	apiKeyValid apiKeyStatus = iota
	apiKeyInvalid
	apiKeyRateLimited
	apiKeyBanned
)

type apiKeyRateLimit struct {
	Limit     int
	Remaining int
	ResetAt   time.Time
}

type apiKeyAuth struct {
	KeyID       string
	UserID      string
	Permissions map[string][]string
	RateLimit   *apiKeyRateLimit
}

// consumeAPIKey validates an API key, counts the request against its window
// and returns the resolved owner. The update is conditional so concurrent
// requests cannot exceed rate_limit_max.
func (s *Server) consumeAPIKey(ctx context.Context, key string) (apiKeyAuth, apiKeyStatus) {
	now := time.Now().UTC()
	hash := auth.HashAPIKey(key)
	var out apiKeyAuth

	var perms string
	var rateEnabled int
	var rateMax, rateWindowMS, requestCount int
	var windowStart *time.Time
	err := s.Pool.QueryRow(ctx, `update apikey set
			request_count = case
				when coalesce(rate_limit_enabled,0)=0 then coalesce(request_count,0)
				when rate_limit_window_start is null or (julianday($2)-julianday(rate_limit_window_start))*86400000 >= coalesce(rate_limit_time_window,60000)
				then 1 else coalesce(request_count,0)+1 end,
			rate_limit_window_start = case when coalesce(rate_limit_enabled,0)=1 and
				(rate_limit_window_start is null or (julianday($2)-julianday(rate_limit_window_start))*86400000 >= coalesce(rate_limit_time_window,60000))
				then $2 else rate_limit_window_start end,
			last_request=$2, updated_at=$2
		where key=$1
			and coalesce(enabled,0)=1
			and (expires_at is null or julianday(expires_at) > julianday($2))
			and exists (
				select 1 from "user" u
				where u.id = coalesce(apikey.reference_id, apikey.user_id)
					and (coalesce(u.banned,0)=0 or (u.ban_expires is not null and julianday(u.ban_expires) < julianday($2)))
			)
			and (coalesce(rate_limit_enabled,0)=0
				or rate_limit_window_start is null
				or coalesce(rate_limit_time_window,60000) <= 0
				or (julianday($2)-julianday(rate_limit_window_start))*86400000 >= coalesce(rate_limit_time_window,60000)
				or coalesce(request_count,0) < coalesce(rate_limit_max,10))
		returning id, coalesce(reference_id,user_id), coalesce(permissions,''), coalesce(rate_limit_enabled,0),
			coalesce(rate_limit_max,10), coalesce(rate_limit_time_window,60000), coalesce(request_count,0), rate_limit_window_start`,
		hash, now).
		Scan(&out.KeyID, &out.UserID, &perms, &rateEnabled, &rateMax, &rateWindowMS, &requestCount, &windowStart)
	if err == nil {
		out.Permissions = parsePermissions(perms)
		if rateEnabled != 0 {
			limit, remaining, resetAt, _ := apiKeyWindow(rateMax, time.Duration(rateWindowMS)*time.Millisecond, requestCount, windowStart, now)
			out.RateLimit = &apiKeyRateLimit{Limit: limit, Remaining: remaining, ResetAt: resetAt}
		}
		return out, apiKeyValid
	}

	// The conditional update matched nothing: work out whether the key is
	// unknown/expired/disabled, belongs to a banned user, or is rate limited.
	var enabled, banned int
	var expiresAt, banExpires *time.Time
	err = s.Pool.QueryRow(ctx, `select coalesce(a.enabled,0), a.expires_at,
			coalesce(a.rate_limit_enabled,0), coalesce(a.rate_limit_max,10),
			coalesce(a.rate_limit_time_window,60000), coalesce(a.request_count,0),
			a.rate_limit_window_start, coalesce(u.banned,0), u.ban_expires
		from apikey a left join "user" u on u.id = coalesce(a.reference_id, a.user_id)
		where a.key=$1`, hash).
		Scan(&enabled, &expiresAt, &rateEnabled, &rateMax, &rateWindowMS, &requestCount, &windowStart, &banned, &banExpires)
	if err != nil {
		return out, apiKeyInvalid
	}
	if banned != 0 && (banExpires == nil || banExpires.After(now)) {
		return out, apiKeyBanned
	}
	if enabled == 0 || (expiresAt != nil && !expiresAt.After(now)) {
		return out, apiKeyInvalid
	}
	if rateEnabled != 0 {
		limit, remaining, resetAt, active := apiKeyWindow(rateMax, time.Duration(rateWindowMS)*time.Millisecond, requestCount, windowStart, now)
		if active && remaining <= 0 {
			out.RateLimit = &apiKeyRateLimit{Limit: limit, Remaining: 0, ResetAt: resetAt}
			return out, apiKeyRateLimited
		}
	}
	return out, apiKeyInvalid
}

// apiKeyWindow returns the current window's limit, remaining requests and
// reset time. active is false when the stored window has already elapsed.
func apiKeyWindow(limit int, window time.Duration, count int, start *time.Time, now time.Time) (int, int, time.Time, bool) {
	if limit < 0 {
		limit = 0
	}
	if window <= 0 || start == nil || now.Sub(*start) >= window {
		return limit, limit, now.Add(window), false
	}
	remaining := limit - count
	if remaining < 0 {
		remaining = 0
	}
	return limit, remaining, start.Add(window), true
}

func writeRateLimitHeaders(w http.ResponseWriter, rl *apiKeyRateLimit, limited bool) {
	if rl == nil {
		return
	}
	w.Header().Set("X-RateLimit-Limit", strconv.Itoa(rl.Limit))
	w.Header().Set("X-RateLimit-Remaining", strconv.Itoa(rl.Remaining))
	w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(rl.ResetAt.Unix(), 10))
	if limited {
		secs := 1
		if d := time.Until(rl.ResetAt); d > 0 {
			secs = int((d + time.Second - 1) / time.Second)
		}
		w.Header().Set("Retry-After", strconv.Itoa(secs))
	}
}

func (s *Server) requireIdentity(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if userFrom(r.Context()) == nil {
			httpx.WriteJSON(w, 401, httpx.NewError(401, "Unauthorized").WithCode("UNAUTHORIZED"))
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) requireUser(fn http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if userFrom(r.Context()) == nil {
			httpx.WriteJSON(w, 401, httpx.NewError(401, "Unauthorized").WithCode("UNAUTHORIZED"))
			return
		}
		fn(w, r)
	}
}

// requireUserSession rejects API-key callers, matching upstream's
// requireUserSession for sensitive account and admin routes.
func (s *Server) requireUserSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := identityFrom(r.Context())
		if id.User == nil {
			httpx.WriteJSON(w, 401, httpx.NewError(401, "Unauthorized").WithCode("UNAUTHORIZED"))
			return
		}
		if id.APIKeyID != "" || id.Session == nil {
			httpx.WriteJSON(w, 403, httpx.NewError(403, "A user session is required").WithCode("SESSION_REQUIRED"))
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) requireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := identityFrom(r.Context())
		if id.User == nil {
			httpx.WriteJSON(w, 401, httpx.NewError(401, "Unauthorized").WithCode("UNAUTHORIZED"))
			return
		}
		// API keys inherit their owner's permissions upstream, but admin
		// routes explicitly require a real user session.
		if id.APIKeyID != "" || id.Session == nil {
			httpx.WriteJSON(w, 403, httpx.NewError(403, "A user session is required").WithCode("SESSION_REQUIRED"))
			return
		}
		required := requiredAdminPermissions(r.Method, r.URL.Path)
		if ok, missing := s.allowedAdmin(r.Context(), id, required...); !ok {
			perr := httpx.Forbidden("You don't have permission to do this.")
			perr.MissingPermissions = missing
			perr.Code = "INSTANCE_PERMISSION_REQUIRED"
			httpx.WriteError(w, perr)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// adminPermissionsByRoute mirrors the per-route instance permissions the
// upstream admin API enforces. Unlisted admin routes stay restricted to the
// built-in admin role.
var adminPermissionsByRoute = map[string][]string{
	"GET /api/admin/overview":           {"users:read", "workspaces:read", "audit:read", "system:read"},
	"GET /api/admin/system":             {"system:read"},
	"POST /api/admin/system/test-email": {"system:read"},
	"GET /api/admin/settings":           {"instance:settings"},
	"PATCH /api/admin/settings":         {"instance:settings"},

	"GET /api/admin/users":                                  {"users:read"},
	"POST /api/admin/users":                                 {"users:create"},
	"PATCH /api/admin/users/{userId}":                       {"users:update"},
	"DELETE /api/admin/users/{userId}":                      {"users:delete"},
	"GET /api/admin/users/{userId}/sessions":                {"users:sessions"},
	"DELETE /api/admin/users/{userId}/sessions":             {"users:sessions"},
	"DELETE /api/admin/users/{userId}/sessions/{sessionId}": {"users:sessions"},
	"GET /api/admin/users/{userId}/api-keys":                {"users:api_keys"},
	"DELETE /api/admin/users/{userId}/api-keys/{apiKeyId}":  {"users:api_keys"},
	"POST /api/admin/users/{userId}/deactivate":             {"users:disable"},
	"POST /api/admin/users/{userId}/reactivate":             {"users:disable"},
	"POST /api/admin/users/{userId}/password-reset-email":   {"users:credentials"},
	"POST /api/admin/users/{userId}/verification-email":     {"users:credentials"},
	"PUT /api/admin/users/{userId}/email-verified":          {"users:credentials"},
	"PUT /api/admin/users/{userId}/avatar":                  {"users:update"},
	"DELETE /api/admin/users/{userId}/avatar":               {"users:update"},

	"GET /api/admin/workspaces":                                     {"workspaces:read"},
	"GET /api/admin/workspaces/{workspaceId}/members":               {"workspaces:read"},
	"GET /api/admin/workspaces/{workspaceId}/roles":                 {"workspaces:read"},
	"POST /api/admin/workspaces/{workspaceId}/members":              {"workspaces:manage"},
	"DELETE /api/admin/workspaces/{workspaceId}/members/{userId}":   {"workspaces:manage"},
	"PUT /api/admin/workspaces/{workspaceId}/members/{userId}/role": {"workspaces:manage"},
	"PUT /api/admin/workspaces/{workspaceId}/owner":                 {"workspaces:manage"},
	"POST /api/admin/workspaces/{workspaceId}/archive":              {"workspaces:archive"},
	"POST /api/admin/workspaces/{workspaceId}/restore":              {"workspaces:archive"},
	"DELETE /api/admin/workspaces/{workspaceId}":                    {"workspaces:delete"},

	"GET /api/admin/roles":             {"users:read"},
	"POST /api/admin/roles":            {"roles:manage"},
	"PUT /api/admin/roles/{roleId}":    {"roles:manage"},
	"DELETE /api/admin/roles/{roleId}": {"roles:manage"},
	"GET /api/admin/audit-log":         {"audit:read"},

	"GET /api/admin/webhooks":                            {"instance:settings", "audit:read"},
	"POST /api/admin/webhooks":                           {"instance:settings", "audit:read"},
	"PUT /api/admin/webhooks/{webhookId}":                {"instance:settings", "audit:read"},
	"DELETE /api/admin/webhooks/{webhookId}":             {"instance:settings", "audit:read"},
	"POST /api/admin/webhooks/{webhookId}/rotate-secret": {"instance:settings", "audit:read"},
	"GET /api/admin/webhooks/{webhookId}/deliveries":     {"instance:settings", "audit:read"},
	"POST /api/admin/webhooks/{webhookId}/test":          {"instance:settings", "audit:read"},
}

// requiredAdminPermissions resolves the permissions for a concrete request
// path. Middleware inside a mounted subrouter only sees the mount pattern, so
// the registered route table is matched here instead.
func requiredAdminPermissions(method, path string) []string {
	if method == http.MethodHead {
		method = http.MethodGet
	}
	path = strings.TrimSuffix(path, "/")
	if path == "" {
		path = "/"
	}
	for route, permissions := range adminPermissionsByRoute {
		parts := strings.SplitN(route, " ", 2)
		if len(parts) != 2 || parts[0] != method {
			continue
		}
		if matchRoutePath(parts[1], path) {
			return permissions
		}
	}
	return nil
}

// matchRoutePath compares an admin route template such as
// /api/admin/users/{userId}/sessions with a concrete request path.
func matchRoutePath(pattern, path string) bool {
	want := strings.Split(strings.Trim(pattern, "/"), "/")
	got := strings.Split(strings.Trim(path, "/"), "/")
	if len(want) != len(got) {
		return false
	}
	for i, segment := range want {
		if strings.HasPrefix(segment, "{") && strings.HasSuffix(segment, "}") {
			continue
		}
		if segment != got[i] {
			return false
		}
	}
	return true
}

// allowedAdmin reports whether the identity holds every required instance
// permission and returns the ones it lacks. The built-in admin role holds all
// permissions; custom instance roles grant the permissions stored on their
// instance_role row.
func (s *Server) allowedAdmin(ctx context.Context, id identity, required ...string) (bool, []string) {
	isAdmin, granted := s.instanceAccess(ctx, id.User)
	if isAdmin {
		return true, nil
	}
	if len(required) == 0 {
		return false, nil
	}
	missing := make([]string, 0, len(required))
	for _, permission := range required {
		if !granted[permission] {
			missing = append(missing, permission)
		}
	}
	return len(missing) == 0, missing
}

// instanceAccess resolves the instance permissions of a user's stored role.
func (s *Server) instanceAccess(ctx context.Context, u *auth.User) (bool, map[string]bool) {
	granted := map[string]bool{}
	if u == nil {
		return false, granted
	}
	var custom []string
	for _, name := range instanceRoleNames(u.Role) {
		switch name {
		case "admin":
			return true, granted
		case "user":
			// Built-in role without instance permissions.
		default:
			custom = append(custom, name)
		}
	}
	if len(custom) == 0 {
		return false, granted
	}
	placeholders := make([]string, len(custom))
	args := make([]any, len(custom))
	for i, name := range custom {
		placeholders[i] = "$" + strconv.Itoa(i+1)
		args[i] = name
	}
	rows, err := s.Pool.Query(ctx, `select permissions from instance_role where name in (`+strings.Join(placeholders, ",")+`)`, args...)
	if err != nil {
		logErr("instance role permissions", err)
		return false, granted
	}
	defer rows.Close()
	for rows.Next() {
		var raw any
		if err := rows.Scan(&raw); err != nil {
			continue
		}
		for _, permission := range permissionList(raw) {
			// roles:manage is reserved for the built-in admin role upstream.
			if permission == "roles:manage" {
				continue
			}
			granted[permission] = true
		}
	}
	return false, granted
}

func instanceRoleNames(role *string) []string {
	if role == nil {
		return nil
	}
	seen := map[string]bool{}
	var names []string
	for _, part := range strings.Split(*role, ",") {
		name := strings.TrimSpace(part)
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		names = append(names, name)
	}
	return names
}

func permissionList(v any) []string {
	var raw []byte
	switch x := v.(type) {
	case json.RawMessage:
		raw = x
	case []byte:
		raw = x
	case string:
		raw = []byte(x)
	default:
		return nil
	}
	var out []string
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil
	}
	return out
}

// isBanActive matches upstream: a ban without an expiry is permanent, and an
// expired ban no longer blocks the account.
func isBanActive(u *auth.User) bool {
	if u == nil || u.Banned == nil || !*u.Banned {
		return false
	}
	return u.BanExpires == nil || u.BanExpires.After(time.Now())
}

func rejectBanned(w http.ResponseWriter) {
	httpx.WriteJSON(w, 403, httpx.NewError(403, "Your account has been banned").WithCode("BANNED_USER"))
}

func (s *Server) handleUnsupportedIntegration(w http.ResponseWriter, r *http.Request) {
	httpx.WriteJSON(w, 502, httpx.NewError(502, "This integration is not configured on this server").WithCode("INTEGRATION_NOT_CONFIGURED"))
}

func (s *Server) handleEmptyList(w http.ResponseWriter, r *http.Request) {
	httpx.WriteJSON(w, 200, []any{})
}

func (s *Server) handleNotFound(w http.ResponseWriter, r *http.Request) {
	httpx.WriteError(w, httpx.NotFound("Not found"))
}

func parsePermissions(raw string) map[string][]string {
	out := map[string][]string{}
	if strings.TrimSpace(raw) == "" {
		return out
	}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return map[string][]string{}
	}
	return out
}

func logErr(where string, err error) {
	if err == nil {
		return
	}
	if errors.Is(err, dbx.ErrNoRows) || errors.Is(err, auth.ErrNotFound) {
		return
	}
	log.Printf("%s: %v", where, err)
}
