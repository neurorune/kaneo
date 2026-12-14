package api

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/neurorune/kaneo/internal/auth"
	"github.com/neurorune/kaneo/internal/config"
	"github.com/neurorune/kaneo/internal/httpx"
	"github.com/neurorune/kaneo/internal/store"
)

// Server wires the HTTP API to PostgreSQL and local storage.
type Server struct {
	Cfg   *config.Config
	DB    *store.DB
	Pool  *pgxpool.Pool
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
	r.Get("/api/asset/{id}", s.handleAsset)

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
		r.Get("/api/user/avatar/{id}", s.handleUserAvatarByID)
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
		r.Get("/api/admin/access", s.handleAdminAccess)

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
		r.Post("/api/tangled-integration/webhook/{integrationId}", s.handleTangledWebhook)
		r.Get("/api/mcp/authorize", s.handleIntegrationMutation)
		r.Get("/api/mcp/authorize/request/{requestId}", s.handleMcpAuthorizationRequest)
		r.Post("/api/mcp/authorize/request/{requestId}", s.handleMcpAuthorizationRequest)
		r.Post("/api/mcp/register", s.handleMcpRegister)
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
			w.Header().Set("Vary", "Origin")
		}
		if r.Method == http.MethodOptions {
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-API-Key, X-Kaneo-Window-Id")
			w.Header().Set("Access-Control-Max-Age", "600")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// loadIdentity resolves a session cookie or API key, but never rejects.
func (s *Server) loadIdentity(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		var id identity

		// API key authentication (MCP / CLI).
		key := r.Header.Get("X-API-Key")
		if key == "" {
			if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
				bearer := strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
				if !strings.HasPrefix(bearer, "ey") && bearer != "" {
					key = bearer
				}
			}
		}
		if key != "" {
			hash := auth.HashAPIKey(key)
			var userID, keyID, perms string
			var enabled bool
			var expiresAt *time.Time
			err := s.Pool.QueryRow(ctx, `select user_id, id, coalesce(permissions,''), enabled, expires_at from apikey where key=$1 limit 1`, hash).
				Scan(&userID, &keyID, &perms, &enabled, &expiresAt)
			if err == nil && enabled && (expiresAt == nil || expiresAt.After(time.Now())) && userID != "" {
				if u, err := s.Store.FindUserByID(ctx, userID); err == nil {
					id = identity{User: u, APIKeyID: keyID, APIKeyPerm: parsePermissions(perms)}
				}
			}
		}

		if id.User == nil {
			if c, err := r.Cookie(auth.CookieName); err == nil {
				if token, ok := s.Auth.VerifyCookie(c.Value); ok {
					if sess, user, err := s.Store.GetSession(ctx, token); err == nil {
						id = identity{User: user, Session: sess}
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

func (s *Server) requireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u := userFrom(r.Context())
		if u == nil {
			httpx.WriteJSON(w, 401, httpx.NewError(401, "Unauthorized").WithCode("UNAUTHORIZED"))
			return
		}
		var isAdmin bool
		_ = s.Pool.QueryRow(r.Context(), `select coalesce(role,'') like '%admin%' from "user" where id=$1`, u.ID).Scan(&isAdmin)
		if !isAdmin {
			httpx.WriteError(w, httpx.Forbidden("Instance admin access required"))
			return
		}
		next.ServeHTTP(w, r)
	})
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
	if errors.Is(err, pgx.ErrNoRows) {
		return
	}
	log.Printf("%s: %v", where, err)
}
