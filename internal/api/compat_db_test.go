package api

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestCompatProjectArchiveResponses(t *testing.T) {
	env := newStorageTestEnv(t)
	archive := env.serve(env.s.handleArchiveProject, env.request(http.MethodPut, "/api/project/p1/archive", nil, "u1", map[string]string{"projectId": "p1"}))
	if archive.Code != http.StatusOK {
		t.Fatalf("archive status = %d: %s", archive.Code, archive.Body.String())
	}
	project := decodeTestJSON[map[string]any](t, archive)
	if project["id"] != "p1" || project["archivedAt"] == nil {
		t.Fatalf("archive response = %#v", project)
	}
	var archived *string
	if err := env.db.Pool.QueryRow(t.Context(), `select archived_at from project where id='p1'`).Scan(&archived); err != nil || archived == nil {
		t.Fatalf("archived_at = %v, %v", archived, err)
	}

	// Another project may have taken the key while this one was archived.
	env.exec(`insert into project (id, workspace_id, slug, name) values ('p3','w1','private','Other')`)
	conflict := env.serve(env.s.handleUnarchiveProject, env.request(http.MethodPut, "/api/project/p1/unarchive", nil, "u1", map[string]string{"projectId": "p1"}))
	if conflict.Code != http.StatusConflict {
		t.Fatalf("conflicting unarchive status = %d: %s", conflict.Code, conflict.Body.String())
	}
	env.exec(`delete from project where id='p3'`)

	unarchive := env.serve(env.s.handleUnarchiveProject, env.request(http.MethodPut, "/api/project/p1/unarchive", nil, "u1", map[string]string{"projectId": "p1"}))
	if unarchive.Code != http.StatusOK {
		t.Fatalf("unarchive status = %d: %s", unarchive.Code, unarchive.Body.String())
	}
	project = decodeTestJSON[map[string]any](t, unarchive)
	if project["archivedAt"] != nil {
		t.Fatalf("unarchive response = %#v", project)
	}

	// A plain member cannot archive a project.
	denied := env.serve(env.s.handleArchiveProject, env.request(http.MethodPut, "/api/project/p1/archive", nil, "u2", map[string]string{"projectId": "p1"}))
	if denied.Code != http.StatusForbidden {
		t.Fatalf("member archive status = %d", denied.Code)
	}
}

func TestCompatIntegrationGetResponsesAreJSON(t *testing.T) {
	env := newStorageTestEnv(t)
	tests := []struct {
		name   string
		path   string
		params map[string]string
		status int
		body   string
	}{
		{name: "slack", path: "/api/slack-integration/project/p1", params: map[string]string{"projectId": "p1"}, status: 200, body: "null"},
		{name: "tangled", path: "/api/tangled-integration/project/p1", params: map[string]string{"projectId": "p1"}, status: 200, body: "null"},
		{name: "github", path: "/api/github-integration/project/p1", params: map[string]string{"projectId": "p1"}, status: 200, body: "null"},
		{name: "sync rules", path: "/api/integration-sync/project/p1/github", params: map[string]string{"projectId": "p1", "provider": "github"}, status: 404},
		{name: "tangled outcome", path: "/api/tangled-integration/project/p1/outcome", params: map[string]string{"projectId": "p1"}, status: 200, body: "null"},
		{name: "mcp authorize", path: "/api/mcp/authorize", status: 400},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var handler http.HandlerFunc
			switch tt.name {
			case "tangled outcome":
				handler = env.s.handleTangledOutcome
			case "mcp authorize":
				handler = env.s.handleIntegrationMutation
			default:
				handler = env.s.handleIntegrationGet
			}
			w := env.serve(handler, env.request(http.MethodGet, tt.path, nil, "u1", tt.params))
			if w.Code != tt.status {
				t.Fatalf("status = %d, want %d (body %q)", w.Code, tt.status, w.Body.String())
			}
			if tt.body != "" && strings.TrimSpace(w.Body.String()) != tt.body {
				t.Fatalf("body = %q, want %q", w.Body.String(), tt.body)
			}
			if ct := w.Header().Get("Content-Type"); !strings.Contains(ct, "application/json") {
				t.Fatalf("content type = %q", ct)
			}
		})
	}

	// Configuring an integration requires workspace settings management.
	denied := env.serve(env.s.handleIntegrationMutation, env.request(http.MethodPost, "/api/slack-integration/project/p1",
		strings.NewReader(`{}`), "u2", map[string]string{"projectId": "p1"}))
	if denied.Code != http.StatusForbidden {
		t.Fatalf("member integration mutation status = %d", denied.Code)
	}
	unsupported := env.serve(env.s.handleIntegrationMutation, env.request(http.MethodPost, "/api/slack-integration/project/p1",
		strings.NewReader(`{}`), "u1", map[string]string{"projectId": "p1"}))
	if unsupported.Code != http.StatusBadGateway || !strings.Contains(unsupported.Body.String(), "INTEGRATION_NOT_CONFIGURED") {
		t.Fatalf("admin integration mutation = %d %s", unsupported.Code, unsupported.Body.String())
	}
}

func TestCompatGetLabelChecksWorkspaceAccess(t *testing.T) {
	env := newStorageTestEnv(t)
	env.exec(`insert into label (id, name, color, workspace_id) values ('l1','Bug','#f00','w1')`)
	if w := env.serve(env.s.handleGetLabel, env.request(http.MethodGet, "/api/label/l1", nil, "u1", map[string]string{"id": "l1"})); w.Code != http.StatusOK {
		t.Fatalf("member label status = %d: %s", w.Code, w.Body.String())
	}
	if w := env.serve(env.s.handleGetLabel, env.request(http.MethodGet, "/api/label/l1", nil, "u3", map[string]string{"id": "l1"})); w.Code != http.StatusNotFound {
		t.Fatalf("non-member label status = %d", w.Code)
	}
}

func TestCompatTeamsCRUDAndPermissions(t *testing.T) {
	env := newStorageTestEnv(t)
	create := env.serve(env.s.handleCreateTeam, env.request(http.MethodPost, "/api/auth/organization/create-team",
		strings.NewReader(`{"name":"Platform","organizationId":"w1"}`), "u1", nil))
	if create.Code != http.StatusOK {
		t.Fatalf("create team status = %d: %s", create.Code, create.Body.String())
	}
	team := decodeTestJSON[map[string]any](t, create)
	teamID, _ := team["id"].(string)
	if teamID == "" || team["organizationId"] != "w1" {
		t.Fatalf("team = %#v", team)
	}

	list := env.serve(env.s.handleListTeams, env.request(http.MethodGet, "/api/auth/organization/list-teams?organizationId=w1", nil, "u1", nil))
	if list.Code != http.StatusOK || !strings.Contains(list.Body.String(), teamID) {
		t.Fatalf("list teams = %d %s", list.Code, list.Body.String())
	}

	// A member without team:create cannot create a team.
	if w := env.serve(env.s.handleCreateTeam, env.request(http.MethodPost, "/api/auth/organization/create-team",
		strings.NewReader(`{"name":"Nope","organizationId":"w1"}`), "u2", nil)); w.Code != http.StatusForbidden {
		t.Fatalf("member create team status = %d", w.Code)
	}

	update := env.serve(env.s.handleUpdateTeam, env.request(http.MethodPost, "/api/auth/organization/update-team",
		strings.NewReader(`{"teamId":"`+teamID+`","data":{"name":"Renamed"}}`), "u1", nil))
	if update.Code != http.StatusOK {
		t.Fatalf("update team status = %d: %s", update.Code, update.Body.String())
	}
	if team := decodeTestJSON[map[string]any](t, update); team["name"] != "Renamed" {
		t.Fatalf("updated team = %#v", team)
	}

	members := env.serve(env.s.handleListTeamMembers, env.request(http.MethodGet, "/api/auth/organization/list-team-members?teamId="+teamID, nil, "u1", nil))
	if members.Code != http.StatusOK || !strings.Contains(members.Body.String(), `"userId":"u1"`) {
		t.Fatalf("team members = %d %s", members.Code, members.Body.String())
	}

	if w := env.serve(env.s.handleAddTeamMember, env.request(http.MethodPost, "/api/auth/organization/add-team-member",
		strings.NewReader(`{"teamId":"`+teamID+`","userId":"u2"}`), "u1", nil)); w.Code != http.StatusOK {
		t.Fatalf("add member status = %d: %s", w.Code, w.Body.String())
	}
	if w := env.serve(env.s.handleAddTeamMember, env.request(http.MethodPost, "/api/auth/organization/add-team-member",
		strings.NewReader(`{"teamId":"`+teamID+`","userId":"u2"}`), "u1", nil)); w.Code != http.StatusConflict {
		t.Fatalf("duplicate add member status = %d", w.Code)
	}

	// A non-member cannot list the team's members.
	if w := env.serve(env.s.handleListTeamMembers, env.request(http.MethodGet, "/api/auth/organization/list-team-members?teamId="+teamID, nil, "u3", nil)); w.Code != http.StatusNotFound {
		t.Fatalf("non-member team members status = %d", w.Code)
	}

	remove := env.serve(env.s.handleRemoveTeam, env.request(http.MethodPost, "/api/auth/organization/remove-team",
		strings.NewReader(`{"teamId":"`+teamID+`"}`), "u1", nil))
	if remove.Code != http.StatusOK {
		t.Fatalf("remove team status = %d: %s", remove.Code, remove.Body.String())
	}
}

func TestCompatDevicePageValidatesCode(t *testing.T) {
	env := newStorageTestEnv(t)
	if w := env.serve(env.s.handleDevicePage, env.request(http.MethodGet, "/api/auth/device?user_code=ABCD", nil, "", nil)); w.Code != http.StatusBadRequest {
		t.Fatalf("unknown code status = %d", w.Code)
	}
	expires := time.Now().Add(time.Hour).UTC().Format("2006-01-02 15:04:05")
	env.exec(`insert into device_code (id, device_code, user_code, expires_at, status) values ('d1','secret','WXYZ','` + expires + `','pending')`)
	w := env.serve(env.s.handleDevicePage, env.request(http.MethodGet, "/api/auth/device?user_code=wxyz", nil, "", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"status":"pending"`) {
		t.Fatalf("pending code = %d %s", w.Code, w.Body.String())
	}
	env.exec(`update device_code set expires_at='2000-01-01 00:00:00' where id='d1'`)
	if w := env.serve(env.s.handleDevicePage, env.request(http.MethodGet, "/api/auth/device?user_code=WXYZ", nil, "", nil)); w.Code != http.StatusBadRequest {
		t.Fatalf("expired code status = %d", w.Code)
	}
}

func TestCompatCreateActivityRejectsComments(t *testing.T) {
	env := newStorageTestEnv(t)
	comment := env.serve(env.s.handleCreateActivity, env.request(http.MethodPost, "/api/activity/create",
		strings.NewReader(`{"taskId":"t1","message":"hello","type":"comment"}`), "u1", nil))
	if comment.Code != http.StatusBadRequest {
		t.Fatalf("comment activity status = %d", comment.Code)
	}
	created := env.serve(env.s.handleCreateActivity, env.request(http.MethodPost, "/api/activity/create",
		strings.NewReader(`{"taskId":"t1","message":"moved","type":"status_changed","eventData":{"oldStatus":"to-do","newStatus":"done"}}`), "u1", nil))
	if created.Code != http.StatusOK {
		t.Fatalf("create activity status = %d: %s", created.Code, created.Body.String())
	}
	activity := decodeTestJSON[map[string]any](t, created)
	if activity["type"] != "status_changed" || activity["taskId"] != "t1" {
		t.Fatalf("activity = %#v", activity)
	}
}

func TestCompatTaskDescriptionPaging(t *testing.T) {
	env := newStorageTestEnv(t)
	content := strings.Repeat("é", descriptionChunkRunes+2)
	env.exec(`update task set description=? where id='t1'`, content)
	first := env.serve(env.s.handleTaskDescription, env.request(http.MethodGet, "/api/task/t1/description", nil, "u1", map[string]string{"id": "t1"}))
	if first.Code != http.StatusOK {
		t.Fatalf("first page status = %d: %s", first.Code, first.Body.String())
	}
	page := decodeTestJSON[map[string]any](t, first)
	version, _ := page["version"].(string)
	next, _ := page["nextOffset"].(float64)
	if version == "" || next != descriptionChunkRunes {
		t.Fatalf("first page = %#v", page)
	}

	second := env.serve(env.s.handleTaskDescription, env.request(http.MethodGet, "/api/task/t1/description?offset="+itoa(int(next))+"&version="+version, nil, "u1", map[string]string{"id": "t1"}))
	if second.Code != http.StatusOK {
		t.Fatalf("second page status = %d: %s", second.Code, second.Body.String())
	}

	stale := env.serve(env.s.handleTaskDescription, env.request(http.MethodGet, "/api/task/t1/description?offset=0&version=1", nil, "u1", map[string]string{"id": "t1"}))
	if stale.Code != http.StatusConflict {
		t.Fatalf("stale version status = %d", stale.Code)
	}
}

func TestCompatBillingRequiresWorkspaceMembership(t *testing.T) {
	env := newStorageTestEnv(t)
	if w := env.serve(env.s.handleWorkspaceBilling, env.request(http.MethodGet, "/api/billing/w1", nil, "u1", map[string]string{"workspaceId": "w1"})); w.Code != http.StatusOK {
		t.Fatalf("member billing status = %d: %s", w.Code, w.Body.String())
	}
	if w := env.serve(env.s.handleWorkspaceBilling, env.request(http.MethodGet, "/api/billing/w1", nil, "u3", map[string]string{"workspaceId": "w1"})); w.Code != http.StatusNotFound {
		t.Fatalf("non-member billing status = %d", w.Code)
	}
}

func TestCompatLeaveOrganizationGuardsLastOwner(t *testing.T) {
	env := newStorageTestEnv(t)
	env.exec(`update workspace_member set role='owner' where id='m1'`)
	last := env.serve(env.s.handleLeaveOrganization, env.request(http.MethodPost, "/api/auth/organization/leave",
		strings.NewReader(`{"organizationId":"w1"}`), "u1", nil))
	if last.Code != http.StatusBadRequest {
		t.Fatalf("last owner leave status = %d: %s", last.Code, last.Body.String())
	}
	env.exec(`update workspace_member set role='owner' where id='m2'`)
	ok := env.serve(env.s.handleLeaveOrganization, env.request(http.MethodPost, "/api/auth/organization/leave",
		strings.NewReader(`{"organizationId":"w1"}`), "u1", nil))
	if ok.Code != http.StatusOK {
		t.Fatalf("owner leave status = %d: %s", ok.Code, ok.Body.String())
	}
	var remaining int
	if err := env.db.Pool.QueryRow(t.Context(), `select count(*) from workspace_member where user_id='u1'`).Scan(&remaining); err != nil || remaining != 0 {
		t.Fatalf("remaining membership = %d, %v", remaining, err)
	}
}

func TestCompatTangledWebhookSignature(t *testing.T) {
	env := newStorageTestEnv(t)
	env.exec(`insert into integration (id, project_id, type, config) values ('i1','p1','tangled',?)`, `{"webhookSecret":"s3cret"}`)
	body := `{"ref":"main","repository":{"full_name":"repo"}}`

	request := func(integrationID, signature string) *http.Request {
		r := env.request(http.MethodPost, "/api/tangled-integration/webhook/"+integrationID, strings.NewReader(body), "", map[string]string{"integrationId": integrationID})
		if signature != "" {
			r.Header.Set("X-Tangled-Signature-256", signature)
		}
		return r
	}
	sign := func(secret string) string {
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte(body))
		return "sha256=" + hex.EncodeToString(mac.Sum(nil))
	}

	if w := env.serve(env.s.handleTangledWebhook, request("i1", sign("s3cret"))); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"skipped"`) {
		t.Fatalf("valid webhook = %d %s", w.Code, w.Body.String())
	}
	if w := env.serve(env.s.handleTangledWebhook, request("i1", sign("wrong"))); w.Code != http.StatusUnauthorized {
		t.Fatalf("invalid signature status = %d", w.Code)
	}
	if w := env.serve(env.s.handleTangledWebhook, request("i1", "")); w.Code != http.StatusUnauthorized {
		t.Fatalf("missing signature status = %d", w.Code)
	}
	if w := env.serve(env.s.handleTangledWebhook, request("missing", sign("s3cret"))); w.Code != http.StatusNotFound {
		t.Fatalf("missing integration status = %d", w.Code)
	}
}
