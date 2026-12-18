package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// addWorkspaceUser adds a user with the given workspace role.
func addWorkspaceUser(t *testing.T, env *storageTestEnv, id, role string) {
	t.Helper()
	env.exec(`insert into "user" (id, name, email, email_verified) values ($1,$2,$3,1)`, id, id, id+"@example.com")
	env.exec(`insert into workspace_member (id, workspace_id, user_id, role, joined_at) values ($1,'w1',$2,$3,now())`, "m-"+id, id, role)
}

// TestMutationPermissionsStoredRoles exercises the role payloads the real app
// seeds (owner/admin/member/viewer) through defaultRolePayloads.
func TestMutationPermissionsStoredRoles(t *testing.T) {
	env := newStorageTestEnv(t)
	env.s.seedWorkspaceRoles(context.Background(), "w1")
	addWorkspaceUser(t, env, "u4", "viewer")
	addWorkspaceUser(t, env, "u5", "owner")
	env.exec(`insert into "column" (id, project_id, name, slug, position, is_final) values ('c1','p1','To Do','to-do',0,0)`)
	env.exec(`insert into task (id, project_id, title, number) values ('t2','p1','Second',2)`)
	env.exec(`update project set last_task_number=2 where id='p1'`)
	env.exec(`insert into project (id, workspace_id, slug, name) values ('p3','w1','third','Third')`)

	createTaskBody := `{"title":"New task","status":"to-do"}`
	cases := []struct {
		name    string
		handler http.HandlerFunc
		req     func(user string) *http.Request
		user    string
		want    int
	}{
		{
			name:    "viewer cannot create task",
			handler: env.s.handleCreateTask,
			req: func(user string) *http.Request {
				return env.request(http.MethodPost, "/api/task/p1", strings.NewReader(createTaskBody), user, map[string]string{"projectId": "p1"})
			},
			user: "u4", want: http.StatusForbidden,
		},
		{
			name:    "member can create task",
			handler: env.s.handleCreateTask,
			req: func(user string) *http.Request {
				return env.request(http.MethodPost, "/api/task/p1", strings.NewReader(createTaskBody), user, map[string]string{"projectId": "p1"})
			},
			user: "u2", want: http.StatusOK,
		},
		{
			name:    "viewer cannot update task",
			handler: env.s.handleUpdateTask,
			req: func(user string) *http.Request {
				return env.request(http.MethodPatch, "/api/task/t1", strings.NewReader(`{"title":"Changed"}`), user, map[string]string{"id": "t1"})
			},
			user: "u4", want: http.StatusForbidden,
		},
		{
			name:    "member can update task",
			handler: env.s.handleUpdateTask,
			req: func(user string) *http.Request {
				return env.request(http.MethodPatch, "/api/task/t1", strings.NewReader(`{"title":"Changed"}`), user, map[string]string{"id": "t1"})
			},
			user: "u2", want: http.StatusOK,
		},
		{
			name:    "member cannot delete task",
			handler: env.s.handleDeleteTask,
			req: func(user string) *http.Request {
				return env.request(http.MethodDelete, "/api/task/t1", nil, user, map[string]string{"id": "t1"})
			},
			user: "u2", want: http.StatusForbidden,
		},
		{
			name:    "viewer cannot delete task",
			handler: env.s.handleDeleteTask,
			req: func(user string) *http.Request {
				return env.request(http.MethodDelete, "/api/task/t1", nil, user, map[string]string{"id": "t1"})
			},
			user: "u4", want: http.StatusForbidden,
		},
		{
			name:    "member cannot change assignee",
			handler: env.s.handleUpdateAssignee,
			req: func(user string) *http.Request {
				return env.request(http.MethodPut, "/api/task/assignee/t1", strings.NewReader(`{"userId":"u2"}`), user, map[string]string{"id": "t1"})
			},
			user: "u2", want: http.StatusForbidden,
		},
		{
			name:    "member cannot bulk delete",
			handler: env.s.handleBulkUpdate,
			req: func(user string) *http.Request {
				return env.request(http.MethodPatch, "/api/task/bulk", strings.NewReader(`{"taskIds":["t1"],"operation":"delete"}`), user, nil)
			},
			user: "u2", want: http.StatusForbidden,
		},
		{
			name:    "member can bulk update status",
			handler: env.s.handleBulkUpdate,
			req: func(user string) *http.Request {
				return env.request(http.MethodPatch, "/api/task/bulk", strings.NewReader(`{"taskIds":["t1"],"operation":"updateStatus","value":"to-do"}`), user, nil)
			},
			user: "u2", want: http.StatusOK,
		},
		{
			name:    "member cannot create column",
			handler: env.s.handleCreateColumn,
			req: func(user string) *http.Request {
				return env.request(http.MethodPost, "/api/column/p1", strings.NewReader(`{"name":"Review"}`), user, map[string]string{"projectId": "p1"})
			},
			user: "u2", want: http.StatusForbidden,
		},
		{
			name:    "admin can create column",
			handler: env.s.handleCreateColumn,
			req: func(user string) *http.Request {
				return env.request(http.MethodPost, "/api/column/p1", strings.NewReader(`{"name":"Review"}`), user, map[string]string{"projectId": "p1"})
			},
			user: "u1", want: http.StatusOK,
		},
		{
			name:    "viewer cannot create label",
			handler: env.s.handleCreateLabel,
			req: func(user string) *http.Request {
				return env.request(http.MethodPost, "/api/label", strings.NewReader(`{"name":"Bug","color":"#f00","workspaceId":"w1"}`), user, nil)
			},
			user: "u4", want: http.StatusForbidden,
		},
		{
			name:    "member can create label",
			handler: env.s.handleCreateLabel,
			req: func(user string) *http.Request {
				return env.request(http.MethodPost, "/api/label", strings.NewReader(`{"name":"Feature","color":"#0f0","workspaceId":"w1"}`), user, nil)
			},
			user: "u2", want: http.StatusOK,
		},
		{
			name:    "member cannot create custom field",
			handler: env.s.handleCreateCustomField,
			req: func(user string) *http.Request {
				return env.request(http.MethodPost, "/api/custom-field", strings.NewReader(`{"projectId":"p1","name":"Severity","type":"text"}`), user, nil)
			},
			user: "u2", want: http.StatusForbidden,
		},
		{
			name:    "viewer cannot create time entry",
			handler: env.s.handleCreateTimeEntry,
			req: func(user string) *http.Request {
				return env.request(http.MethodPost, "/api/time-entry", strings.NewReader(`{"taskId":"t1","startTime":"2026-01-01T00:00:00Z"}`), user, nil)
			},
			user: "u4", want: http.StatusForbidden,
		},
		{
			name:    "member can create time entry",
			handler: env.s.handleCreateTimeEntry,
			req: func(user string) *http.Request {
				return env.request(http.MethodPost, "/api/time-entry", strings.NewReader(`{"taskId":"t1","startTime":"2026-01-01T00:00:00Z"}`), user, nil)
			},
			user: "u2", want: http.StatusOK,
		},
		{
			name:    "viewer cannot create relation",
			handler: env.s.handleCreateRelation,
			req: func(user string) *http.Request {
				return env.request(http.MethodPost, "/api/task-relation", strings.NewReader(`{"sourceTaskId":"t1","targetTaskId":"t2","relationType":"related"}`), user, nil)
			},
			user: "u4", want: http.StatusForbidden,
		},
		{
			name:    "member can create relation",
			handler: env.s.handleCreateRelation,
			req: func(user string) *http.Request {
				return env.request(http.MethodPost, "/api/task-relation", strings.NewReader(`{"sourceTaskId":"t1","targetTaskId":"t2","relationType":"blocks"}`), user, nil)
			},
			user: "u2", want: http.StatusOK,
		},
		{
			name:    "member cannot create calendar feed",
			handler: env.s.handleCreateCalendarFeed,
			req: func(user string) *http.Request {
				return env.request(http.MethodPost, "/api/calendar-feed/project/p1", strings.NewReader(`{"labelIds":[],"timeZone":"UTC"}`), user, map[string]string{"projectId": "p1"})
			},
			user: "u2", want: http.StatusForbidden,
		},
		{
			name:    "admin can create calendar feed",
			handler: env.s.handleCreateCalendarFeed,
			req: func(user string) *http.Request {
				return env.request(http.MethodPost, "/api/calendar-feed/project/p1", strings.NewReader(`{"labelIds":[],"timeZone":"UTC"}`), user, map[string]string{"projectId": "p1"})
			},
			user: "u1", want: http.StatusCreated,
		},
		{
			name:    "member cannot update project",
			handler: env.s.handleUpdateProject,
			req: func(user string) *http.Request {
				return env.request(http.MethodPut, "/api/project/p1", strings.NewReader(`{"name":"Renamed"}`), user, map[string]string{"projectId": "p1"})
			},
			user: "u2", want: http.StatusForbidden,
		},
		{
			name:    "owner can update project",
			handler: env.s.handleUpdateProject,
			req: func(user string) *http.Request {
				return env.request(http.MethodPut, "/api/project/p1", strings.NewReader(`{"name":"Renamed by owner"}`), user, map[string]string{"projectId": "p1"})
			},
			user: "u5", want: http.StatusOK,
		},
		{
			name:    "member cannot delete project",
			handler: env.s.handleDeleteProject,
			req: func(user string) *http.Request {
				return env.request(http.MethodDelete, "/api/project/p3", nil, user, map[string]string{"projectId": "p3"})
			},
			user: "u2", want: http.StatusForbidden,
		},
		{
			name:    "admin can delete project",
			handler: env.s.handleDeleteProject,
			req: func(user string) *http.Request {
				return env.request(http.MethodDelete, "/api/project/p3", nil, user, map[string]string{"projectId": "p3"})
			},
			user: "u1", want: http.StatusOK,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := env.serve(tc.handler, tc.req(tc.user))
			if w.Code != tc.want {
				t.Fatalf("status = %d, want %d (body %s)", w.Code, tc.want, w.Body.String())
			}
		})
	}

	// The denied deletes above must not have removed the task.
	var count int
	if err := env.db.Pool.QueryRow(t.Context(), `select count(*) from task where id='t1'`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("task t1 count = %d, err = %v", count, err)
	}
}

// TestMutationPermissionsBuiltinFallback covers workspaces whose role rows
// have not been seeded: the compiled-in defaults still decide access.
func TestMutationPermissionsBuiltinFallback(t *testing.T) {
	env := newStorageTestEnv(t)
	addWorkspaceUser(t, env, "u4", "viewer")
	env.exec(`insert into "column" (id, project_id, name, slug, position, is_final) values ('c1','p1','To Do','to-do',0,0)`)
	env.exec(`update project set last_task_number=1 where id='p1'`)

	if w := env.serve(env.s.handleCreateTask, env.request(http.MethodPost, "/api/task/p1", strings.NewReader(`{"title":"Viewer task","status":"to-do"}`), "u4", map[string]string{"projectId": "p1"})); w.Code != http.StatusForbidden {
		t.Fatalf("viewer create task = %d: %s", w.Code, w.Body.String())
	}
	if w := env.serve(env.s.handleCreateTask, env.request(http.MethodPost, "/api/task/p1", strings.NewReader(`{"title":"Member task","status":"to-do"}`), "u2", map[string]string{"projectId": "p1"})); w.Code != http.StatusOK {
		t.Fatalf("member create task = %d: %s", w.Code, w.Body.String())
	}
	if w := env.serve(env.s.handleCreateProject, env.request(http.MethodPost, "/api/project", strings.NewReader(`{"name":"Viewer project","workspaceId":"w1"}`), "u4", nil)); w.Code != http.StatusForbidden {
		t.Fatalf("viewer create project = %d: %s", w.Code, w.Body.String())
	}
	if w := env.serve(env.s.handleCreateProject, env.request(http.MethodPost, "/api/project", strings.NewReader(`{"name":"Member project","workspaceId":"w1"}`), "u2", nil)); w.Code != http.StatusOK {
		t.Fatalf("member create project = %d: %s", w.Code, w.Body.String())
	}
}

// doJSON sends a request through the real router with a cookie session.
func doJSON(t *testing.T, c *http.Client, method, url string, body any) (*http.Response, []byte) {
	t.Helper()
	var reader *bytes.Reader
	if body == nil {
		reader = bytes.NewReader(nil)
	} else {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal %s %s: %v", method, url, err)
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, url, reader)
	if err != nil {
		t.Fatalf("build %s %s: %v", method, url, err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(resp.Body); err != nil {
		t.Fatalf("read %s %s: %v", method, url, err)
	}
	return resp, buf.Bytes()
}

// TestMutationPermissionsHTTP drives the real router with cookie sessions, so
// workspace role seeding, session middleware and route wiring are exercised.
func TestMutationPermissionsHTTP(t *testing.T) {
	s := newSignupTestServer(t)
	owner, base := newSignupTestClient(t, s.Router())
	signUp(t, owner, base, "owner@example.com")

	resp, body := doJSON(t, owner, http.MethodPost, base+"/api/auth/organization/create", map[string]any{"name": "Team"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("create workspace: %d %s", resp.StatusCode, body)
	}
	var ws struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &ws); err != nil || ws.ID == "" {
		t.Fatalf("decode workspace %q: %v", body, err)
	}

	resp, body = doJSON(t, owner, http.MethodPost, base+"/api/project", map[string]any{"name": "Proj", "workspaceId": ws.ID})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("owner create project: %d %s", resp.StatusCode, body)
	}
	var project struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &project); err != nil || project.ID == "" {
		t.Fatalf("decode project %q: %v", body, err)
	}

	// A second and third account join the workspace as member and viewer.
	member, _ := newSignupTestClient(t, s.Router())
	signUp(t, member, base, "member@example.com")
	viewer, _ := newSignupTestClient(t, s.Router())
	signUp(t, viewer, base, "viewer@example.com")
	ctx := context.Background()
	for email, role := range map[string]string{"member@example.com": "member", "viewer@example.com": "viewer"} {
		var uid string
		if err := s.Pool.QueryRow(ctx, `select id from "user" where email=$1`, email).Scan(&uid); err != nil {
			t.Fatalf("find %s: %v", email, err)
		}
		if _, err := s.Pool.Exec(ctx, `insert into workspace_member (id, workspace_id, role, joined_at, user_id) values($1,$2,$3,now(),$4)`,
			newID(), ws.ID, role, uid); err != nil {
			t.Fatalf("add %s: %v", role, err)
		}
	}

	resp, body = doJSON(t, owner, http.MethodPost, base+"/api/column/"+project.ID, map[string]any{"name": "To Do"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("owner create column: %d %s", resp.StatusCode, body)
	}

	resp, body = doJSON(t, viewer, http.MethodPost, base+"/api/task/"+project.ID, map[string]any{"title": "Viewer task", "status": "to-do"})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("viewer create task: %d %s", resp.StatusCode, body)
	}
	resp, body = doJSON(t, member, http.MethodPost, base+"/api/task/"+project.ID, map[string]any{"title": "Member task", "status": "to-do"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("member create task: %d %s", resp.StatusCode, body)
	}
	var task struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &task); err != nil || task.ID == "" {
		t.Fatalf("decode task %q: %v", body, err)
	}
	resp, body = doJSON(t, viewer, http.MethodPatch, base+"/api/task/"+task.ID, map[string]any{"title": "Viewer edit"})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("viewer update task: %d %s", resp.StatusCode, body)
	}
	resp, body = doJSON(t, member, http.MethodPatch, base+"/api/task/"+task.ID, map[string]any{"title": "Member edit"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("member update task: %d %s", resp.StatusCode, body)
	}
	resp, body = doJSON(t, member, http.MethodDelete, base+"/api/task/"+task.ID, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("member delete task: %d %s", resp.StatusCode, body)
	}

	resp, body = doJSON(t, viewer, http.MethodPut, base+"/api/project/"+project.ID, map[string]any{"name": "Viewer"})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("viewer update project: %d %s", resp.StatusCode, body)
	}
	resp, body = doJSON(t, member, http.MethodPut, base+"/api/project/"+project.ID, map[string]any{"name": "Member"})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("member update project: %d %s", resp.StatusCode, body)
	}
	resp, body = doJSON(t, owner, http.MethodPut, base+"/api/project/"+project.ID, map[string]any{"name": "Owner"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("owner update project: %d %s", resp.StatusCode, body)
	}
	resp, body = doJSON(t, member, http.MethodDelete, base+"/api/project/"+project.ID, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("member delete project: %d %s", resp.StatusCode, body)
	}
	resp, body = doJSON(t, owner, http.MethodDelete, base+"/api/project/"+project.ID, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("owner delete project: %d %s", resp.StatusCode, body)
	}
}
