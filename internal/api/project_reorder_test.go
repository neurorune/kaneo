package api

import (
	"net/http"
	"strings"
	"testing"
)

func TestReorderProjectsAcceptsQueryWorkspaceID(t *testing.T) {
	env := newStorageTestEnv(t)
	env.exec(`update project set position=0 where id='p1'`)
	env.exec(`update project set position=1 where id='p2'`)
	env.exec(`insert into project (id, workspace_id, slug, name, position) values ('p3','w1','third','Third',2)`)

	body := `{"projects":[{"id":"p2","position":0},{"id":"p1","position":1},{"id":"p3","position":2}]}`
	req := env.request(http.MethodPut, "/api/project/reorder?workspaceId=w1", strings.NewReader(body), "u1", nil)
	w := env.serve(env.s.handleReorderProjects, req)
	if w.Code != http.StatusOK {
		t.Fatalf("reorder status=%d body=%s", w.Code, w.Body.String())
	}
	rows, err := env.db.Pool.Query(req.Context(), `select id from project where workspace_id='w1' order by position, created_at, id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		got = append(got, id)
	}
	if strings.Join(got, ",") != "p2,p1,p3" {
		t.Fatalf("project order = %v, want [p2 p1 p3]", got)
	}
}
