package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMCPGraylogTools(t *testing.T) {
	var query, rangeSec string
	graylog := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if user, _, ok := r.BasicAuth(); !ok || user != "graylog-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		query, rangeSec = r.URL.Query().Get("query"), r.URL.Query().Get("range")
		_, _ = w.Write([]byte(`{"messages":[{"message":{"timestamp":"2026-07-08T10:00:00.000Z","source":"fw1","mac":"aa:bb:cc:dd:ee:ff","msg":"set passwd ENC c2VjcmV0aGFzaA","message":"raw line","gl2_source_node":"n1","empty":""}}]}`))
	}))
	defer graylog.Close()

	srv := testServerData(t)
	srv.cfg.MCPEnabled = true
	activity := []string{}
	srv.store = fwStore{fakeStore{activity: &activity}}
	token, err := srv.mcpCreateToken("alice", "ws-seven", 30)
	if err != nil {
		t.Fatal(err)
	}
	srv.cfg.GraylogURL, srv.cfg.GraylogToken = graylog.URL, "graylog-token"
	if _, body := mcpCall(t, srv, token, "search_logs", `{"query":"x"}`); strings.Contains(body, `rows`) {
		t.Fatalf("Graylog tools must be off without MCP_GRAYLOG_TOOLS: %s", body)
	}
	srv.cfg.MCPGraylogTools = true

	for _, tc := range []struct {
		tool, args, wantQuery, wantRange, wantBody, reject string
	}{
		{"search_logs", `{"query":"action:deny"}`, `action:deny`, "86400", `raw line`, "gl2_source_node"},
		{"search_logs", `{"query":"action:deny","firewall_id":1,"hours":99999}`, `source:"`, "2592000", "ENC [redacted]", "c2VjcmV0aGFzaA"},
		{"get_client_history", `{"client":"AA-BB-CC-DD-EE-FF","days":2}`, `macaddr:"aa:bb:cc:dd:ee:ff") AND NOT type:"traffic"`, "172800", `aa:bb:cc:dd:ee:ff`, "raw line"},
		{"get_client_history", `{"client":"10.0.0.5"}`, `assignedip:"10.0.0.5"`, "86400", `rows`, "isError\":true"},
		{"get_user_history", `{"user":"bob\" OR source:\"x","days":99}`, `xauthuser:"bob\" OR source:\"x"`, "2592000", `rows`, "isError\":true"},
		{"find_device", `{"query":"aabb.ccdd.eeff"}`, `mac:"aa:bb:cc:dd:ee:ff"`, "86400", "not in the stored inventory", "isError\":true"},
		{"list_network_issues", `{"firewall_id":1}`, `source:"`, "86400", `\"issues\":[`, "isError\":true"},
	} {
		query, rangeSec = "", ""
		code, body := mcpCall(t, srv, token, tc.tool, tc.args)
		if code != http.StatusOK || !strings.Contains(body, tc.wantBody) || strings.Contains(body, tc.reject) ||
			!strings.Contains(query, tc.wantQuery) || rangeSec != tc.wantRange {
			t.Errorf("%s %s = %d %s\nquery %q range %s; want query part %q range %s body part %q without %q",
				tc.tool, tc.args, code, body, query, rangeSec, tc.wantQuery, tc.wantRange, tc.wantBody, tc.reject)
		}
	}

	query = ""
	for _, tc := range [][3]string{
		{"get_client_history", `{"client":"printer"}`, "MAC address or an IP"},
		{"find_device", `{"query":"printer"}`, "needs a MAC or IP"},
		{"list_network_issues", `{}`, "stored issues only"},
	} {
		if _, body := mcpCall(t, srv, token, tc[0], tc[1]); !strings.Contains(body, tc[2]) || query != "" {
			t.Errorf("%s %s = %s (graylog query %q), want %q and no Graylog call", tc[0], tc[1], body, query, tc[2])
		}
	}
	srv.cfg.GraylogToken = "wrong"
	if _, body := mcpCall(t, srv, token, "search_logs", `{"query":"x"}`); !strings.Contains(body, "HTTP 401") {
		t.Errorf("a Graylog failure must be reported: %s", body)
	}
}
