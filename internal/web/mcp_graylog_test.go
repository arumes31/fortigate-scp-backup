package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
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
		if r.URL.Path == "/api/search/aggregate" {
			var body struct {
				Query     string
				Timerange struct{ Range int }
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			query, rangeSec = body.Query, strconv.Itoa(body.Timerange.Range)
			_, _ = w.Write([]byte(`{"schema":[{"column_type":"grouping","field":"source"},{"column_type":"grouping","field":"action"},{"column_type":"metric","function":"count"},{"column_type":"metric","function":"latest","field":"timestamp"}],"datarows":[["fw1 ENC c2VjcmV0aGFzaA","deny",42,"2026-07-08T10:00:00.000Z"]]}`))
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
		{"get_log_events", `{"category":"vpn_issues","firewall_id":1,"contains":"to-hq\" OR x","days":7}`, `action:"tunnel-down"`, "604800", `rows`, "isError\":true"},
		{"get_log_events", `{"category":"denied_traffic","contains":"10.0.0.5"}`, `(type:"traffic" AND action:"deny") AND "10.0.0.5"`, "86400", `rows`, "isError\":true"},
		{"trace_ip", `{"ip":"203.0.113.9","days":3}`, `dstip:"203.0.113.9"`, "259200", `\"action\":\"deny\",\"count\":42`, "c2VjcmV0aGFzaA"},
		{"summarize_logs", `{"category":"denied_traffic","group_by":["srcip","dstport"],"firewall_id":1,"days":7}`, `AND (type:"traffic" AND action:"deny")`, "604800", `\"count\":42`, "isError\":true"},
		{"summarize_logs", `{"query":"subtype:vpn","contains":"alice","group_by":["user"]}`, `(subtype:vpn) AND "alice"`, "86400", `\"count\":42`, "c2VjcmV0aGFzaA"},
		{"get_log_events", `{"category":"ips"}`, `subtype:"ips"`, "86400", `rows`, "isError\":true"},
		{"get_config_changes", `{"firewall":"FW1","hours":168,"contains":"firewall.policy"}`, `AND ((type:"event" AND subtype:"system" AND cfgpath:*) AND "firewall.policy")`, "604800", `\"source\":\"fw1\"`, "aa:bb:cc:dd:ee:ff"},
		{"get_config_changes", `{}`, `cfgpath:*`, "86400", `rows`, "isError\":true"},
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
		{"trace_ip", `{"ip":"not-an-ip"}`, "must be an IP address"},
		{"get_config_changes", `{"firewall":"no-such-fw"}`, "matches 0 firewalls"},
		{"summarize_logs", `{"category":"vpn","group_by":["user\" OR x"]}`, "invalid field name"},
		{"summarize_logs", `{"group_by":["user"]}`, "category or query is required"},
		{"get_log_events", `{"category":"nope"}`, "category must be one of: admin_logins, antivirus"},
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
