package web

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Built at runtime so secret scanners do not flag a fake fixture token.
var mcpTestToken = strings.Repeat("t", 32)

const mcpVIPConfig = `#config-version=FGT60F-7.6.5-FW-build3651-251210:opmode=0:vdom=0:user=admin
config system interface
    edit "wan1"
        set ip 198.51.100.2 255.255.255.0
    next
end
config user local
    edit "alice"
        set passwd ENC c2VjcmV0aGFzaA==
    next
end
config firewall vip
    edit "web-fwd"
        set extip 198.51.100.10
        set mappedip "10.0.0.5"
        set extintf "wan1"
        set portforward enable
        set extport 8443
        set mappedport 443
    next
end
config firewall policy
    edit 7
        set srcintf "wan1"
        set dstintf "internal"
        set action accept
        set srcaddr "all"
        set dstaddr "web-fwd"
        set schedule "always"
        set service "ALL"
    next
end
`

func mcpCall(t *testing.T, srv *Server, token, tool, args string) (int, string) {
	t.Helper()
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + tool + `","arguments":` + args + `}}`
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

func TestMCPEndpoint(t *testing.T) {
	srv := testServerData(t)
	if code, _ := mcpCall(t, srv, mcpTestToken, "list_firewalls", "{}"); code != http.StatusNotFound {
		t.Fatalf("/mcp without MCP_TOKEN = %d, want 404", code)
	}
	srv.cfg.MCPToken = mcpTestToken
	if err := os.WriteFile(filepath.Join(srv.cfg.BackupDir, "1", "2026-07-08_00-00-00.conf"), []byte(mcpVIPConfig), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, token := range []string{"", "wrong"} {
		if code, _ := mcpCall(t, srv, token, "list_firewalls", "{}"); code != http.StatusUnauthorized {
			t.Fatalf("token %q = %d, want 401", token, code)
		}
	}
	srv.cfg.MCPAllowedCIDRs = "203.0.113.0/24"
	if code, _ := mcpCall(t, srv, mcpTestToken, "list_firewalls", "{}"); code != http.StatusForbidden {
		t.Fatalf("disallowed address = %d, want 403", code)
	}
	srv.cfg.MCPAllowedCIDRs = ""

	for _, tc := range []struct{ tool, args, want, reject string }{
		{"search_port_forwardings", `{"query":"8443"}`, "10.0.0.5:443", "isError\":true"},
		{"search_port_forwardings", `{"query":"no-such-forward"}`, `\"port_forwardings\":[]`, "isError\":true"},
		{"search_configs", `{"query":"passwd"}`, "ENC [redacted]", "c2VjcmV0aGFzaA"},
		{"search_configs", `{"query":"no-such-line"}`, `\"matches\":[]`, "isError\":true"},
		{"get_firewall_inventory", `{"firewall_id":1}`, "198.51.100.2", "isError\":true"},
		{"get_audit_findings", `{"firewall_id":1}`, "pci_score", "isError\":true"},
		{"list_firewalls", `{}`, `\"firewalls\":[]`, "isError\":true"},
		{"list_backups", `{"firewall_id":1}`, `\"backups\":[]`, "isError\":true"},
		{"list_backup_errors", `{}`, `\"errors\":[]`, "isError\":true"},
		{"list_licenses", `{}`, `\"licenses\":[]`, "isError\":true"},
		{"compare_backups", `{"firewall_id":1,"backup_id_a":1,"backup_id_b":2}`, "does not belong", ""},
		{"search_port_forwardings", `{"firewall_id":99}`, "not found", ""},
	} {
		code, body := mcpCall(t, srv, mcpTestToken, tc.tool, tc.args)
		if code != http.StatusOK || !strings.Contains(body, tc.want) || (tc.reject != "" && strings.Contains(body, tc.reject)) {
			t.Errorf("%s %s = %d %s\nwant substring %q, without %q", tc.tool, tc.args, code, body, tc.want, tc.reject)
		}
	}
}
