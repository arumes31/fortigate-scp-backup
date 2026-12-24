package web

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"

	"github.com/arumes31/fortigate-scp-backup/internal/models"
	"github.com/arumes31/fortigate-scp-backup/internal/session"
)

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
	if code, _ := mcpCall(t, srv, "fsmcp_x", "list_firewalls", "{}"); code != http.StatusNotFound {
		t.Fatalf("/mcp without MCP_ENABLED = %d, want 404", code)
	}
	srv.cfg.MCPEnabled = true
	if err := os.WriteFile(filepath.Join(srv.cfg.BackupDir, "1", "2026-07-08_00-00-00.conf"), []byte(mcpVIPConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	activity := []string{}
	srv.store = fwStore{fakeStore{activity: &activity}}
	token, err := srv.mcpCreateToken("alice", "laptop", 30)
	if err != nil {
		t.Fatal(err)
	}

	for _, bad := range []string{"", "wrong", mcpTokenPrefix + "unknown"} {
		if code, _ := mcpCall(t, srv, bad, "list_firewalls", "{}"); code != http.StatusUnauthorized {
			t.Fatalf("token %q = %d, want 401", bad, code)
		}
	}
	srv.cfg.MCPAllowedCIDRs = "203.0.113.0/24"
	if code, _ := mcpCall(t, srv, token, "list_firewalls", "{}"); code != http.StatusForbidden {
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
		code, body := mcpCall(t, srv, token, tc.tool, tc.args)
		if code != http.StatusOK || !strings.Contains(body, tc.want) || (tc.reject != "" && strings.Contains(body, tc.reject)) {
			t.Errorf("%s %s = %d %s\nwant substring %q, without %q", tc.tool, tc.args, code, body, tc.want, tc.reject)
		}
	}
	if len(activity) == 0 || !strings.Contains(activity[0], "actor=alice") {
		t.Errorf("tool calls must be logged under the token owner, got %v", activity)
	}

	// Action tools: announced as non-read-only, and they validate their target.
	listTools := func() []byte {
		req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		srv.Routes().ServeHTTP(rec, req)
		return rec.Body.Bytes()
	}
	srv.cfg.MCPWriteTools = false
	if body := string(listTools()); strings.Contains(body, "trigger_backup") || !strings.Contains(body, "search_port_forwardings") {
		t.Errorf("MCP_WRITE_TOOLS=false must hide only the action tools: %s", body)
	}
	srv.cfg.MCPWriteTools = true
	listBody := listTools()
	var listed struct {
		Result struct {
			Tools []struct {
				Name        string `json:"name"`
				Annotations struct {
					ReadOnly bool `json:"readOnlyHint"`
				} `json:"annotations"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(listBody, &listed); err != nil || len(listed.Result.Tools) != 15 {
		t.Fatalf("tools/list = %d tools, err %v: %s", len(listed.Result.Tools), err, string(listBody))
	}
	actions := map[string]bool{"trigger_backup": true, "retry_failed_backups": true, "test_connection": true, "refresh_licenses": true, "refresh_ipam": true}
	for _, tool := range listed.Result.Tools {
		if tool.Annotations.ReadOnly == actions[tool.Name] {
			t.Errorf("tool %s readOnlyHint = %t", tool.Name, tool.Annotations.ReadOnly)
		}
	}
	for _, tc := range [][3]string{
		{"trigger_backup", `{"firewall_id":99}`, "not found"},
		{"refresh_licenses", `{"firewall_id":99}`, "not found"},
		{"retry_failed_backups", `{}`, `\"queued\":0`},
	} {
		if code, body := mcpCall(t, srv, token, tc[0], tc[1]); code != http.StatusOK || !strings.Contains(body, tc[2]) {
			t.Errorf("%s = %d %s, want %q", tc[0], code, body, tc[2])
		}
	}

	// A second search is served from the cache until a newer backup arrives.
	fwDir := filepath.Join(srv.cfg.BackupDir, "1")
	if err := os.WriteFile(filepath.Join(fwDir, "2026-07-08_00-00-00.conf"), []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, body := mcpCall(t, srv, token, "search_port_forwardings", `{"query":"8443"}`); !strings.Contains(body, "10.0.0.5:443") {
		t.Errorf("unchanged backup must be answered from the cache: %s", body)
	}
	newer := filepath.Join(fwDir, "2026-07-09_00-00-00.conf")
	if err := os.WriteFile(newer, []byte(strings.ReplaceAll(mcpVIPConfig, "10.0.0.5", "10.0.0.77")), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(newer, time.Now().Add(time.Hour), time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, body := mcpCall(t, srv, token, "search_port_forwardings", `{"query":"8443"}`); !strings.Contains(body, "10.0.0.77:443") {
		t.Errorf("a newer backup must invalidate the cache: %s", body)
	}

	// An expired token stops working without being revoked.
	db, _ := srv.insightsDB()
	if _, err := db.Exec(`UPDATE mcp_tokens SET expires_at = '2020-01-01T00:00:00Z'`); err != nil {
		t.Fatal(err)
	}
	if code, _ := mcpCall(t, srv, token, "list_firewalls", "{}"); code != http.StatusUnauthorized {
		t.Fatalf("expired token = %d, want 401", code)
	}
}

func TestMCPEntraToken(t *testing.T) {
	const tenant, client = "11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"
	issuer := "https://login.microsoftonline.com/" + tenant + "/v2.0"
	srv := testServerData(t)
	srv.cfg.MCPEnabled, srv.cfg.MCPPublicURL = true, "https://fortisafe.example.com"
	srv.cfg.MCPEntraTenantID, srv.cfg.MCPEntraClientID, srv.cfg.MCPEntraScope = tenant, client, "mcp.access"
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	srv.mcpEntra = oidc.NewVerifier(issuer, &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{key.Public()}}, &oidc.Config{ClientID: client})
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, nil)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(claims map[string]any) string {
		payload, _ := json.Marshal(claims)
		signed, err := signer.Sign(payload)
		if err != nil {
			t.Fatal(err)
		}
		compact, _ := signed.CompactSerialize()
		return compact
	}
	exp := time.Now().Add(time.Hour).Unix()
	valid := map[string]any{"iss": issuer, "aud": client, "exp": exp, "scp": "mcp.access", "roles": []string{mcpEntraOperatorRole}, "preferred_username": "bob@example.com"}
	if code, body := mcpCall(t, srv, sign(valid), "list_firewalls", "{}"); code != http.StatusOK {
		t.Fatalf("valid Entra token = %d %s", code, body)
	}
	for name, change := range map[string][2]any{
		"other audience": {"aud", "33333333-3333-3333-3333-333333333333"},
		"other tenant":   {"iss", "https://login.microsoftonline.com/44444444-4444-4444-4444-444444444444/v2.0"},
		"missing scope":  {"scp", "other.scope"},
		"missing roles":  {"roles", nil},
		"viewer role":    {"roles", []string{"FortiSafe.Viewer"}},
		"wrong case":     {"roles", []string{"fortisafe.mcp.operator"}},
		"expired":        {"exp", time.Now().Add(-time.Hour).Unix()},
	} {
		claims := map[string]any{}
		for k, v := range valid {
			claims[k] = v
		}
		claims[change[0].(string)] = change[1]
		if code, _ := mcpCall(t, srv, sign(claims), "list_firewalls", "{}"); code != http.StatusUnauthorized {
			t.Errorf("%s = %d, want 401", name, code)
		}
	}

	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/.well-known/oauth-protected-resource", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), issuer) || !strings.Contains(rec.Body.String(), "api://"+client+"/mcp.access") {
		t.Errorf("resource metadata = %d %s", rec.Code, rec.Body.String())
	}
}

func TestMCPAccessPage(t *testing.T) {
	srv := testServerData(t)
	srv.cfg.MCPEnabled = true
	page := func(method, lang string, form url.Values, user session.Data) string {
		req := httptest.NewRequest(method, "/mcp_access", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: "lang", Value: lang})
		rec := httptest.NewRecorder()
		srv.handleMCPAccess(rec, req.WithContext(session.WithTestUser(req.Context(), user)))
		return rec.Body.String()
	}
	alice := session.Data{LoggedIn: true, Username: "alice", Role: models.RoleOperator}
	created := page(http.MethodPost, "en", url.Values{"name": {"ws-seven"}, "days": {"30"}}, alice)
	if !strings.Contains(created, mcpTokenPrefix) || !strings.Contains(created, "claude mcp add --transport http fortisafe") {
		t.Fatalf("created page lacks the one-time token or the guide: %s", created)
	}
	listed := page(http.MethodGet, "en", nil, alice)
	if strings.Contains(listed, mcpTokenPrefix) || !strings.Contains(listed, "ws-seven") {
		t.Errorf("list must show the token name but never the token again")
	}
	if other := page(http.MethodGet, "en", nil, session.Data{LoggedIn: true, Username: "bob", Role: models.RoleOperator}); strings.Contains(other, "ws-seven") {
		t.Errorf("operators must not see other users' tokens")
	}
	if admin := page(http.MethodGet, "en", nil, session.Data{LoggedIn: true, Username: "admin", Role: models.RoleAdmin}); !strings.Contains(admin, "ws-seven") {
		t.Errorf("admins must see every token")
	}

	// Revocation is limited to the owner (or an admin).
	revoke := func(user session.Data) {
		req := httptest.NewRequest(http.MethodPost, "/mcp_access/revoke", strings.NewReader("id=1"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		srv.handleMCPTokenRevoke(httptest.NewRecorder(), req.WithContext(session.WithTestUser(req.Context(), user)))
	}
	revoke(session.Data{LoggedIn: true, Username: "bob", Role: models.RoleOperator})
	if !strings.Contains(page(http.MethodGet, "en", nil, alice), "ws-seven") {
		t.Fatalf("another operator revoked alice's token")
	}
	revoke(alice)
	if strings.Contains(page(http.MethodGet, "en", nil, alice), "ws-seven") {
		t.Errorf("owner could not revoke the token")
	}

	// The per-user limit holds, and a viewer sign-in revokes the user's tokens.
	var last string
	for i := 0; i < mcpTokensPerUser; i++ {
		if last, _ = srv.mcpCreateToken("carol", "t", 30); last == "" {
			t.Fatalf("token %d of %d was rejected", i+1, mcpTokensPerUser)
		}
	}
	if extra, err := srv.mcpCreateToken("carol", "t", 30); err == nil || extra != "" {
		t.Errorf("token beyond the limit was issued")
	}
	if _, err := srv.mcpVerifyPersonalToken(last); err != nil {
		t.Fatalf("fresh token rejected: %v", err)
	}
	srv.mcpRevokeUserTokens("carol")
	if _, err := srv.mcpVerifyPersonalToken(last); err == nil {
		t.Errorf("token survived the owner's demotion to viewer")
	}

	viewer := httptest.NewRequest(http.MethodGet, "/mcp_access", nil)
	if viewerMayAccess(viewer) {
		t.Errorf("viewers must not reach the MCP access page")
	}
}
