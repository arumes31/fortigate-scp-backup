package web

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"

	"github.com/arumes31/fortigate-scp-backup/internal/models"
)

// Personal MCP access tokens: created by a signed-in operator on the MCP
// access page, shown once, stored only as a SHA-256 hash.

const (
	mcpTokenPrefix      = "fsmcp_"
	mcpTokenDefaultDays = 90
	mcpTokensPerUser    = 10
)

// mcpTokenLifetimes are the expiry choices offered in the UI (days).
var mcpTokenLifetimes = map[int]bool{30: true, 90: true, 365: true}

func mcpTokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// mcpCreateToken stores a new token for username and returns its one-time
// plaintext.
func (s *Server) mcpCreateToken(username, name string, days int) (string, error) {
	db, err := s.insightsDB()
	if err != nil {
		return "", errors.New("token store unavailable")
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", errors.New("token generation failed")
	}
	token := mcpTokenPrefix + hex.EncodeToString(buf)
	now := time.Now().UTC()
	// One statement enforces the per-user limit, so concurrent requests
	// cannot both pass a separate count check.
	result, err := db.Exec(`INSERT INTO mcp_tokens (username, name, token_hash, created_at, expires_at)
		SELECT ?, ?, ?, ?, ? WHERE (SELECT COUNT(*) FROM mcp_tokens WHERE username = ?) < ?`,
		username, name, mcpTokenHash(token), now.Format(time.RFC3339), now.AddDate(0, 0, days).Format(time.RFC3339),
		username, mcpTokensPerUser)
	if err != nil {
		return "", errors.New("failed to store token")
	}
	if inserted, _ := result.RowsAffected(); inserted == 0 {
		return "", fmt.Errorf("token limit reached (%d); revoke one first", mcpTokensPerUser)
	}
	return token, nil
}

// mcpRevokeUserTokens deletes every token of a user who signed in as a
// read-only viewer (a RADIUS user who lost the operator group): tokens must
// not outlive the operator access they were created with.
func (s *Server) mcpRevokeUserTokens(username string) {
	db, err := s.insightsDB()
	if err != nil {
		s.logger.Error("mcp: cannot revoke tokens, token store unavailable", "user", username)
		return
	}
	result, err := db.Exec(`DELETE FROM mcp_tokens WHERE username = ?`, username)
	if err != nil {
		s.logger.Error("mcp: token revocation failed", "user", username)
		return
	}
	if removed, _ := result.RowsAffected(); removed > 0 {
		s.store.LogActivity(username, "MCP Token Revoked", fmt.Sprintf("%d token(s) revoked: signed in as read-only viewer", removed))
	}
}

// mcpVerifyPersonalToken resolves a presented token to its owner.
func (s *Server) mcpVerifyPersonalToken(token string) (*auth.TokenInfo, error) {
	db, err := s.insightsDB()
	if err != nil {
		return nil, auth.ErrInvalidToken
	}
	var id int
	var username, expires string
	if err := db.QueryRow(`SELECT id, username, expires_at FROM mcp_tokens WHERE token_hash = ?`, mcpTokenHash(token)).
		Scan(&id, &username, &expires); err != nil {
		return nil, auth.ErrInvalidToken
	}
	expiry, err := time.Parse(time.RFC3339, expires)
	if err != nil || time.Now().After(expiry) {
		return nil, auth.ErrInvalidToken
	}
	_, _ = db.Exec(`UPDATE mcp_tokens SET last_used_at = ? WHERE id = ?`, time.Now().UTC().Format(time.RFC3339), id)
	return &auth.TokenInfo{UserID: username, Expiration: expiry}, nil
}

type mcpTokenRow struct {
	ID        int
	Username  string
	Name      string
	CreatedAt time.Time
	ExpiresAt time.Time
	LastUsed  time.Time
	Expired   bool
}

type mcpAccessData struct {
	Base          BaseData
	Error         string
	NewToken      string
	Tokens        []mcpTokenRow
	ShowOwner     bool // admins see and can revoke every user's tokens
	Endpoint      string
	Entra         bool
	WriteTools    bool
	Tools         []mcpToolInfo
	GraylogTools  bool
	EntraClientID string
	EntraScope    string
	EntraRole     string
}

// mcpToolInfo is one row of the tool overview on the access page.
type mcpToolInfo struct{ Name, About string }

// mcpToolList names the tools this server currently offers.
func (s *Server) mcpToolList() []mcpToolInfo {
	tools := []mcpToolInfo{
		{"list_firewalls", "List the firewalls with their last backup"},
		{"search_port_forwardings", "Find port forwardings (VIPs) across all configurations"},
		{"search_configs", "Search the text of all configuration backups"},
		{"get_firewall_inventory", "Interfaces, routes, policies and VPNs of one firewall"},
		{"get_audit_findings", "Hardening findings and compliance scores"},
		{"list_backups", "Backups of one firewall"},
		{"compare_backups", "Differences between two backups"},
		{"list_backup_errors", "Firewalls whose last backup failed"},
		{"list_licenses", "Licenses and their expiry dates"},
		{"find_ip", "Where an IP address or subnet is used"},
	}
	if s.cfg.MCPWriteTools {
		tools = append(tools, []mcpToolInfo{
			{"trigger_backup", "Start a backup of one firewall"},
			{"retry_failed_backups", "Retry every failed backup"},
			{"test_connection", "Test the SSH connection to one firewall"},
			{"refresh_licenses", "Re-read the licenses of one firewall"},
			{"refresh_ipam", "Recompute the IP address overview"},
		}...)
	}
	if s.mcpGraylogEnabled() {
		tools = append(tools, []mcpToolInfo{
			{"find_device", "Where a MAC, IP, hostname or user is connected (switch and port, or access point)"},
			{"get_client_history", "Connection log of one client (MAC or IP)"},
			{"get_user_history", "Connection log of one user (VPN, 802.1X, firewall login)"},
			{"list_network_issues", "Blocked, faulty or flapping switch ports and VPN tunnels that are down"},
			{"get_config_changes", "What was changed in the configuration, when and by whom"},
			{"trace_ip", "Whether an IP address reached any firewall, per firewall and action"},
			{"get_log_events", "Log events by topic: VPN (SSL and IPsec), VPN problems, admin and user logins, failed logins, configuration changes, traffic and denied traffic, security (IPS, antivirus, web filter, application control, DNS, email, DLP, WAF), system problems, critical events, interfaces, routing, Wi-Fi, SD-WAN, HA, DHCP, switches"},
			{"summarize_logs", "Counts per field: top talkers, top denied sources, most blocked applications or attacks, logins per user"},
			{"search_logs", "Free Graylog search"},
		}...)
	}
	return tools
}

// mcpEndpoint is the URL users paste into their MCP client.
func (s *Server) mcpEndpoint(r *http.Request) string {
	if s.cfg.MCPPublicURL != "" {
		return s.cfg.MCPPublicURL + "/mcp"
	}
	scheme := "https"
	if !s.cfg.CookieSecure {
		scheme = "http"
	}
	return scheme + "://" + r.Host + "/mcp"
}

// handleMCPAccess renders the setup guide and the caller's tokens; a POST
// creates a token and shows it once.
func (s *Server) handleMCPAccess(w http.ResponseWriter, r *http.Request) {
	user := s.sess.User(r)
	data := mcpAccessData{
		Base: s.base(r, "MCP access", "mcp"), ShowOwner: user.Role == models.RoleAdmin,
		Endpoint: s.mcpEndpoint(r), Entra: s.mcpEntraConfigured(), WriteTools: s.cfg.MCPWriteTools,
		Tools:         s.mcpToolList(),
		GraylogTools:  s.mcpGraylogEnabled(),
		EntraClientID: s.cfg.MCPEntraClientID, EntraScope: s.mcpEntraScopeURI(), EntraRole: mcpEntraOperatorRole,
	}
	if r.Method == http.MethodPost {
		name := strings.TrimSpace(r.FormValue("name"))
		if name == "" {
			name = "MCP token"
		}
		days, _ := strconv.Atoi(r.FormValue("days"))
		if !mcpTokenLifetimes[days] {
			days = mcpTokenDefaultDays
		}
		if len(name) > 64 {
			data.Error = "Token name is too long (maximum 64 characters)."
		} else if token, err := s.mcpCreateToken(user.Username, name, days); err != nil {
			data.Error = err.Error()
		} else {
			data.NewToken = token
			s.store.LogActivity(user.Username, "MCP Token Created", fmt.Sprintf("name=%q days=%d", name, days))
		}
	}
	db, err := s.insightsDB()
	if err != nil {
		data.Error = "token store unavailable"
		s.render(w, "mcp_access.html", data)
		return
	}
	rows, err := db.Query(`SELECT id, username, name, created_at, expires_at, last_used_at FROM mcp_tokens
		WHERE username = ? OR ? ORDER BY username, created_at DESC`, user.Username, data.ShowOwner)
	if err != nil {
		data.Error = "token store unavailable"
		s.render(w, "mcp_access.html", data)
		return
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var row mcpTokenRow
		var created, expires, lastUsed string
		if err := rows.Scan(&row.ID, &row.Username, &row.Name, &created, &expires, &lastUsed); err != nil {
			continue
		}
		row.CreatedAt, _ = time.Parse(time.RFC3339, created)
		row.ExpiresAt, _ = time.Parse(time.RFC3339, expires)
		row.LastUsed, _ = time.Parse(time.RFC3339, lastUsed)
		row.Expired = time.Now().After(row.ExpiresAt)
		data.Tokens = append(data.Tokens, row)
	}
	s.render(w, "mcp_access.html", data)
}

// handleMCPTokenRevoke deletes one token: the caller's own, or any as admin.
func (s *Server) handleMCPTokenRevoke(w http.ResponseWriter, r *http.Request) {
	user := s.sess.User(r)
	id, err := strconv.Atoi(r.FormValue("id"))
	if err != nil {
		http.Error(w, "invalid token id", http.StatusBadRequest)
		return
	}
	db, err := s.insightsDB()
	if err != nil {
		http.Error(w, "token store unavailable", http.StatusInternalServerError)
		return
	}
	result, err := db.Exec(`DELETE FROM mcp_tokens WHERE id = ? AND (username = ? OR ?)`, id, user.Username, user.Role == models.RoleAdmin)
	if err != nil {
		http.Error(w, "failed to revoke token", http.StatusInternalServerError)
		return
	}
	if removed, _ := result.RowsAffected(); removed > 0 {
		s.store.LogActivity(user.Username, "MCP Token Revoked", "id="+strconv.Itoa(id))
	}
	http.Redirect(w, r, "/mcp_access", http.StatusSeeOther)
}
