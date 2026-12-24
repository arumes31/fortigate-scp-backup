package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/modelcontextprotocol/go-sdk/oauthex"

	"github.com/arumes31/fortigate-scp-backup/internal/fortiosconfig"
	"github.com/arumes31/fortigate-scp-backup/internal/models"
	"github.com/arumes31/fortigate-scp-backup/internal/netutil"
)

// The MCP endpoint (/mcp, enabled by MCP_ENABLED) exposes fleet queries and a
// few safe operational actions (start a backup, test a connection, refresh
// derived data) to AI clients; nothing here edits or deletes a firewall.
// Callers authenticate per user: with a personal token from the MCP access
// page, or with a Microsoft Entra ID access token.

const mcpDefaultLimit = 200

// Entra users require an explicit operator app-role assignment, not just consent
// to the delegated permission. Personal tokens retain the existing local roles.
const mcpEntraOperatorRole = "FortiSafe.MCP.Operator"

// reMCPSecret matches FortiOS encrypted secret values (passwords, PSKs,
// private-key passphrases), which must not leave the app towards an LLM.
var reMCPSecret = regexp.MustCompile(`\bENC \S+`)

func mcpRedact(line string) string { return reMCPSecret.ReplaceAllString(line, "ENC [redacted]") }

func mcpLimit(requested, maximum int) int {
	if requested <= 0 {
		return min(mcpDefaultLimit, maximum)
	}
	return min(requested, maximum)
}

func mcpTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// mcpTool registers one read-only tool.
func mcpTool[In, Out any](s *Server, srv *mcp.Server, name, description string, fn func(context.Context, In) (Out, error)) {
	mcpAddTool(s, srv, name, description, &mcp.ToolAnnotations{ReadOnlyHint: true}, fn)
}

// mcpActionTool registers a tool that starts an operation. It is announced as
// non-read-only (and non-destructive) so clients can ask before running it.
func mcpActionTool[In, Out any](s *Server, srv *mcp.Server, name, description string, fn func(context.Context, In) (Out, error)) {
	nonDestructive := false
	mcpAddTool(s, srv, name, description, &mcp.ToolAnnotations{DestructiveHint: &nonDestructive}, fn)
}

// mcpAddTool registers a tool; every call lands in the activity log under the
// calling user.
func mcpAddTool[In, Out any](s *Server, srv *mcp.Server, name, description string, annotations *mcp.ToolAnnotations, fn func(context.Context, In) (Out, error)) {
	mcp.AddTool(srv, &mcp.Tool{Name: name, Description: description, Annotations: annotations},
		func(ctx context.Context, req *mcp.CallToolRequest, in In) (*mcp.CallToolResult, Out, error) {
			actor := "mcp"
			if req != nil && req.Extra != nil && req.Extra.TokenInfo != nil && req.Extra.TokenInfo.UserID != "" {
				actor = req.Extra.TokenInfo.UserID
			}
			out, err := fn(ctx, in)
			args, _ := json.Marshal(in)
			if len(args) > 200 {
				args = args[:200]
			}
			s.store.LogActivity(actor, "MCP Tool Call", fmt.Sprintf("tool=%s args=%s ok=%t", name, args, err == nil))
			return nil, out, err
		})
}

// mcpHandler builds the bearer-token protected MCP endpoint.
func (s *Server) mcpHandler() http.Handler {
	srv := mcp.NewServer(&mcp.Implementation{Name: "fortisafe", Version: "1.0.0"}, nil)
	mcpTool(s, srv, "list_firewalls", "List all managed FortiGate firewalls with their id, backup status and last backup time. Use the id for the other tools.", s.mcpListFirewalls)
	mcpTool(s, srv, "search_port_forwardings", "Search the newest configuration backup of every firewall (or one firewall) for port forwardings / virtual IPs (DNAT): external address and port, internal backend, referencing policies and whether a policy actually permits the traffic.", s.mcpSearchPortForwardings)
	mcpTool(s, srv, "search_configs", "Full-text search over the newest configuration backup of every firewall (or one firewall). Case-insensitive, '*' is a wildcard. Returns matching lines; encrypted secrets are redacted.", s.mcpSearchConfigs)
	mcpTool(s, srv, "get_firewall_inventory", "Parsed objects of one firewall's newest configuration. Sections: interfaces, routes, policies, zones, vpns, addresses, dhcp, sdwan, ha, switches, aps, ssids.", s.mcpInventory)
	mcpTool(s, srv, "get_audit_findings", "Security audit of one firewall's newest configuration: hardening findings, known CVEs for its firmware, compliance scores and the recommended upgrade path.", s.mcpAuditFindings)
	mcpTool(s, srv, "list_backups", "List the stored configuration backups of one firewall (newest first) with their ids for compare_backups.", s.mcpListBackups)
	mcpTool(s, srv, "compare_backups", "Diff two configuration backups of one firewall. Returns only added and removed lines; encrypted secrets are redacted.", s.mcpCompareBackups)
	mcpTool(s, srv, "list_backup_errors", "List firewalls whose last backup failed, with the failure reason.", s.mcpListBackupErrors)
	mcpTool(s, srv, "list_licenses", "FortiGuard license and entitlement expiry per firewall, with serial, model and firmware version.", s.mcpListLicenses)
	if s.cfg.MCPWriteTools {
		mcpActionTool(s, srv, "trigger_backup", "Start a configuration backup of one firewall now. The backup runs in the background; check list_firewalls or list_backups afterwards.", s.mcpTriggerBackup)
		mcpActionTool(s, srv, "retry_failed_backups", "Start a new backup for every firewall whose last backup failed.", s.mcpRetryFailedBackups)
		mcpActionTool(s, srv, "test_connection", "Test the SSH connection and credentials to one firewall and report the result.", s.mcpTestConnection)
		mcpActionTool(s, srv, "refresh_licenses", "Re-read license and entitlement data from one firewall over SSH in the background; read it with list_licenses afterwards.", s.mcpRefreshLicenses)
		mcpActionTool(s, srv, "refresh_ipam", "Recompute the fleet IPAM snapshot used by find_ip in the background.", s.mcpRefreshIPAM)
	}
	if s.mcpGraylogEnabled() {
		s.mcpRegisterGraylogTools(srv)
	}
	mcpTool(s, srv, "find_ip", "Find where an IP address or subnet is used across the fleet (interfaces, routes, DHCP scopes, address objects). Query is an IP, a CIDR, or a name fragment.", s.mcpFindIP)

	// Stateless JSON keeps the endpoint a plain request/response POST. The
	// SDK's localhost Host check is disabled because it would reject a
	// same-host reverse proxy; DNS rebinding cannot supply the bearer token.
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv },
		&mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true, DisableLocalhostProtection: true})
	options := &auth.RequireBearerTokenOptions{ClockSkew: time.Minute}
	if s.mcpEntraConfigured() {
		// Points OAuth-capable clients at the Entra sign-in on a 401.
		options.ResourceMetadataURL = s.cfg.MCPPublicURL + "/.well-known/oauth-protected-resource"
	}
	authenticated := auth.RequireBearerToken(s.mcpVerify, options)(handler)
	allowed, _ := netutil.ParseCIDRList(s.cfg.MCPAllowedCIDRs) // validated at startup
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := clientIP(r, s.cfg.TrustProxyHeaders)
		if s.cfg.MCPAllowedCIDRs != "" && !netutil.ContainsAddr(allowed, ip) {
			// The access log already records the client address for this request.
			s.logger.Warn("mcp request from disallowed address")
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		authenticated.ServeHTTP(w, r)
	})
}

func (s *Server) mcpEntraConfigured() bool {
	return s.cfg.MCPEntraTenantID != "" && s.cfg.MCPEntraClientID != ""
}

// mcpEntraScopeURI is the delegated scope clients request from Entra.
func (s *Server) mcpEntraScopeURI() string {
	return "api://" + s.cfg.MCPEntraClientID + "/" + s.cfg.MCPEntraScope
}

// mcpResourceMetadata serves the RFC 9728 document that tells MCP clients
// which authorization server (the Entra tenant) issues tokens for /mcp.
func (s *Server) mcpResourceMetadata() http.Handler {
	return auth.ProtectedResourceMetadataHandler(&oauthex.ProtectedResourceMetadata{
		Resource:               s.cfg.MCPPublicURL + "/mcp",
		AuthorizationServers:   []string{"https://login.microsoftonline.com/" + s.cfg.MCPEntraTenantID + "/v2.0"},
		ScopesSupported:        []string{s.mcpEntraScopeURI()},
		BearerMethodsSupported: []string{"header"},
		ResourceName:           "FortiSafe",
	})
}

// mcpVerify authenticates one /mcp request and names the calling user.
func (s *Server) mcpVerify(ctx context.Context, token string, _ *http.Request) (*auth.TokenInfo, error) {
	if strings.HasPrefix(token, mcpTokenPrefix) {
		return s.mcpVerifyPersonalToken(token)
	}
	if s.mcpEntra == nil {
		return nil, auth.ErrInvalidToken
	}
	// Verifies signature, issuer (the configured tenant), audience and expiry.
	verified, err := s.mcpEntra.Verify(ctx, token)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", auth.ErrInvalidToken, err)
	}
	var claims struct {
		Scopes   string   `json:"scp"`
		Roles    []string `json:"roles"`
		Username string   `json:"preferred_username"`
		ObjectID string   `json:"oid"`
	}
	if err := verified.Claims(&claims); err != nil {
		return nil, auth.ErrInvalidToken
	}
	// Requiring the delegated scope also rejects app-only tokens (no scp claim).
	scopes := strings.Fields(claims.Scopes)
	if !slices.Contains(scopes, s.cfg.MCPEntraScope) {
		return nil, fmt.Errorf("%w: missing scope", auth.ErrInvalidToken)
	}
	if !slices.Contains(claims.Roles, mcpEntraOperatorRole) {
		return nil, fmt.Errorf("%w: missing operator role", auth.ErrInvalidToken)
	}
	user := claims.Username
	if user == "" {
		user = claims.ObjectID
	}
	if user == "" {
		return nil, auth.ErrInvalidToken
	}
	return &auth.TokenInfo{UserID: user, Scopes: scopes, Expiration: verified.Expiry}, nil
}

// mcpRefs returns the firewalls a fleet-wide tool should scan.
func (s *Server) mcpRefs(ctx context.Context, firewallID int) ([]models.FirewallRef, error) {
	refs, err := s.store.ListFirewallRefs(ctx)
	if err != nil {
		return nil, errors.New("unable to list firewalls")
	}
	if firewallID == 0 {
		return refs, nil
	}
	for _, ref := range refs {
		if ref.ID == firewallID {
			return []models.FirewallRef{ref}, nil
		}
	}
	return nil, fmt.Errorf("firewall %d not found", firewallID)
}

type mcpNoInput struct{}

type mcpFirewallInput struct {
	FirewallID int `json:"firewall_id" jsonschema:"firewall id from list_firewalls"`
}

type mcpSearchInput struct {
	Query      string `json:"query,omitempty" jsonschema:"text to match; empty returns everything"`
	FirewallID int    `json:"firewall_id,omitempty" jsonschema:"restrict to one firewall id; omit for the whole fleet"`
	Limit      int    `json:"limit,omitempty" jsonschema:"maximum results (default 200)"`
}

// ---- list_firewalls ---------------------------------------------------------

type mcpFirewall struct {
	ID         int    `json:"id"`
	FQDN       string `json:"fqdn"`
	Status     string `json:"status"`
	LastBackup string `json:"last_backup,omitempty"`
}

type mcpFirewallsOutput struct {
	Firewalls []mcpFirewall `json:"firewalls"`
}

func (s *Server) mcpListFirewalls(ctx context.Context, _ mcpNoInput) (mcpFirewallsOutput, error) {
	fws, err := s.store.ListFirewalls(ctx)
	if err != nil {
		return mcpFirewallsOutput{}, errors.New("unable to list firewalls")
	}
	out := mcpFirewallsOutput{Firewalls: make([]mcpFirewall, 0, len(fws))}
	for _, fw := range fws {
		out.Firewalls = append(out.Firewalls, mcpFirewall{ID: fw.ID, FQDN: fw.FQDN, Status: fw.Status, LastBackup: mcpTime(fw.LastBackup)})
	}
	return out, nil
}

// ---- search_port_forwardings ------------------------------------------------

type mcpPortForward struct {
	Firewall          string   `json:"firewall"`
	FirewallID        int      `json:"firewall_id"`
	VDOM              string   `json:"vdom"`
	Name              string   `json:"name"`
	Kind              string   `json:"kind"`
	Type              string   `json:"type"`
	External          string   `json:"external"`
	ExternalInterface string   `json:"external_interface"`
	Backends          []string `json:"backends"`
	Groups            []string `json:"groups"`
	PolicyIDs         []string `json:"policy_ids"`
	Outcome           string   `json:"outcome"`
	Notes             []string `json:"notes"`
}

type mcpPortForwardsOutput struct {
	PortForwardings []mcpPortForward `json:"port_forwardings"`
	Scanned         int              `json:"firewalls_scanned"`
	Skipped         []string         `json:"firewalls_skipped"`
	Truncated       bool             `json:"truncated"`
}

// mcpForwardCache is one firewall's analyzed port forwardings (or the reason
// it could not be analyzed) for one backup file.
type mcpForwardCache struct {
	filename string
	forwards []mcpPortForward
	skip     string
}

// mcpForwardsFor returns a firewall's port forwardings, analyzing its newest
// backup only when that backup changed since the last call. The cache lives
// in memory: the first search after a restart analyzes the whole fleet.
func (s *Server) mcpForwardsFor(ctx context.Context, ref models.FirewallRef) ([]mcpPortForward, string) {
	filename, ok := s.latestConfigFilename(ref.ID)
	if !ok {
		return nil, "no backup"
	}
	if cached, hit := s.mcpForwards.Load(ref.ID); hit && cached.(mcpForwardCache).filename == filename {
		return cached.(mcpForwardCache).forwards, cached.(mcpForwardCache).skip
	}
	entry := mcpForwardCache{filename: filename}
	if plain, ok := s.readConfig(ref.ID, filename); !ok {
		entry.skip = "backup unreadable"
	} else if assessment, err := fortiosconfig.Analyze(ctx, []byte(plain)); err != nil {
		if ctx.Err() != nil {
			return nil, "cancelled" // an aborted analysis says nothing about the config
		}
		entry.skip = "configuration could not be analyzed"
	} else {
		entry.forwards = make([]mcpPortForward, 0, len(assessment.Exposures))
		for _, ex := range assessment.Exposures {
			entry.forwards = append(entry.forwards, mcpPortForward{
				FirewallID: ref.ID, VDOM: ex.VDOM, Name: ex.Name, Kind: ex.Kind, Type: ex.Type,
				External: ex.External, ExternalInterface: ex.ExternalInterface, Backends: ex.Backends,
				Groups: ex.Groups, PolicyIDs: ex.PolicyIDs, Outcome: ex.Outcome, Notes: ex.Notes,
			})
		}
	}
	s.mcpForwards.Store(ref.ID, entry)
	return entry.forwards, entry.skip
}

func (s *Server) mcpSearchPortForwardings(ctx context.Context, in mcpSearchInput) (mcpPortForwardsOutput, error) {
	out := mcpPortForwardsOutput{PortForwardings: []mcpPortForward{}, Skipped: []string{}}
	refs, err := s.mcpRefs(ctx, in.FirewallID)
	if err != nil {
		return out, err
	}
	limit := mcpLimit(in.Limit, 5000)
	query := strings.ToLower(strings.TrimSpace(in.Query))
	for _, ref := range refs {
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		forwards, skip := s.mcpForwardsFor(ctx, ref)
		if skip != "" {
			out.Skipped = append(out.Skipped, ref.FQDN+": "+skip)
			continue
		}
		out.Scanned++
		for _, forward := range forwards {
			haystack := strings.ToLower(strings.Join(append([]string{forward.Name, forward.External, forward.ExternalInterface, forward.Type}, forward.Backends...), " "))
			if !strings.Contains(haystack, query) {
				continue
			}
			if len(out.PortForwardings) >= limit {
				out.Truncated = true
				return out, nil
			}
			forward.Firewall = ref.FQDN // not cached: a firewall can be renamed
			out.PortForwardings = append(out.PortForwardings, forward)
		}
	}
	return out, nil
}

// ---- search_configs ---------------------------------------------------------

type mcpConfigMatch struct {
	Firewall string `json:"firewall"`
	File     string `json:"file"`
	Line     string `json:"line"`
}

type mcpConfigMatchesOutput struct {
	Matches   []mcpConfigMatch `json:"matches"`
	Truncated bool             `json:"truncated"`
}

func (s *Server) mcpSearchConfigs(ctx context.Context, in mcpSearchInput) (mcpConfigMatchesOutput, error) {
	out := mcpConfigMatchesOutput{Matches: []mcpConfigMatch{}}
	if strings.TrimSpace(in.Query) == "" {
		return out, errors.New("query is required")
	}
	pattern, err := buildSearchPattern(in.Query)
	if err != nil {
		return out, errors.New("invalid search pattern")
	}
	refs, err := s.mcpRefs(ctx, in.FirewallID)
	if err != nil {
		return out, err
	}
	limit := mcpLimit(in.Limit, maxSearchResults)
	for _, ref := range refs {
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		for _, match := range s.searchFirewall(ref, pattern, limit-len(out.Matches)) {
			out.Matches = append(out.Matches, mcpConfigMatch{Firewall: match.FQDN, File: match.Filename, Line: mcpRedact(match.Line)})
		}
		if len(out.Matches) >= limit {
			out.Truncated = true
			break
		}
	}
	return out, nil
}

// ---- get_firewall_inventory -------------------------------------------------

type mcpInventoryInput struct {
	FirewallID int      `json:"firewall_id" jsonschema:"firewall id from list_firewalls"`
	Sections   []string `json:"sections,omitempty" jsonschema:"sections to return; omit for interfaces, routes, zones and vpns"`
}

func (s *Server) mcpAudit(firewallID int) (*auditResult, error) {
	db, err := s.insightsDB()
	if err != nil {
		return nil, errors.New("insights database unavailable")
	}
	res, ok := s.auditResultFor(db, firewallID)
	if !ok {
		return nil, fmt.Errorf("firewall %d has no readable configuration backup", firewallID)
	}
	return res, nil
}

// The output is untyped: the parsed structs carry nil slices that a strict
// inferred output schema would reject.
func (s *Server) mcpInventory(_ context.Context, in mcpInventoryInput) (any, error) {
	res, err := s.mcpAudit(in.FirewallID)
	if err != nil {
		return nil, err
	}
	sections := map[string]any{
		"interfaces": res.Interfaces, "routes": res.Routes, "policies": res.Policies, "zones": res.Zones,
		"vpns": res.Vpns, "addresses": res.AddressObjs, "dhcp": res.DhcpServers, "sdwan": res.Sdwan,
		"ha": res.HA, "switches": res.Switches, "aps": res.APs, "ssids": res.SSIDs,
	}
	if len(in.Sections) == 0 {
		in.Sections = []string{"interfaces", "routes", "zones", "vpns"}
	}
	out := map[string]any{"model": res.Model, "version": res.Version, "backup": res.BackupFilename}
	for _, name := range in.Sections {
		value, ok := sections[name]
		if !ok {
			return nil, fmt.Errorf("unknown section %q", name)
		}
		out[name] = value
	}
	return out, nil
}

// ---- get_audit_findings -----------------------------------------------------

type mcpFinding struct {
	Severity    string `json:"severity"`
	Text        string `json:"text"`
	Remediation string `json:"remediation"`
	CheckID     string `json:"check_id,omitempty"`
	Line        int    `json:"line,omitempty"`
}

type mcpAuditOutput struct {
	Model       string       `json:"model"`
	Version     string       `json:"version"`
	Backup      string       `json:"backup"`
	PciScore    int          `json:"pci_score"`
	CisScore    int          `json:"cis_score"`
	HipaaScore  int          `json:"hipaa_score"`
	UpgradePath []string     `json:"upgrade_path"`
	Findings    []mcpFinding `json:"findings"`
	Exempted    int          `json:"exempted_findings"`
}

func (s *Server) mcpAuditFindings(_ context.Context, in mcpFirewallInput) (mcpAuditOutput, error) {
	res, err := s.mcpAudit(in.FirewallID)
	if err != nil {
		return mcpAuditOutput{}, err
	}
	db, _ := s.insightsDB() // mcpAudit already proved it opens
	active, exempted := splitExemptions(res.Findings, loadExemptionsFor(db, in.FirewallID), in.FirewallID)
	out := mcpAuditOutput{
		Model: res.Model, Version: res.Version, Backup: res.BackupFilename, Exempted: len(exempted),
		UpgradePath: append([]string{}, res.UpgradePath...), Findings: make([]mcpFinding, 0, len(active)),
	}
	out.PciScore, out.CisScore, out.HipaaScore = calculateComplianceScores(active)
	for _, f := range active {
		out.Findings = append(out.Findings, mcpFinding{Severity: f.Severity, Text: f.Text, Remediation: f.Remediation, CheckID: f.CheckID, Line: f.Line})
	}
	return out, nil
}

// ---- list_backups / compare_backups -----------------------------------------

type mcpBackup struct {
	ID        int    `json:"id"`
	Timestamp string `json:"timestamp"`
	Filename  string `json:"filename"`
	SizeBytes int64  `json:"size_bytes"`
	Checksum  string `json:"checksum"`
}

type mcpBackupsOutput struct {
	Backups []mcpBackup `json:"backups"`
}

func (s *Server) mcpListBackups(ctx context.Context, in mcpFirewallInput) (mcpBackupsOutput, error) {
	backups, err := s.store.ListBackups(ctx, in.FirewallID)
	if err != nil {
		return mcpBackupsOutput{}, errors.New("unable to list backups")
	}
	out := mcpBackupsOutput{Backups: make([]mcpBackup, 0, len(backups))}
	for _, b := range backups {
		out.Backups = append(out.Backups, mcpBackup{ID: b.ID, Timestamp: mcpTime(b.Timestamp), Filename: b.Filename, SizeBytes: b.SizeBytes, Checksum: b.Checksum})
	}
	return out, nil
}

type mcpCompareInput struct {
	FirewallID int `json:"firewall_id" jsonschema:"firewall id from list_firewalls"`
	BackupA    int `json:"backup_id_a" jsonschema:"older backup id from list_backups"`
	BackupB    int `json:"backup_id_b" jsonschema:"newer backup id from list_backups"`
}

type mcpDiffRow struct {
	Kind string `json:"kind"` // added | removed
	Line int    `json:"line"` // line number in the backup the row belongs to
	Text string `json:"text"`
}

type mcpCompareOutput struct {
	Changes   []mcpDiffRow `json:"changes"`
	Truncated bool         `json:"truncated"`
}

func (s *Server) mcpCompareBackups(ctx context.Context, in mcpCompareInput) (mcpCompareOutput, error) {
	out := mcpCompareOutput{Changes: []mcpDiffRow{}}
	backups, err := s.store.ListBackups(ctx, in.FirewallID)
	if err != nil {
		return out, errors.New("unable to list backups")
	}
	left, right, err := selectComparisonBackups(backups, in.FirewallID, [2]int{in.BackupA, in.BackupB})
	if err != nil {
		return out, err
	}
	leftLines, leftTruncated, err := s.readComparisonBackup(left)
	if err != nil {
		return out, errors.New("unable to read backup_id_a")
	}
	rightLines, rightTruncated, err := s.readComparisonBackup(right)
	if err != nil {
		return out, errors.New("unable to read backup_id_b")
	}
	rows, err := configSideBySideDiff(leftLines, rightLines)
	if err != nil {
		return out, err
	}
	out.Truncated = leftTruncated || rightTruncated
	for _, row := range rows {
		switch row.Kind {
		case "added":
			out.Changes = append(out.Changes, mcpDiffRow{Kind: row.Kind, Line: row.RightLine, Text: mcpRedact(row.Right)})
		case "removed":
			out.Changes = append(out.Changes, mcpDiffRow{Kind: row.Kind, Line: row.LeftLine, Text: mcpRedact(row.Left)})
		}
	}
	return out, nil
}

// ---- list_backup_errors -----------------------------------------------------

type mcpBackupError struct {
	FirewallID  int    `json:"firewall_id"`
	FQDN        string `json:"fqdn"`
	Reason      string `json:"reason"`
	LastAttempt string `json:"last_attempt,omitempty"`
	LastSuccess string `json:"last_success,omitempty"`
}

type mcpBackupErrorsOutput struct {
	Errors []mcpBackupError `json:"errors"`
}

func (s *Server) mcpListBackupErrors(ctx context.Context, _ mcpNoInput) (mcpBackupErrorsOutput, error) {
	rows, err := s.store.ListErrors(ctx)
	if err != nil {
		return mcpBackupErrorsOutput{}, errors.New("unable to list backup errors")
	}
	out := mcpBackupErrorsOutput{Errors: make([]mcpBackupError, 0, len(rows))}
	for _, e := range rows {
		out.Errors = append(out.Errors, mcpBackupError{FirewallID: e.ID, FQDN: e.FQDN, Reason: e.Reason, LastAttempt: mcpTime(e.LastAttempt), LastSuccess: mcpTime(e.LastSuccess)})
	}
	return out, nil
}

// ---- list_licenses ----------------------------------------------------------

type mcpLicense struct {
	FirewallID   int                  `json:"firewall_id"`
	FQDN         string               `json:"fqdn"`
	Serial       string               `json:"serial"`
	Model        string               `json:"model"`
	Version      string               `json:"version"`
	Expiry       string               `json:"expiry"`
	DaysLeft     int                  `json:"days_left"`
	Level        string               `json:"level"` // ok | warn | crit | expired | unknown
	Switches     int                  `json:"switches"`
	APs          int                  `json:"aps"`
	FetchedAt    string               `json:"fetched_at,omitempty"`
	FetchError   string               `json:"fetch_error,omitempty"`
	Entitlements []licenseEntitlement `json:"entitlements"`
}

type mcpLicensesOutput struct {
	Licenses []mcpLicense `json:"licenses"`
}

func (s *Server) mcpListLicenses(ctx context.Context, _ mcpNoInput) (mcpLicensesOutput, error) {
	rows, err := s.loadLicenseRows(ctx)
	if err != nil {
		return mcpLicensesOutput{}, errors.New("unable to load license data")
	}
	out := mcpLicensesOutput{Licenses: make([]mcpLicense, 0, len(rows))}
	for _, row := range rows {
		out.Licenses = append(out.Licenses, mcpLicense{
			FirewallID: row.FwID, FQDN: row.FQDN, Serial: row.Serial, Model: row.Model, Version: row.Version,
			Expiry: row.Expiry, DaysLeft: row.DaysLeft, Level: row.Level, Switches: row.Switches, APs: row.APs,
			FetchedAt: mcpTime(row.FetchedAt), FetchError: row.FetchError,
			Entitlements: append([]licenseEntitlement{}, row.Entitlements...),
		})
	}
	return out, nil
}

// ---- find_ip ----------------------------------------------------------------

type mcpFindIPInput struct {
	Query string `json:"query" jsonschema:"IP address, CIDR prefix, or part of an interface/object/firewall name"`
	Limit int    `json:"limit,omitempty" jsonschema:"maximum results (default 200)"`
}

type mcpFindIPOutput struct {
	Entries    []ipamEntry `json:"entries"`
	ComputedAt string      `json:"computed_at"`
	Truncated  bool        `json:"truncated"`
}

func (s *Server) mcpFindIP(_ context.Context, in mcpFindIPInput) (mcpFindIPOutput, error) {
	out := mcpFindIPOutput{Entries: []ipamEntry{}}
	query := strings.TrimSpace(in.Query)
	if query == "" {
		return out, errors.New("query is required")
	}
	db, err := s.insightsDB()
	if err != nil {
		return out, errors.New("insights database unavailable")
	}
	var blob string
	if err := db.QueryRow(`SELECT computed_at, results_json FROM ipam_cache WHERE id = 1 AND snap_schema = ?`,
		ipamSnapshotSchema).Scan(&out.ComputedAt, &blob); err != nil {
		go s.refreshIPAM() // same self-fill the IPAM page does; coalesced by ipamProgress
		return out, errors.New("the IPAM snapshot is being computed; retry in a few minutes")
	}
	var snapshot ipamSnapshot
	if err := json.Unmarshal([]byte(blob), &snapshot); err != nil {
		return out, errors.New("the IPAM snapshot is unreadable")
	}
	addr, addrErr := netip.ParseAddr(query)
	prefix, prefixErr := netip.ParsePrefix(query)
	needle := strings.ToLower(query)
	limit := mcpLimit(in.Limit, 5000)
	for _, entry := range snapshot.Entries {
		var match bool
		switch entryPrefix, err := netip.ParsePrefix(entry.Prefix); {
		case addrErr == nil:
			match = err == nil && entryPrefix.Contains(addr)
		case prefixErr == nil:
			match = err == nil && entryPrefix.Overlaps(prefix)
		default:
			match = strings.Contains(strings.ToLower(entry.Name+" "+entry.FQDN), needle)
		}
		if !match {
			continue
		}
		if len(out.Entries) >= limit {
			out.Truncated = true
			break
		}
		out.Entries = append(out.Entries, entry)
	}
	return out, nil
}

// ---- actions ----------------------------------------------------------------

type mcpActionOutput struct {
	OK      bool   `json:"ok"`
	Message string `json:"message"`
}

func (s *Server) mcpTriggerBackup(ctx context.Context, in mcpFirewallInput) (mcpActionOutput, error) {
	fw, err := s.store.GetFirewall(ctx, in.FirewallID)
	if err != nil {
		return mcpActionOutput{}, fmt.Errorf("firewall %d not found", in.FirewallID)
	}
	s.backup.Enqueue(fw.ID)
	return mcpActionOutput{OK: true, Message: "backup queued for " + fw.FQDN}, nil
}

type mcpRetryOutput struct {
	Queued    int      `json:"queued"`
	Firewalls []string `json:"firewalls"`
}

func (s *Server) mcpRetryFailedBackups(ctx context.Context, _ mcpNoInput) (mcpRetryOutput, error) {
	failures, err := s.store.ListErrors(ctx)
	if err != nil {
		return mcpRetryOutput{}, errors.New("unable to list backup errors")
	}
	out := mcpRetryOutput{Firewalls: make([]string, 0, len(failures))}
	for _, fw := range failures {
		s.backup.Enqueue(fw.ID)
		out.Firewalls = append(out.Firewalls, fw.FQDN)
	}
	out.Queued = len(failures)
	return out, nil
}

func (s *Server) mcpTestConnection(_ context.Context, in mcpFirewallInput) (mcpActionOutput, error) {
	message, err := s.backup.TestConnection(in.FirewallID)
	if err != nil {
		// A failed test is a result, not a tool error.
		return mcpActionOutput{Message: err.Error()}, nil
	}
	return mcpActionOutput{OK: true, Message: message}, nil
}

func (s *Server) mcpRefreshLicenses(ctx context.Context, in mcpFirewallInput) (mcpActionOutput, error) {
	fw, err := s.store.GetFirewall(ctx, in.FirewallID)
	if err != nil {
		return mcpActionOutput{}, fmt.Errorf("firewall %d not found", in.FirewallID)
	}
	go s.fetchLicense(*fw)
	return mcpActionOutput{OK: true, Message: "license refresh started for " + fw.FQDN}, nil
}

func (s *Server) mcpRefreshIPAM(context.Context, mcpNoInput) (mcpActionOutput, error) {
	go s.refreshIPAM()
	return mcpActionOutput{OK: true, Message: "IPAM recompute started"}, nil
}
