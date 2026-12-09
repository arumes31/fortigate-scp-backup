package web

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	graylogdevicedata "github.com/arumes31/fortigate-scp-backup/extensions/graylog_device_data"
)

// Graylog-backed MCP tools (MCP_GRAYLOG_TOOLS). They answer from the stored
// device snapshots where possible and query Graylog live for history.

const (
	mcpGraylogMaxDays  = 30
	mcpGraylogMaxRows  = 500
	mcpGraylogFlapping = 4 // link events on one port within the window that count as flapping
)

var reMCPHex = regexp.MustCompile(`[^0-9a-f]`)

// mcpGraylogEnabled reports whether the Graylog tools are offered.
func (s *Server) mcpGraylogEnabled() bool {
	return s.cfg.MCPGraylogTools && s.cfg.GraylogURL != "" && s.cfg.GraylogToken != ""
}

func (s *Server) mcpRegisterGraylogTools(srv *mcp.Server) {
	mcpTool(s, srv, "find_device", "Find where a client device is connected: firewall, switch and port (or access point and SSID), VLAN, IP and 802.1X user. Query is a MAC address, an IP address, or part of a hostname or user name. Answers from the stored inventory, and from live logs of the last 24 hours when the device is not in it.", s.mcpFindDevice)
	mcpTool(s, srv, "get_client_history", "Connection log of one client device from Graylog: switch-port MAC add/move/delete, Wi-Fi association and roaming, DHCP and authentication events, newest first. Client is a MAC or IP address.", s.mcpClientHistory)
	mcpTool(s, srv, "get_user_history", "Connection log of one user from Graylog: VPN logins, Wi-Fi and wired 802.1X authentication and firewall authentication (FSSO, captive portal), newest first. The user name is matched exactly, including case.", s.mcpUserHistory)
	mcpTool(s, srv, "list_network_issues", "Switch and network problems: blocked ports (STP, BPDU/loop/root guard), ports with error counters, flapping ports, guard events and VPN tunnels that are down. With firewall_id it adds live events from Graylog; without it, it lists the stored issues of the whole fleet.", s.mcpNetworkIssues)
	mcpTool(s, srv, "get_config_changes", "What was changed in the configuration and by whom: each change with time, administrator, source (GUI, SSH, API), configuration path, object and changed attributes, newest first. Firewall is a name or part of it; omit it for the whole fleet. Set hours to the period asked for: 24 for today, 168 for the past week, up to 720 for the past 30 days. For the full before/after text use compare_backups.", s.mcpConfigChanges)
	mcpTool(s, srv, "trace_ip", "Check whether an IP address reached any firewall: counts the log messages with this address as source, destination or VPN peer per firewall log source and action (accept, deny, ...), with the time it was last seen. Use it for questions like: did this attacker IP touch any customer firewall?", s.mcpTraceIP)
	mcpTool(s, srv, "get_log_events", "Log events of one topic from Graylog, newest first. Category is one of: "+strings.Join(mcpLogCategoryNames(), ", ")+". vpn_issues lists tunnel-down, negotiation and SSL-VPN login failures; system_issues lists warnings and errors (interfaces, HA, resources); critical lists the most severe events of any type; routing covers BGP and OSPF. Optionally limit to one firewall and to events that mention a text (IP address, user, tunnel or interface name).", s.mcpLogEvents)
	mcpTool(s, srv, "summarize_logs", "Count log messages grouped by one to three fields, largest first: top talkers, top denied sources, most blocked applications or attacks, VPN logins per user, events per firewall. Choose a category (as in get_log_events) or a free Graylog query, and the fields to group by.", s.mcpSummarizeLogs)
	mcpTool(s, srv, "search_logs", "Run a free Graylog search (Graylog query syntax, e.g. srcip:\"10.0.0.5\" AND action:deny) and return the matching log messages, newest first. Optionally limit it to one firewall.", s.mcpSearchLogs)
}

type mcpLogRows struct {
	Origin    string           `json:"origin" jsonschema:"stored = FortiSafe inventory snapshot, graylog = live log search"`
	Query     string           `json:"query,omitempty" jsonschema:"the Graylog query that was run"`
	Rows      []map[string]any `json:"rows"`
	Truncated bool             `json:"truncated"`
	Note      string           `json:"note,omitempty"`
}

// mcpLogRow drops Graylog-internal and empty fields. The raw syslog line
// ("message") repeats the parsed fields, so it is kept only when asked for.
func mcpLogRow(msg map[string]any, keepRaw bool) map[string]any {
	row := make(map[string]any, len(msg))
	for key, value := range msg {
		if strings.HasPrefix(key, "gl2_") || key == "streams" || key == "_id" || (key == "message" && !keepRaw) {
			continue
		}
		if text, ok := value.(string); ok {
			if text == "" {
				continue
			}
			value = mcpRedact(text)
		}
		row[key] = value
	}
	return row
}

// mcpGraylogSearch runs a live search limited to at most mcpGraylogMaxDays.
func (s *Server) mcpGraylogSearch(ctx context.Context, query string, hours, limit int, keepRaw bool) (mcpLogRows, error) {
	out := mcpLogRows{Origin: "graylog", Query: query, Rows: []map[string]any{}}
	if hours <= 0 {
		hours = 24
	}
	hours = min(hours, mcpGraylogMaxDays*24)
	limit = mcpLimit(limit, mcpGraylogMaxRows)
	msgs, err := graylogdevicedata.Search(ctx, s.cfg, query, hours*3600, limit+1)
	if err != nil {
		s.logger.Warn("mcp graylog search failed", "err", err)
		return out, fmt.Errorf("graylog search failed: %w", err)
	}
	if len(msgs) > limit {
		msgs, out.Truncated = msgs[:limit], true
	}
	for _, msg := range msgs {
		out.Rows = append(out.Rows, mcpLogRow(msg, keepRaw))
	}
	return out, nil
}

// mcpNormalizeMAC returns aa:bb:cc:dd:ee:ff for any common MAC notation.
func mcpNormalizeMAC(value string) (string, bool) {
	hex := reMCPHex.ReplaceAllString(strings.ToLower(value), "")
	if len(hex) != 12 || len(value) > 17 {
		return "", false
	}
	parts := make([]string, 0, 6)
	for i := 0; i < 12; i += 2 {
		parts = append(parts, hex[i:i+2])
	}
	return strings.Join(parts, ":"), true
}

func mcpAnyField(value string, fields ...string) string {
	terms := make([]string, 0, len(fields))
	for _, field := range fields {
		terms = append(terms, fmt.Sprintf(`%s:"%s"`, field, graylogdevicedata.EscapeValue(value)))
	}
	return "(" + strings.Join(terms, " OR ") + ")"
}

// mcpClientQuery matches the event logs of one client. Traffic logs are left
// out: they would bury the connection events under per-session noise.
func mcpClientQuery(client string) (string, error) {
	if mac, ok := mcpNormalizeMAC(client); ok {
		return mcpAnyField(mac, "mac", "srcmac", "stamac", "macaddr") + ` AND NOT type:"traffic"`, nil
	}
	if addr, err := netip.ParseAddr(client); err == nil {
		return mcpAnyField(addr.String(), "ip", "assignedip", "srcip") + ` AND NOT type:"traffic"`, nil
	}
	return "", errors.New("client must be a MAC address or an IP address")
}

// mcpFirewallClause limits a query to one firewall's log sources.
func (s *Server) mcpFirewallClause(ctx context.Context, reader *graylogdevicedata.Reader, firewallID int, query string) (string, error) {
	if firewallID == 0 {
		return query, nil
	}
	refs, err := s.mcpRefs(ctx, firewallID)
	if err != nil {
		return "", err
	}
	return reader.SourceClause(refs[0].FQDN) + " AND (" + query + ")", nil
}

type mcpFindDeviceInput struct {
	Query string `json:"query" jsonschema:"MAC address, IP address, or part of a hostname or 802.1X user name"`
	Limit int    `json:"limit,omitempty" jsonschema:"maximum results (default 200)"`
}

func (s *Server) mcpFindDevice(ctx context.Context, in mcpFindDeviceInput) (mcpLogRows, error) {
	out := mcpLogRows{Origin: "stored", Rows: []map[string]any{}}
	query := strings.TrimSpace(in.Query)
	if query == "" {
		return out, errors.New("query is required")
	}
	reader, err := graylogdevicedata.OpenReader(s.cfg, s.logger)
	if err != nil {
		return out, errors.New("device inventory unavailable")
	}
	defer reader.Close()
	refs, err := s.mcpRefs(ctx, 0)
	if err != nil {
		return out, err
	}
	mac, isMAC := mcpNormalizeMAC(query)
	needle := strings.ToLower(query)
	limit := mcpLimit(in.Limit, mcpGraylogMaxRows)
	for _, ref := range refs {
		devices, err := reader.Devices(ref.ID)
		if err != nil {
			s.logger.Warn("mcp find_device: inventory read failed", "fw_id", ref.ID, "err", err)
			continue
		}
		for _, device := range devices {
			var match bool
			if isMAC {
				match = strings.EqualFold(device.Mac, mac)
			} else {
				match = device.IP == query || strings.Contains(strings.ToLower(device.Hostname), needle) ||
					strings.Contains(strings.ToLower(device.Dot1xUser), needle)
			}
			if !match {
				continue
			}
			if len(out.Rows) == limit {
				out.Truncated = true
				return out, nil
			}
			row := map[string]any{}
			blob, _ := json.Marshal(device)
			_ = json.Unmarshal(blob, &row)
			row["firewall_id"], row["firewall"] = ref.ID, ref.FQDN
			out.Rows = append(out.Rows, row)
		}
	}
	if len(out.Rows) > 0 {
		return out, nil
	}
	clientQuery, err := mcpClientQuery(query)
	if err != nil {
		out.Note = "not in the stored inventory; a live log search needs a MAC or IP address"
		return out, nil
	}
	live, err := s.mcpGraylogSearch(ctx, clientQuery, 24, in.Limit, false)
	live.Note = "not in the stored inventory; these are the device's log events of the last 24 hours"
	return live, err
}

type mcpClientHistoryInput struct {
	Client     string `json:"client" jsonschema:"MAC address or IP address of the client"`
	FirewallID int    `json:"firewall_id,omitempty" jsonschema:"limit to one firewall; omit for the whole fleet"`
	Days       int    `json:"days,omitempty" jsonschema:"how far back to search (default 1, maximum 30)"`
	Limit      int    `json:"limit,omitempty" jsonschema:"maximum events (default 200, maximum 500)"`
}

func (s *Server) mcpClientHistory(ctx context.Context, in mcpClientHistoryInput) (mcpLogRows, error) {
	query, err := mcpClientQuery(strings.TrimSpace(in.Client))
	if err != nil {
		return mcpLogRows{Rows: []map[string]any{}}, err
	}
	return s.mcpScopedSearch(ctx, in.FirewallID, query, max(in.Days, 1)*24, in.Limit, false)
}

type mcpUserHistoryInput struct {
	User       string `json:"user" jsonschema:"user name exactly as it appears in the logs"`
	FirewallID int    `json:"firewall_id,omitempty" jsonschema:"limit to one firewall; omit for the whole fleet"`
	Days       int    `json:"days,omitempty" jsonschema:"how far back to search (default 1, maximum 30)"`
	Limit      int    `json:"limit,omitempty" jsonschema:"maximum events (default 200, maximum 500)"`
}

func (s *Server) mcpUserHistory(ctx context.Context, in mcpUserHistoryInput) (mcpLogRows, error) {
	user := strings.TrimSpace(in.User)
	if user == "" {
		return mcpLogRows{Rows: []map[string]any{}}, errors.New("user is required")
	}
	query := mcpAnyField(user, "user", "xauthuser", "unauthuser", "dstuser") + ` AND NOT type:"traffic"`
	return s.mcpScopedSearch(ctx, in.FirewallID, query, max(in.Days, 1)*24, in.Limit, false)
}

type mcpConfigChangesInput struct {
	Firewall string `json:"firewall,omitempty" jsonschema:"firewall name or part of it; omit for the whole fleet"`
	Contains string `json:"contains,omitempty" jsonschema:"only changes whose log line contains this text, e.g. an administrator, object or path such as firewall.policy"`
	Hours    int    `json:"hours,omitempty" jsonschema:"how far back to search: 24 = past day (default), 168 = past week, maximum 720 = 30 days"`
	Limit    int    `json:"limit,omitempty" jsonschema:"maximum changes (default 200, maximum 500)"`
}

// mcpConfigChangeFields are the log fields that describe one change.
var mcpConfigChangeFields = []string{"timestamp", "source", "user", "ui", "action", "cfgpath", "cfgobj", "cfgattr", "msg", "logdesc", "vd"}

func (s *Server) mcpConfigChanges(ctx context.Context, in mcpConfigChangesInput) (mcpLogRows, error) {
	out := mcpLogRows{Rows: []map[string]any{}}
	query, err := mcpCategoryQuery("config_changes", in.Contains)
	if err != nil {
		return out, err
	}
	firewallID := 0
	if name := strings.ToLower(strings.TrimSpace(in.Firewall)); name != "" {
		refs, err := s.mcpRefs(ctx, 0)
		if err != nil {
			return out, err
		}
		var matches []string
		for _, ref := range refs {
			if strings.Contains(strings.ToLower(ref.FQDN), name) {
				firewallID = ref.ID
				matches = append(matches, ref.FQDN)
			}
		}
		if len(matches) != 1 {
			return out, fmt.Errorf("firewall %q matches %d firewalls %v; give a unique name", in.Firewall, len(matches), matches)
		}
	}
	found, err := s.mcpScopedSearch(ctx, firewallID, query, in.Hours, in.Limit, false)
	for i, row := range found.Rows {
		change := make(map[string]any, len(mcpConfigChangeFields))
		for _, field := range mcpConfigChangeFields {
			if value, ok := row[field]; ok {
				change[field] = value
			}
		}
		found.Rows[i] = change
	}
	return found, err
}

type mcpTraceIPInput struct {
	IP         string `json:"ip" jsonschema:"IP address to look for"`
	FirewallID int    `json:"firewall_id,omitempty" jsonschema:"limit to one firewall; omit for the whole fleet"`
	Days       int    `json:"days,omitempty" jsonschema:"how far back to search (default 1, maximum 30)"`
}

func (s *Server) mcpTraceIP(ctx context.Context, in mcpTraceIPInput) (mcpLogRows, error) {
	out := mcpLogRows{Origin: "graylog", Rows: []map[string]any{}}
	addr, err := netip.ParseAddr(strings.TrimSpace(in.IP))
	if err != nil {
		return out, errors.New("ip must be an IP address")
	}
	reader, err := graylogdevicedata.OpenReader(s.cfg, s.logger)
	if err != nil {
		return out, errors.New("device inventory unavailable")
	}
	defer reader.Close()
	if out.Query, err = s.mcpFirewallClause(ctx, reader, in.FirewallID, mcpAnyField(addr.String(), "srcip", "dstip", "remip")); err != nil {
		return out, err
	}
	rows, err := reader.CountBy(out.Query, min(max(in.Days, 1), mcpGraylogMaxDays)*86400, "source", "action")
	if err != nil {
		s.logger.Warn("mcp trace_ip: graylog aggregation failed", "err", err)
		return out, fmt.Errorf("graylog search failed: %w", err)
	}
	for _, row := range rows {
		out.Rows = append(out.Rows, mcpLogRow(row, true)) // grouping values can carry secrets too
	}
	if len(rows) == 0 {
		out.Note = "no log message with this address in the window"
	}
	return out, nil
}

// mcpLogCategories are the fixed Graylog filters behind get_log_events
// (FortiOS log fields).
var mcpLogCategories = map[string]string{
	"vpn":            `subtype:"vpn"`,
	"vpn_issues":     `subtype:"vpn" AND (status:"negotiate_error" OR status:"failure" OR action:"tunnel-down" OR action:"phase2-down" OR action:"ssl-login-fail" OR action:"dpd_failure" OR level:"error" OR level:"critical" OR level:"alert")`,
	"admin_logins":   `type:"event" AND subtype:"system" AND (action:"login" OR action:"logout")`,
	"config_changes": `type:"event" AND subtype:"system" AND cfgpath:*`,
	"security":       `type:"utm"`,
	"denied_traffic": `type:"traffic" AND action:"deny"`,
	"system_issues":  `type:"event" AND subtype:"system" AND (level:"warning" OR level:"error" OR level:"critical" OR level:"alert" OR level:"emergency")`,
	"wifi":           `subtype:"wireless"`,
	"sdwan":          `subtype:"sdwan"`,
	"ha":             `subtype:"ha"`,
	"dhcp":           `type:"event" AND dhcp_msg:*`,
	"auth_failures":  `(subtype:"user" AND status:"failure") OR action:"ssl-login-fail" OR (subtype:"system" AND action:"login" AND status:"failed")`,
	"switch":         `subtype:"switch-controller"`,
	"ssl_vpn":        `subtype:"vpn" AND (tunneltype:ssl* OR action:"ssl-login-fail")`,
	"ipsec":          `subtype:"vpn" AND NOT tunneltype:ssl* AND NOT action:"ssl-login-fail"`,
	"user_auth":      `type:"event" AND subtype:"user"`,
	"interface":      `type:"event" AND subtype:"system" AND logdesc:"Interface status changed"`,
	"routing":        `type:"event" AND subtype:"router"`,
	"traffic":        `type:"traffic"`,
	"ips":            `type:"utm" AND subtype:"ips"`,
	"antivirus":      `type:"utm" AND subtype:"virus"`,
	"webfilter":      `type:"utm" AND subtype:"webfilter"`,
	"app_control":    `type:"utm" AND subtype:"app-ctrl"`,
	"dns":            `type:"dns" OR (type:"utm" AND subtype:"dns")`,
	"email_filter":   `type:"utm" AND subtype:"emailfilter"`,
	"dlp":            `type:"utm" AND subtype:"dlp"`,
	"waf":            `type:"utm" AND subtype:"waf"`,
	"critical":       `level:"critical" OR level:"alert" OR level:"emergency"`,
}

func mcpLogCategoryNames() []string {
	names := make([]string, 0, len(mcpLogCategories))
	for name := range mcpLogCategories {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

type mcpLogEventsInput struct {
	Category   string `json:"category" jsonschema:"topic of the events, see the tool description"`
	FirewallID int    `json:"firewall_id,omitempty" jsonschema:"limit to one firewall; omit for the whole fleet"`
	Contains   string `json:"contains,omitempty" jsonschema:"only events whose log line contains this text, e.g. an IP address, user or tunnel name"`
	Days       int    `json:"days,omitempty" jsonschema:"how far back to search (default 1, maximum 30)"`
	Limit      int    `json:"limit,omitempty" jsonschema:"maximum events (default 200, maximum 500)"`
}

// mcpCategoryQuery builds the Graylog query of a category, optionally narrowed
// to log lines containing a text.
func mcpCategoryQuery(category, contains string) (string, error) {
	query, ok := mcpLogCategories[strings.ToLower(strings.TrimSpace(category))]
	if !ok {
		return "", errors.New("category must be one of: " + strings.Join(mcpLogCategoryNames(), ", "))
	}
	if contains = strings.TrimSpace(contains); contains != "" {
		// A bare quoted phrase searches the raw log line.
		query = "(" + query + `) AND "` + graylogdevicedata.EscapeValue(contains) + `"`
	}
	return query, nil
}

func (s *Server) mcpLogEvents(ctx context.Context, in mcpLogEventsInput) (mcpLogRows, error) {
	query, err := mcpCategoryQuery(in.Category, in.Contains)
	if err != nil {
		return mcpLogRows{Rows: []map[string]any{}}, err
	}
	return s.mcpScopedSearch(ctx, in.FirewallID, query, max(in.Days, 1)*24, in.Limit, false)
}

var reMCPField = regexp.MustCompile(`^[A-Za-z0-9_.@-]{1,64}$`)

type mcpSummarizeLogsInput struct {
	Category   string   `json:"category,omitempty" jsonschema:"topic to count, same values as get_log_events; give this or query"`
	Query      string   `json:"query,omitempty" jsonschema:"free Graylog query to count instead of a category"`
	GroupBy    []string `json:"group_by" jsonschema:"one to three log fields to count by, e.g. srcip, dstip, user, action, source, app, attack, hostname, dstport, policyid"`
	Contains   string   `json:"contains,omitempty" jsonschema:"only log lines containing this text"`
	FirewallID int      `json:"firewall_id,omitempty" jsonschema:"limit to one firewall; omit for the whole fleet"`
	Days       int      `json:"days,omitempty" jsonschema:"how far back to count (default 1, maximum 30)"`
	Limit      int      `json:"limit,omitempty" jsonschema:"maximum groups, largest first (default 200, maximum 500)"`
}

func (s *Server) mcpSummarizeLogs(ctx context.Context, in mcpSummarizeLogsInput) (mcpLogRows, error) {
	out := mcpLogRows{Origin: "graylog", Rows: []map[string]any{}}
	if len(in.GroupBy) < 1 || len(in.GroupBy) > 3 {
		return out, errors.New("group_by needs one to three field names")
	}
	for _, field := range in.GroupBy {
		if !reMCPField.MatchString(field) {
			return out, fmt.Errorf("invalid field name %q", field)
		}
	}
	query := strings.TrimSpace(in.Query)
	if in.Category != "" {
		var err error
		if query, err = mcpCategoryQuery(in.Category, in.Contains); err != nil {
			return out, err
		}
	} else if query == "" {
		return out, errors.New("category or query is required")
	} else if contains := strings.TrimSpace(in.Contains); contains != "" {
		query = "(" + query + `) AND "` + graylogdevicedata.EscapeValue(contains) + `"`
	}
	reader, err := graylogdevicedata.OpenReader(s.cfg, s.logger)
	if err != nil {
		return out, errors.New("device inventory unavailable")
	}
	defer reader.Close()
	if out.Query, err = s.mcpFirewallClause(ctx, reader, in.FirewallID, query); err != nil {
		return out, err
	}
	rows, err := reader.CountBy(out.Query, min(max(in.Days, 1), mcpGraylogMaxDays)*86400, in.GroupBy...)
	if err != nil {
		s.logger.Warn("mcp summarize_logs: graylog aggregation failed", "err", err)
		return out, fmt.Errorf("graylog search failed: %w", err)
	}
	slices.SortStableFunc(rows, func(a, b map[string]any) int {
		countA, _ := a["count"].(float64)
		countB, _ := b["count"].(float64)
		return cmp.Compare(countB, countA)
	})
	if limit := mcpLimit(in.Limit, mcpGraylogMaxRows); len(rows) > limit {
		rows, out.Truncated = rows[:limit], true
	}
	for _, row := range rows {
		out.Rows = append(out.Rows, mcpLogRow(row, true)) // grouping values can carry secrets too
	}
	return out, nil
}

type mcpSearchLogsInput struct {
	Query      string `json:"query" jsonschema:"Graylog search query"`
	FirewallID int    `json:"firewall_id,omitempty" jsonschema:"limit to one firewall's log sources; omit to search everything"`
	Hours      int    `json:"hours,omitempty" jsonschema:"how far back to search (default 24, maximum 720)"`
	Limit      int    `json:"limit,omitempty" jsonschema:"maximum messages (default 200, maximum 500)"`
}

func (s *Server) mcpSearchLogs(ctx context.Context, in mcpSearchLogsInput) (mcpLogRows, error) {
	query := strings.TrimSpace(in.Query)
	if query == "" {
		return mcpLogRows{Rows: []map[string]any{}}, errors.New("query is required")
	}
	return s.mcpScopedSearch(ctx, in.FirewallID, query, in.Hours, in.Limit, true)
}

func (s *Server) mcpScopedSearch(ctx context.Context, firewallID int, query string, hours, limit int, keepRaw bool) (mcpLogRows, error) {
	if firewallID != 0 {
		reader, err := graylogdevicedata.OpenReader(s.cfg, s.logger)
		if err != nil {
			return mcpLogRows{Rows: []map[string]any{}}, errors.New("device inventory unavailable")
		}
		defer reader.Close()
		if query, err = s.mcpFirewallClause(ctx, reader, firewallID, query); err != nil {
			return mcpLogRows{Rows: []map[string]any{}}, err
		}
	}
	return s.mcpGraylogSearch(ctx, query, hours, limit, keepRaw)
}

type mcpNetworkIssuesInput struct {
	FirewallID int `json:"firewall_id,omitempty" jsonschema:"one firewall, with live events from Graylog; omit for the stored issues of the whole fleet"`
	Days       int `json:"days,omitempty" jsonschema:"window for live events (default 1, maximum 30)"`
}

type mcpNetworkIssue struct {
	Kind       string `json:"kind" jsonschema:"blocked_port, port_errors, flapping_port, guard_event or vpn_down"`
	FirewallID int    `json:"firewall_id"`
	Firewall   string `json:"firewall"`
	Switch     string `json:"switch,omitempty"`
	Port       string `json:"port,omitempty"`
	Detail     string `json:"detail"`
	Since      string `json:"since,omitempty"`
}

type mcpNetworkIssuesOutput struct {
	Issues []mcpNetworkIssue `json:"issues"`
	Note   string            `json:"note,omitempty"`
}

func (s *Server) mcpNetworkIssues(ctx context.Context, in mcpNetworkIssuesInput) (mcpNetworkIssuesOutput, error) {
	out := mcpNetworkIssuesOutput{Issues: []mcpNetworkIssue{}}
	refs, err := s.mcpRefs(ctx, in.FirewallID)
	if err != nil {
		return out, err
	}
	names := make(map[int]string, len(refs))
	for _, ref := range refs {
		names[ref.ID] = ref.FQDN
	}
	blocked, err := graylogdevicedata.ListBlockedPorts(s.cfg.DataDir)
	if err != nil {
		return out, errors.New("device inventory unavailable")
	}
	for _, port := range blocked {
		if name, ok := names[port.FwID]; ok {
			out.Issues = append(out.Issues, mcpNetworkIssue{Kind: "blocked_port", FirewallID: port.FwID, Firewall: name,
				Switch: port.Switch, Port: port.Port, Detail: port.Reason, Since: port.Since})
		}
	}
	reader, err := graylogdevicedata.OpenReader(s.cfg, s.logger)
	if err != nil {
		return out, errors.New("device inventory unavailable")
	}
	defer reader.Close()
	for _, ref := range refs {
		ports, err := reader.Ports(ref.ID)
		if err != nil {
			s.logger.Warn("mcp list_network_issues: port read failed", "fw_id", ref.ID, "err", err)
			continue
		}
		for _, port := range ports {
			if port.Health != "" {
				out.Issues = append(out.Issues, mcpNetworkIssue{Kind: "port_errors", FirewallID: ref.ID, Firewall: ref.FQDN,
					Switch: port.SwitchName, Port: port.Port, Detail: port.Health, Since: port.LastChange})
			}
		}
	}
	if in.FirewallID == 0 {
		out.Note = "stored issues only; pass firewall_id for live events from Graylog"
		return out, nil
	}

	ref := refs[0]
	rangeSec := min(max(in.Days, 1), mcpGraylogMaxDays) * 86400
	events, err := reader.PortEvents(ref.FQDN, rangeSec)
	if err != nil {
		s.logger.Warn("mcp list_network_issues: graylog port events failed", "fw_id", ref.ID, "err", err)
		out.Note = "live switch events unavailable: Graylog search failed"
	}
	type portKey struct{ sw, port string }
	linkEvents := map[portKey]int{}
	var order []portKey
	for _, event := range events {
		key := portKey{event.SwitchName, event.Port}
		switch event.Kind {
		case "link":
			if linkEvents[key] == 0 {
				order = append(order, key)
			}
			linkEvents[key]++
		case "guard":
			out.Issues = append(out.Issues, mcpNetworkIssue{Kind: "guard_event", FirewallID: ref.ID, Firewall: ref.FQDN,
				Switch: event.SwitchName, Port: event.Port, Detail: event.To, Since: event.Time})
		}
	}
	for _, key := range order {
		if count := linkEvents[key]; count >= mcpGraylogFlapping {
			out.Issues = append(out.Issues, mcpNetworkIssue{Kind: "flapping_port", FirewallID: ref.ID, Firewall: ref.FQDN,
				Switch: key.sw, Port: key.port, Detail: fmt.Sprintf("%d link up/down events in the window", count)})
		}
	}
	tunnels, err := reader.VpnStatuses(ref.FQDN, rangeSec)
	if err != nil {
		s.logger.Warn("mcp list_network_issues: graylog vpn status failed", "fw_id", ref.ID, "err", err)
		out.Note = "live events incomplete: Graylog search failed"
	}
	for _, tunnel := range tunnels {
		if tunnel.Status == "down" {
			out.Issues = append(out.Issues, mcpNetworkIssue{Kind: "vpn_down", FirewallID: ref.ID, Firewall: ref.FQDN,
				Detail: strings.TrimSpace(tunnel.Type + " tunnel " + tunnel.Name + " " + tunnel.RemIP)})
		}
	}
	return out, nil
}
