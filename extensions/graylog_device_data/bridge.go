package graylogdevicedata

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/arumes31/fortigate-scp-backup/internal/config"
)

// This file is the exported, read-only bridge the core MCP server uses, so the
// storage layout and the Graylog wire format stay owned by this package.

// Search runs one relative-range Graylog search and returns the raw messages,
// newest first. query is sent as given.
func Search(ctx context.Context, cfg *config.Config, query string, rangeSec, limit int) ([]map[string]any, error) {
	graylogURL := strings.TrimRight(cfg.GraylogURL, "/")
	if graylogURL == "" || cfg.GraylogToken == "" {
		return nil, errors.New("graylog not configured (GRAYLOG_URL/GRAYLOG_TOKEN)")
	}
	params := url.Values{}
	params.Set("query", query)
	params.Set("range", strconv.Itoa(rangeSec))
	params.Set("limit", strconv.Itoa(limit))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, graylogURL+"/api/search/universal/relative?"+params.Encode(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(cfg.GraylogToken+":token")))
	req.Header.Set("Accept", "application/json")

	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return nil, fmt.Errorf("graylog request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 400 {
		// Graylog's own error text (e.g. a query-syntax complaint) is what the caller needs.
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("graylog returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(snippet)))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, err
	}
	var data struct {
		Messages []struct {
			Message map[string]any `json:"message"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(body, &data); err != nil {
		return nil, fmt.Errorf("decode graylog response: %w", err)
	}
	out := make([]map[string]any, 0, len(data.Messages))
	for _, m := range data.Messages {
		out = append(out, m.Message)
	}
	return out, nil
}

// EscapeValue escapes a value for use inside a quoted Graylog phrase.
func EscapeValue(value string) string { return escapeGraylogValue(value) }

// Reader gives read-only access to the stored snapshots and the per-firewall
// Graylog fetchers without mounting the extension.
type Reader struct {
	e  *Extension
	db *sql.DB
}

// OpenReader opens the extension's database read-only. A missing database
// (extension disabled or never fetched) is not an error: stored lookups then
// return nothing.
func OpenReader(cfg *config.Config, logger *slog.Logger) (*Reader, error) {
	r := &Reader{e: &Extension{cfg: cfg, logger: logger, dataDir: cfg.DataDir}}
	dbFile := filepath.Join(cfg.DataDir, "graylog-device-data.db")
	if _, err := os.Stat(dbFile); err != nil {
		if os.IsNotExist(err) {
			return r, nil
		}
		return nil, err
	}
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(dbFile)+"?mode=ro")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	r.db, r.e.db = db, db
	return r, nil
}

// Close releases the database handle.
func (r *Reader) Close() {
	if r.db != nil {
		_ = r.db.Close()
	}
}

// Devices returns the stored client inventory of one firewall.
func (r *Reader) Devices(fwID int) ([]Device, error) {
	if r.db == nil {
		return nil, nil
	}
	devices, _, err := r.e.listDevices(fwID)
	return devices, err
}

// Ports returns the stored switch-port states of one firewall.
func (r *Reader) Ports(fwID int) ([]StpPort, error) {
	if r.db == nil {
		return nil, nil
	}
	return r.e.listStp(fwID)
}

// SourceClause returns the Graylog source filter for one firewall, covering
// both nodes of an HA cluster.
func (r *Reader) SourceClause(fqdn string) string {
	return buildSourceQuery(`source:"%s"`, r.e.graylogSources(fqdn))
}

// PortEvents fetches the firewall's switch-port events (STP role/state, guard,
// link) of the last rangeSec seconds from Graylog, newest first.
func (r *Reader) PortEvents(fqdn string, rangeSec int) ([]StpEvent, error) {
	_, events, _, err := r.e.fetchStpStates(fqdn, strconv.Itoa(rangeSec))
	return events, err
}

// VpnStatuses fetches each tunnel's last-known state from Graylog.
func (r *Reader) VpnStatuses(fqdn string, rangeSec int) ([]VpnStatus, error) {
	return r.e.fetchVpnStatuses(fqdn, strconv.Itoa(rangeSec))
}

// CountBy counts the messages matching query per combination of the given
// fields (Graylog aggregation), with the newest timestamp of each group. Rows
// are keyed by field name plus "count" and "last_seen".
func (r *Reader) CountBy(query string, rangeSec int, fields ...string) ([]map[string]any, error) {
	body := aggregateRequest{
		Query:     query,
		Timerange: aggregateTimerange{Type: "relative", Range: rangeSec},
		Metrics:   []aggregateMetric{{Function: "count"}, {Function: "latest", Field: "timestamp"}},
	}
	for _, field := range fields {
		body.GroupBy = append(body.GroupBy, aggregateGroup{Field: field, Limit: 1000})
	}
	schema, datarows, err := r.e.queryGraylogAggregate(body, "MCP", "")
	if err != nil {
		return nil, err
	}
	out := make([]map[string]any, 0, len(datarows))
	for _, datarow := range datarows {
		row := map[string]any{}
		for i, column := range schema {
			if i >= len(datarow) {
				break
			}
			switch {
			case column.ColumnType == "grouping":
				row[column.Field] = datarow[i]
			case column.Function == "count":
				row["count"] = datarow[i]
			default:
				row["last_seen"] = datarow[i]
			}
		}
		out = append(out, row)
	}
	return out, nil
}
