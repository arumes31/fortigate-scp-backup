// Package web wires the HTTP layer for the main application: the chi router,
// the embedded template engine (one shared design system) and static assets.
// Handlers live in handlers.go.
package web

import (
	"bytes"
	"context"
	"database/sql"
	"embed"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"log/slog"
	"mime"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"

	"github.com/arumes31/fortigate-scp-backup/internal/backup"
	"github.com/arumes31/fortigate-scp-backup/internal/config"
	"github.com/arumes31/fortigate-scp-backup/internal/crypto"
	"github.com/arumes31/fortigate-scp-backup/internal/models"
	"github.com/arumes31/fortigate-scp-backup/internal/scheduler"
	"github.com/arumes31/fortigate-scp-backup/internal/session"
	"github.com/arumes31/fortigate-scp-backup/internal/sshhostkey"
	"github.com/arumes31/fortigate-scp-backup/internal/webui"
	"golang.org/x/crypto/ssh"
)

//go:embed templates/*.html
var templatesFS embed.FS

//go:embed static/*
var staticFS embed.FS

func init() {
	// The embedded static FileServer picks Content-Type by extension. Register
	// the self-hosted font types explicitly so they are served correctly on every
	// platform (Go's built-in table / the OS registry may not include them).
	_ = mime.AddExtensionType(".woff2", "font/woff2")
	_ = mime.AddExtensionType(".woff", "font/woff")
}

// Authenticator is the subset of internal/auth used by the login handler.
type Authenticator interface {
	VerifyRadius(username, password string) ([]string, bool)
	VerifyTOTP(secret, code string) (int64, bool)
}

// BaseData carries the shared layout fields every page embeds as `.Base`.
type BaseData struct {
	Title                 string
	Username              string
	ExtEnabled            bool
	ExtFgtConfGenEnabled  bool
	ExtFgtPolSplitEnabled bool
	ExtFgtConfConvEnabled bool
	ExtFgtConfTailEnabled bool
	IsRadius              bool // RADIUS users cannot change their password locally
	CSRFToken             string
	Lang                  string // UI language: "en" (default) or "de"
	Active                string // nav key: firewalls|search|activity|admvpn|password
	ReturnTo              string
	Shell                 webui.ShellLabels
	Navigation            []webui.NavGroup
}

// Server holds the dependencies shared by every handler.
type Server struct {
	cfg     *config.Config
	store   Store
	sched   *scheduler.Scheduler
	backup  *backup.Service
	sess    *session.Manager
	auth    Authenticator
	cipher  *crypto.Cipher
	limiter *loginLimiter
	// ipLimiter is a per-source-IP aggregate guard so a password-spray across
	// many usernames from one host is throttled even though each (IP,username)
	// bucket in limiter never reaches its own threshold.
	ipLimiter       *loginLimiter
	hub             *sseHub
	logger          *slog.Logger
	hostKeyMu       sync.RWMutex
	hostKeyCallback ssh.HostKeyCallback
	hostKeyManager  *sshhostkey.Manager
	healthMu        sync.RWMutex
	healthProbes    map[string]func(context.Context) string

	pages map[string]pageTmpl

	// Insights SQLite handle (audit cache, custom rules, exemptions,
	// topology shares), opened lazily per Server. See insightsDB().
	insightsMu sync.Mutex
	insights   *sql.DB

	// warmSem bounds concurrent audit-cache warms (full config parses) so a
	// fleet-wide backup burst cannot pile up dozens of parses at once.
	warmSem chan struct{}

	// auditRuns tracks in-flight audit recomputations (full config parses)
	// for the dashboard's "currently running" card.
	auditRuns runningTracker

	// licenseInFlight coalesces concurrent license fetches per firewall
	// (daily sweep vs manual refresh), keyed by firewall ID.
	licenseInFlight sync.Map

	// Fleet-sweep progress for the Licenses and IPAM pages (polled by their
	// JS); begin() on each also coalesces concurrent sweeps.
	licenseProgress sweepProgress
	ipamProgress    sweepProgress

	// CVE refreshes are coalesced across scheduled and manual triggers. The
	// server-owned context lets Shutdown cancel and join a running refresh.
	cveRefresh         func(context.Context, *sql.DB, string) error
	cveRefreshMu       sync.Mutex
	cveRefreshActive   bool
	cveRefreshStopping bool
	cveRefreshWG       sync.WaitGroup
	cveRefreshCtx      context.Context
	cveRefreshCancel   context.CancelFunc

	// mcpEntra verifies Microsoft Entra ID access tokens for /mcp (nil when
	// Entra sign-in is not configured; replaced by tests).
	mcpEntra *oidc.IDTokenVerifier

	// mcpForwards caches analyzed port forwardings per firewall ID
	// (mcpForwardCache), keyed on the newest backup filename.
	mcpForwards sync.Map
}

// SetHostKeyCallback configures the verified host-key policy used by live SSH
// collectors. It must be called before a collection is started.
func (s *Server) SetHostKeyCallback(callback ssh.HostKeyCallback) {
	s.hostKeyMu.Lock()
	defer s.hostKeyMu.Unlock()
	s.hostKeyCallback = callback
}

// SetHostKeyManager wires the application-managed persistent TOFU policy and
// makes pending key rotations available to the firewall UI.
func (s *Server) SetHostKeyManager(manager *sshhostkey.Manager) {
	s.hostKeyManager = manager
	if manager != nil {
		s.SetHostKeyCallback(manager.Callback())
	}
}

func (s *Server) hostKeyCallbackForSSH() ssh.HostKeyCallback {
	s.hostKeyMu.RLock()
	defer s.hostKeyMu.RUnlock()
	return s.hostKeyCallback
}

type pageTmpl struct {
	render func(io.Writer, any) error
}

// BackupJobID is the scheduler job id for a firewall. main.go and the handlers
// both use this so add/remove/rebuild stay consistent.
func BackupJobID(fwID int) string { return fmt.Sprintf("backup_firewall_%d", fwID) }

// New builds the Server and parses all templates.
func New(cfg *config.Config, store Store, sched *scheduler.Scheduler,
	backupSvc *backup.Service, sess *session.Manager, auth Authenticator, cipher *crypto.Cipher, logger *slog.Logger) (*Server, error) {
	cveCtx, cveCancel := context.WithCancel(context.Background())
	s := &Server{
		cfg: cfg, store: store, sched: sched, backup: backupSvc,
		sess: sess, auth: auth, cipher: cipher, logger: logger,
		limiter:          newLoginLimiter(cfg.LoginMaxAttempts, time.Duration(cfg.LoginLockoutMinutes)*time.Minute),
		ipLimiter:        newLoginLimiter(cfg.LoginMaxAttempts*4, time.Duration(cfg.LoginLockoutMinutes)*time.Minute),
		hub:              newSSEHub(),
		healthProbes:     make(map[string]func(context.Context) string),
		warmSem:          make(chan struct{}, 2),
		cveRefresh:       refreshCVECache,
		cveRefreshCtx:    cveCtx,
		cveRefreshCancel: cveCancel,
	}
	if s.mcpEntraConfigured() {
		// The key set is fetched lazily, so startup never depends on Microsoft.
		issuer := "https://login.microsoftonline.com/" + cfg.MCPEntraTenantID + "/v2.0"
		keys := oidc.NewRemoteKeySet(context.Background(), "https://login.microsoftonline.com/"+cfg.MCPEntraTenantID+"/discovery/v2.0/keys")
		s.mcpEntra = oidc.NewVerifier(issuer, keys, &oidc.Config{ClientID: cfg.MCPEntraClientID})
	}
	if err := s.parseTemplates(); err != nil {
		cveCancel()
		return nil, err
	}
	sess.SetEpochStore(store)
	if cfg.CVEAutoUpdate {
		interval := time.Duration(cfg.CVERefreshHours) * time.Hour
		if interval <= 0 {
			interval = 24 * time.Hour
		}
		sched.Schedule("cve-refresh", interval, 30*time.Second, s.refreshCVECacheJob)
	}
	// License/entitlement data changes rarely; one fleet sweep per day keeps
	// the inventory and the dashboard expiry card fresh without SSH churn.
	sched.Schedule("license-refresh", 24*time.Hour, 2*time.Minute, s.refreshLicensesJob)
	// IPAM aggregates from cached audit parses; the daily recompute (plus the
	// on-demand button) keeps the stored snapshot at most a day old without
	// ever parsing configs inside a page request.
	sched.Schedule("ipam-refresh", 24*time.Hour, 5*time.Minute, s.refreshIPAM)
	return s, nil
}

// RegisterHealth adds or replaces a bounded component probe exposed by
// /healthz. The endpoint remains a liveness probe and never exposes raw errors.
func (s *Server) RegisterHealth(name string, probe func(context.Context) string) {
	name = strings.TrimSpace(name)
	if name == "" || probe == nil {
		return
	}
	s.healthMu.Lock()
	s.healthProbes[name] = probe
	s.healthMu.Unlock()
}

// BroadcastStatus pushes a firewall status change to any connected SSE clients.
// On a successful backup it also pre-warms the audit cache in the background so
// the audit and topology pages stay instant.
func (s *Server) BroadcastStatus(fwID int, status string) {
	s.hub.broadcast("backup", fwID, status)
	if status == "Success" {
		go s.WarmAuditCache(fwID)
	}
}

// BroadcastOp pushes an operation lifecycle event (kind: "analysis",
// "devicedata", "sshdiag", "audit", "live"; status: "started"/"finished") to
// connected SSE clients. The dashboard prints these to the SYS_STDOUT panel
// and refreshes the currently-running card; extensions publish through the
// extension.Deps.BroadcastOp hook.
func (s *Server) BroadcastOp(kind string, fwID int, status string) {
	s.hub.broadcast(kind, fwID, status)
}

// Shutdown releases resources that would otherwise keep the process alive
// during a graceful stop. It signals SSE streams to end so http.Server.Shutdown
// (which does not cancel their request contexts) can complete promptly.
func (s *Server) Shutdown() {
	s.hub.shutdown()
	s.limiter.Close()
	s.ipLimiter.Close()
	s.cveRefreshMu.Lock()
	s.cveRefreshStopping = true
	if s.cveRefreshCancel != nil {
		s.cveRefreshCancel()
	}
	s.cveRefreshMu.Unlock()
	s.cveRefreshWG.Wait()
}

var funcMap = template.FuncMap{
	"hasPrefix":      strings.HasPrefix,
	"hasSuffix":      strings.HasSuffix,
	"contains":       strings.Contains,
	"lower":          strings.ToLower,
	"upper":          strings.ToUpper,
	"trim":           strings.TrimSpace,
	"add":            func(a, b int) int { return a + b },
	"sub":            func(a, b int) int { return a - b },
	"fmtTime":        fmtTime,
	"fmtMachineTime": fmtMachineTime,
	"fmtBytes":       fmtBytes,
	"T":              tr,
	"L":              webui.Localize,
	"i18nJSON":       i18nJSON,
	"i18nJSONAttr":   i18nJSONAttr,
	"isZero":         func(t time.Time) bool { return t.IsZero() },
}

// fmtTime renders a timestamp for display, or "—" when zero.
func fmtTime(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	return t.UTC().Format("2006-01-02 15:04:05 UTC")
}

// fmtMachineTime renders an instant for the datetime attribute of a time
// element. UTC keeps server output deterministic; ui.js may switch the visible
// value to the user's browser timezone.
func fmtMachineTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// fmtBytes renders a byte count in human units.
func fmtBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for x := n / unit; x >= unit; x /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "KMGTPE"[exp])
}

func (s *Server) parseTemplates() error {
	entries, err := templatesFS.ReadDir("templates")
	if err != nil {
		return err
	}
	pages := make(map[string]pageTmpl)
	for _, e := range entries {
		name := e.Name()
		if name == "base.html" {
			continue
		}
		content, err := templatesFS.ReadFile("templates/" + name)
		if err != nil {
			return err
		}
		if strings.Contains(string(content), `{{define "content"}}`) {
			renderer, err := webui.ParsePage(templatesFS, "templates/"+name, funcMap)
			if err != nil {
				return err
			}
			pages[name] = pageTmpl{render: renderer.Render}
		} else {
			t := template.New(name).Funcs(funcMap)
			if _, err := t.Parse(string(content)); err != nil {
				return err
			}
			execName := name
			pages[name] = pageTmpl{render: func(destination io.Writer, data any) error {
				return t.ExecuteTemplate(destination, execName, data)
			}}
		}
	}
	s.pages = pages
	return nil
}

// render executes a named page template into a buffer, then flushes it.
func (s *Server) render(w http.ResponseWriter, name string, data any) {
	p, ok := s.pages[name]
	if !ok {
		s.logger.Error("template not found", "name", name)
		http.Error(w, "template not found: "+name, http.StatusInternalServerError)
		return
	}
	var buf bytes.Buffer
	if err := p.render(&buf, data); err != nil {
		s.logger.Error("template render failed", "name", name, "err", err)
		http.Error(w, "render error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = buf.WriteTo(w)
}

// base builds the shared layout data for the current request.
func (s *Server) base(r *http.Request, title, active string) BaseData {
	page := s.PageBase(r, title, active)
	return BaseData{
		Title:                 page.Title,
		Username:              page.Username,
		ExtEnabled:            s.cfg.ExtAdmVpnConf,
		ExtFgtConfGenEnabled:  s.cfg.ExtFgtConfGen,
		ExtFgtPolSplitEnabled: s.cfg.ExtFgtPolSplit,
		ExtFgtConfConvEnabled: s.cfg.ExtFgtConfConv,
		ExtFgtConfTailEnabled: s.cfg.ExtFgtConfTail,
		IsRadius:              page.IsRadius,
		CSRFToken:             page.CSRFToken,
		Lang:                  page.Lang,
		Active:                page.Active,
		ReturnTo:              page.ReturnTo,
		Shell:                 page.Shell,
		Navigation:            page.Navigation,
	}
}

// PageBase builds the shared presentation-only context for an authenticated
// Core or extension page. Identity and navigation are exposed only when the
// request has passed through LoginRequired; a valid cookie on a public route
// is intentionally insufficient.
func (s *Server) PageBase(r *http.Request, title, active string) webui.BaseData {
	lang := langFromRequest(r)
	base := webui.BaseData{
		Title: title, Lang: lang, Active: active, ReturnTo: r.URL.RequestURI(),
		Shell: webui.ShellText(lang),
	}
	d, ok := s.sess.AuthenticatedUser(r)
	if !ok {
		return base
	}

	base.Username = d.Username
	base.IsRadius = d.IsRadiusUser
	base.CSRFToken = d.CSRFToken
	base.Navigation = webui.Navigation(webui.NavigationOptions{
		Lang:     lang,
		Active:   active,
		AdmVPN:   s.cfg.ExtAdmVpnConf,
		ConfGen:  s.cfg.ExtFgtConfGen,
		PolSplit: s.cfg.ExtFgtPolSplit,
		ConfConv: s.cfg.ExtFgtConfConv,
		ConfTail: s.cfg.ExtFgtConfTail,
		Reports:  s.cfg.ExtFgtReports && s.CanReadReports(r),
		// Mirrors viewerMayAccess, which denies /search to viewers.
		HideSearch: d.Role == models.RoleViewer,
		// Mirrors viewerMayAccess, which denies /mcp_access to viewers.
		MCP: s.cfg.MCPEnabled && d.Role != models.RoleViewer,
	})
	return base
}

// Routes builds the main router. Extensions are mounted by the caller.
func (s *Server) Routes() chi.Router {
	r := chi.NewRouter()
	r.Use(middleware.RequestID)
	r.Use(exposeRequestID)
	r.Use(s.accessLog)
	// gzip/deflate for HTML/JSON/JS/CSS: the fleet-sized JSON payloads (IPAM
	// snapshot, topology data) compress ~10×. SSE is unaffected — chi only
	// compresses its default content types, which exclude text/event-stream.
	r.Use(middleware.Compress(5))
	r.Use(securityHeaders(s.cfg.EnableHSTS))
	// Keep recovery inside response/security middleware so a generated 500 page
	// retains the same headers and compression behavior as every other page.
	r.Use(s.recoverer)
	r.Use(s.sess.CSRFProtected)
	// Role enforcement sits on the root router so it also covers extensions.
	r.Use(s.enforceRoles)

	r.NotFound(s.handleNotFound)
	r.MethodNotAllowed(s.handleMethodNotAllowed)

	// Static assets.
	staticSub, _ := fs.Sub(staticFS, "static")
	r.Handle("/static/*", http.StripPrefix("/static/", http.FileServer(http.FS(staticSub))))

	// Public / unauthenticated.
	r.HandleFunc("/login", s.handleLogin)
	r.Get("/healthz", s.handleHealthz)
	r.Get("/readyz", s.handleReadyz)
	// MCP endpoint for AI clients: bearer-token authenticated, off unless MCP_ENABLED.
	if s.cfg.MCPEnabled {
		r.Handle("/mcp", s.mcpHandler())
		if s.mcpEntraConfigured() {
			// RFC 9728 discovery, at the root and at the path-suffixed location.
			r.Handle("/.well-known/oauth-protected-resource", s.mcpResourceMetadata())
			r.Handle("/.well-known/oauth-protected-resource/mcp", s.mcpResourceMetadata())
		}
	}
	// Shared topology views: access is granted by an unguessable token.
	r.Get("/topology/shared/{token}", s.handleTopologyShared)
	r.Get("/topology/shared/{token}/data", s.handleTopologySharedData)
	r.Get("/topology/shared/{token}/devices", s.handleTopologySharedDevices)

	// Authenticated.
	r.Group(func(pr chi.Router) {
		pr.Use(s.sess.LoginRequired)
		// State-changing actions are POST-only so they cannot be triggered by a
		// plain GET navigation/prefetch/<img> (SameSite=Lax then blocks the
		// cross-site POST). The templates submit these via forms.
		pr.Post("/logout", s.handleLogout)
		pr.Post("/lang", s.handleSetLang)
		pr.HandleFunc("/", s.handleIndex)
		pr.Get("/dashboard", s.handleDashboard)
		pr.Get("/dashboard/stats", s.handleDashboardStats)
		pr.Post("/backup_now_all_failed", s.handleRetryAllFailed)
		pr.Get("/audit", s.handleAudit)
		pr.Get("/audit/results/{fwID}", s.handleAuditResults)
		pr.HandleFunc("/audit/exemption", s.handleAuditExemption)
		pr.HandleFunc("/audit/custom_rule", s.handleAuditCustomRule)
		pr.HandleFunc("/audit/cve_refresh", s.handleAuditCVERefresh)
		pr.HandleFunc("/audit/ticket", s.handleAuditTicket)
		pr.Get("/licenses", s.handleLicenses)
		pr.Get("/licenses/status", s.handleLicenseStatus)
		pr.Post("/licenses/refresh/{fwID}", s.handleLicenseRefresh)
		pr.Post("/licenses/refresh_all", s.handleLicenseRefreshAll)
		pr.Get("/ipam", s.handleIPAM)
		pr.Get("/ipam/data", s.handleIPAMData)
		pr.Post("/ipam/refresh", s.handleIPAMRefresh)
		pr.Get("/topology", s.handleTopology)
		pr.Get("/topology/data/{fwID}", s.handleTopologyData)
		pr.Post("/topology/share", s.handleTopologyShareCreate)
		pr.Get("/topology/shares", s.handleTopologyShareList)
		pr.Post("/topology/share/revoke", s.handleTopologyShareRevoke)
		pr.Get("/download_bundle", s.handleDownloadBundle)
		pr.Get("/backups/{fwID}", s.handleListBackups)
		pr.Get("/backups/{fwID}/compare", s.handleBackupCompare)
		pr.Get("/download/*", s.handleDownload)
		pr.Get("/errors", s.handleErrors)
		pr.Post("/backup_now/{fwID}", s.handleBackupNow)
		pr.Post("/test_connection/{fwID}", s.handleTestConnection)
		pr.Get("/change_password", s.handleChangePassword)
		pr.Post("/change_password", s.handleChangePassword)
		pr.Get("/search", s.handleSearch)
		pr.Post("/search", s.handleSearch)
		pr.Get("/activity_log", s.handleActivityLog)
		pr.Get("/events", s.handleEvents)
		pr.Post("/delete/{fwID}", s.handleDeleteFirewall)
		pr.Post("/ssh_host_key/accept/{fwID}", s.handleAcceptHostKey)
		if s.cfg.MCPEnabled {
			pr.Get("/mcp_access", s.handleMCPAccess)
			pr.Post("/mcp_access", s.handleMCPAccess)
			pr.Post("/mcp_access/revoke", s.handleMCPTokenRevoke)
		}
	})

	return r
}
