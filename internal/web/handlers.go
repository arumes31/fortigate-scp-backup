package web

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"

	"github.com/arumes31/fortigate-scp-backup/internal/database"
	"github.com/arumes31/fortigate-scp-backup/internal/models"
	appsecurity "github.com/arumes31/fortigate-scp-backup/internal/security"
	"github.com/arumes31/fortigate-scp-backup/internal/session"
	"github.com/arumes31/fortigate-scp-backup/internal/sshhostkey"
	"github.com/arumes31/fortigate-scp-backup/internal/webui"
)

// ---- page data structs (each embeds Base for the shared layout) ----

type loginData struct {
	Error         string
	Lang          string
	RadiusEnabled bool
	ShowTOTP      bool
	Username      string
}

const csvRequestBodyTimeout = 2 * time.Minute

// loginView builds the login page data. TOTP is shown only when the encrypted
// pre-authentication cookie proves that this local user's password succeeded.
func (s *Server) loginView(r *http.Request, errMsg string) loginData {
	lang := langFromRequest(r)
	username, pendingTOTP := s.sess.PendingTOTP(r)
	return loginData{
		Error:         webui.Localize(lang, errMsg),
		Lang:          lang,
		RadiusEnabled: s.cfg.RadiusEnabled,
		ShowTOTP:      s.cfg.TOTPEnabled && pendingTOTP,
		Username:      username,
	}
}

// totpLoginView builds the second-factor form after the primary password step
// has established pending TOTP state.
func (s *Server) totpLoginView(r *http.Request, username, errMsg string) loginData {
	view := s.loginView(r, errMsg)
	view.ShowTOTP = true
	view.Username = username
	return view
}

type indexData struct {
	Base            BaseData
	Error           string
	Firewalls       []models.Firewall
	NextRuns        map[int]time.Time
	PendingHostKeys map[int]*sshhostkey.PendingKey
}

type backupsData struct {
	Base    BaseData
	FwID    int
	FQDN    string
	Backups []models.Backup
	Error   string
}

type errorsData struct {
	Base        BaseData
	Errors      []backupErrorView
	Error       string
	RetryQueued bool
}

type backupErrorView struct {
	models.BackupError
	NextRun time.Time
}

type activityLogData struct {
	Base       BaseData
	Logs       []models.ActivityLog
	Error      string
	Filters    activityLogFilterView
	HasFilters bool
	Total      int
	Page       int
	TotalPages int
	PrevURL    string
	NextURL    string
}

type activityLogFilterView struct {
	Query  string
	User   string
	Action string
	From   string
	To     string
}

type activityLogRequest struct {
	Filter models.ActivityLogFilter
	View   activityLogFilterView
	Page   int
}

type changePasswordData struct {
	Base    BaseData
	Error   string
	Success bool
}

type searchResult struct {
	FQDN     string
	Filename string
	Line     string
	Segments []searchSegment
}

type searchSegment struct {
	Text  string
	Match bool
}

type searchData struct {
	Base      BaseData
	Query     string
	Results   []searchResult
	Error     string
	Truncated bool
}

const (
	loginBodyLimit      = 64 << 10
	maxLoginUsernameLen = 256
)

// handleLogin renders and processes the login form (public route).
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.render(w, "login.html", s.loginView(r, ""))
		return
	}
	// Bound unauthenticated input before anything is parsed, limited or logged.
	r.Body = http.MaxBytesReader(w, r.Body, loginBodyLimit)
	if err := r.ParseForm(); err != nil || len(r.FormValue("username")) > maxLoginUsernameLen {
		s.render(w, "login.html", s.loginView(r, "Invalid credentials"))
		return
	}
	if r.FormValue("stage") == "totp" {
		s.handleTOTPLogin(w, r)
		return
	}
	s.handlePrimaryLogin(w, r)
}

// handlePrimaryLogin verifies a local password or RADIUS credentials and
// starts a TOTP challenge only for eligible local users.
func (s *Server) handlePrimaryLogin(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	username := r.FormValue("username")
	password := r.FormValue("password")

	// Brute-force guard: a per-(IP,username) bucket stops repeated guesses
	// against one account, and a per-IP aggregate bucket stops a password-spray
	// across many usernames from a single host (which never trips the former).
	ipKey := clientIP(r, s.cfg.TrustProxyHeaders)
	rlKey := ipKey + "|" + username
	if !s.acquireLoginAttempt(rlKey, ipKey) {
		s.store.LogActivity(username, "Login Blocked", "Too many failed attempts")
		s.render(w, "login.html", s.loginView(r, "Too many failed attempts. Please try again later."))
		return
	}

	user, localOK, err := s.store.AuthenticateLocal(ctx, username, password)
	if err != nil {
		// A database outage must not silently downgrade to RADIUS for local users.
		s.logger.Error("login user lookup failed", "user", username, "err", err)
		s.recordLoginFailure(username, "Login unavailable")
		s.render(w, "login.html", s.loginView(r, "Invalid credentials"))
		return
	}

	if localOK {
		if s.cfg.TOTPEnabled {
			if user == nil || user.TOTPSecret == "" {
				s.recordLoginFailure(username, "TOTP required but no secret found")
				s.render(w, "login.html", s.loginView(r, "TOTP required but no secret found"))
				return
			}
			// The password was right; the TOTP step reserves its own attempt.
			s.limiter.release(rlKey)
			s.ipLimiter.release(ipKey)
			if err := s.sess.BeginTOTP(w, r, username); err != nil {
				s.logger.Error("failed to begin TOTP login", "user", username, "err", err)
				s.render(w, "login.html", s.loginView(r, "Failed to establish session. Please try again."))
				return
			}
			s.render(w, "login.html", s.totpLoginView(r, username, ""))
			return
		}
		s.completeLogin(w, r, username, false, localRole(user), user, rlKey, ipKey)
		return
	}
	// A local username must not be shadowed by an identically named RADIUS
	// identity. Existing RADIUS rows remain eligible for their normal flow.
	if user != nil && !user.IsRadiusUser {
		s.recordLoginFailure(username, "Invalid credentials")
		s.render(w, "login.html", s.loginView(r, "Invalid credentials"))
		return
	}

	if groups, ok := s.auth.VerifyRadius(username, password); ok {
		role, allowed := s.radiusRole(groups)
		if !allowed {
			s.recordLoginFailure(username, "RADIUS Access-Accept lacks the required group")
			s.render(w, "login.html", s.loginView(r, "Invalid credentials"))
			return
		}
		if err := s.store.UpsertRadiusUser(ctx, username); err != nil {
			s.logger.Error("failed to upsert radius user", "user", username, "err", err)
		}
		if u, uerr := s.store.GetUserForLogin(ctx, username); uerr == nil {
			user = u
		}
		s.completeLogin(w, r, username, true, role, user, rlKey, ipKey)
		return
	}

	s.recordLoginFailure(username, "Invalid credentials")
	s.render(w, "login.html", s.loginView(r, "Invalid credentials"))
}

// handleTOTPLogin completes a pending local login when its bound session and
// six-digit second-factor code remain valid.
func (s *Server) handleTOTPLogin(w http.ResponseWriter, r *http.Request) {
	username, ok := s.sess.PendingTOTP(r)
	if !ok {
		s.render(w, "login.html", s.loginView(r, "Your sign-in expired. Please enter your password again."))
		return
	}

	ipKey := clientIP(r, s.cfg.TrustProxyHeaders)
	rlKey := ipKey + "|" + username
	if !s.acquireLoginAttempt(rlKey, ipKey) {
		s.store.LogActivity(username, "Login Blocked", "Too many failed attempts")
		s.render(w, "login.html", s.totpLoginView(r, username, "Too many failed attempts. Please try again later."))
		return
	}

	user, err := s.store.GetUserForLogin(r.Context(), username)
	if err != nil {
		s.logger.Error("TOTP user lookup failed", "user", username, "err", err)
	}
	if err != nil || user == nil || user.TOTPSecret == "" {
		_ = s.sess.ClearPendingTOTP(w, r)
		s.recordLoginFailure(username, "TOTP required but no secret found")
		s.render(w, "login.html", s.loginView(r, "Your sign-in expired. Please enter your password again."))
		return
	}

	totpCode := r.FormValue("totp_code")
	timeStep, valid := s.auth.VerifyTOTP(user.TOTPSecret, totpCode)
	if !validTOTPCode(totpCode) || !valid {
		s.recordLoginFailure(username, "Invalid TOTP code")
		s.render(w, "login.html", s.totpLoginView(r, username, "Invalid TOTP code"))
		return
	}
	consumed, err := s.store.ConsumeTOTP(r.Context(), user.ID, timeStep)
	if err != nil {
		s.logger.Error("failed to consume TOTP step", "user", username, "err", err)
	}
	if err != nil || !consumed {
		s.recordLoginFailure(username, "Replayed or unavailable TOTP code")
		s.render(w, "login.html", s.totpLoginView(r, username, "Invalid TOTP code"))
		return
	}
	s.completeLogin(w, r, username, false, localRole(user), user, rlKey, ipKey)
}

// localRole returns the stored role of a verified local account.
func localRole(user *models.User) string {
	if user == nil || user.Role == "" {
		return models.RoleOperator
	}
	return user.Role
}

// radiusRole maps the group values of a RADIUS Access-Accept (Filter-Id and
// Class) to an application role. With RADIUS_REQUIRED_GROUP set, an accept
// without that group is refused. With RADIUS_OPERATOR_GROUP set, only members
// of that group become operators and everyone else is a read-only viewer;
// without it every accepted RADIUS user keeps the legacy operator role.
func (s *Server) radiusRole(groups []string) (string, bool) {
	if s.cfg.RadiusRequiredGroup != "" && !slices.Contains(groups, s.cfg.RadiusRequiredGroup) {
		return "", false
	}
	if s.cfg.RadiusOperatorGroup == "" || slices.Contains(groups, s.cfg.RadiusOperatorGroup) {
		return models.RoleOperator, true
	}
	return models.RoleViewer, true
}

// validTOTPCode reports whether code has the six ASCII digits expected by the
// TOTP verifier.
func validTOTPCode(code string) bool {
	if len(code) != 6 {
		return false
	}
	for _, digit := range code {
		if digit < '0' || digit > '9' {
			return false
		}
	}
	return true
}

// acquireLoginAttempt reserves one attempt in both rate-limit buckets before
// credentials are checked, so parallel requests cannot exceed the limit.
func (s *Server) acquireLoginAttempt(rlKey, ipKey string) bool {
	// IP first: a blocked IP must not allocate an account bucket per username.
	if !s.ipLimiter.acquire(ipKey) {
		return false
	}
	if !s.limiter.acquire(rlKey) {
		s.ipLimiter.release(ipKey)
		return false
	}
	return true
}

// recordLoginFailure records a rejected attempt in the activity log. The
// attempt was already charged by acquireLoginAttempt.
func (s *Server) recordLoginFailure(username, details string) {
	s.store.LogActivity(username, "Login Failed", details)
}

// completeLogin resets the per-account failure counter, persists the
// authenticated session, and confines first-time local users to the
// password-change page. The per-IP aggregate bucket is deliberately not reset,
// so one valid login cannot be used to keep spraying other accounts; only this
// attempt's reservation is returned, and earlier failures decay on their own.
func (s *Server) completeLogin(w http.ResponseWriter, r *http.Request, username string, isRadius bool, role string, user *models.User, rlKey, ipKey string) {
	s.limiter.reset(rlKey)
	s.ipLimiter.release(ipKey)
	mustChange := user != nil && user.FirstLogin == 1 && !isRadius
	var opts []session.LoginOption
	if mustChange {
		opts = append(opts, session.RequirePasswordChange())
	}
	if err := s.sess.Login(w, r, username, isRadius, role, opts...); err != nil {
		// The session was not established, so do not report/redirect as success.
		s.logger.Error("failed to establish session", "user", username, "err", err)
		s.render(w, "login.html", s.loginView(r, "Failed to establish session. Please try again."))
		return
	}
	s.store.LogActivity(username, "Login Success", "User logged in")
	if role == models.RoleViewer {
		s.mcpRevokeUserTokens(username)
	}

	if mustChange {
		http.Redirect(w, r, "/change_password", http.StatusFound)
		return
	}
	http.Redirect(w, r, "/dashboard", http.StatusFound)
}

// handleLogout revokes the user's sessions server-side, clears the cookie and
// returns to the login screen.
func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	username := s.sess.User(r).Username
	if username == "" {
		username = "unknown"
	} else if err := s.store.RevokeSessions(r.Context(), username); err != nil {
		s.logger.Error("failed to revoke sessions", "user", username, "err", err)
	}
	if err := s.sess.Logout(w, r); err != nil {
		s.logger.Error("failed to clear session", "err", err)
	}
	s.store.LogActivity(username, "Logout", "User logged out")
	http.Redirect(w, r, "/login", http.StatusFound)
}

// handleIndex lists firewalls and handles adds (single form + CSV bulk upload).
func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	d := s.sess.User(r)

	if r.Method == http.MethodPost {
		// The server-wide ReadTimeout protects ordinary requests. CSV uploads get
		// a larger, explicit body-read window after their headers are accepted.
		if err := http.NewResponseController(w).SetReadDeadline(time.Now().Add(csvRequestBodyTimeout)); err != nil &&
			!errors.Is(err, http.ErrNotSupported) {
			s.logger.Debug("failed to set CSV request-body deadline", "err", err)
		}
		// Cap the request body to guard against oversized uploads (#38).
		r.Body = http.MaxBytesReader(w, r.Body, s.cfg.CSVMaxBytes)

		// Branch (a): CSV bulk upload.
		if file, header, ferr := r.FormFile("csv_file"); ferr == nil {
			defer func() { _ = file.Close() }()
			s.handleIndexCSV(w, r, file, header, d.Username)
			return
		}

		_ = r.ParseForm()

		// Branch (b): single firewall add. (Password changes go through
		// /change_password, which enforces the RADIUS-user guard; there is no
		// in-page password-change form posted here.)
		fqdn := r.FormValue("fqdn")
		username := r.FormValue("username")
		if username == "" {
			username = s.cfg.DefaultSCPUser
		}
		password := r.FormValue("password")
		if password == "" {
			password = s.cfg.DefaultSCPPassword
		}
		intervalMin, ierr := strconv.Atoi(strings.TrimSpace(r.FormValue("interval_minutes")))
		retention, rerr := strconv.Atoi(strings.TrimSpace(r.FormValue("retention_count")))
		sshRaw := "9422"
		if v := strings.TrimSpace(r.FormValue("ssh_port")); v != "" {
			sshRaw = v
		}
		sshPort, serr := strconv.Atoi(strings.TrimSpace(sshRaw))
		if ierr != nil || rerr != nil || serr != nil {
			msg := "Invalid input: "
			switch {
			case ierr != nil:
				msg += ierr.Error()
			case rerr != nil:
				msg += rerr.Error()
			default:
				msg += serr.Error()
			}
			s.render(w, "index.html", indexData{Base: s.base(r, "Firewalls", "firewalls"), Error: msg})
			return
		}

		cronExpr := strings.TrimSpace(r.FormValue("cron_expr"))
		id, err := s.store.AddFirewall(ctx, models.Firewall{
			FQDN: fqdn, Username: username, Password: password,
			IntervalMin: intervalMin, RetentionCount: retention,
			Status: "New", SSHPort: sshPort, CronExpr: cronExpr,
		})
		if err != nil {
			s.render(w, "index.html", indexData{Base: s.base(r, "Firewalls", "firewalls"), Error: "Invalid input: " + err.Error()})
			return
		}
		s.store.LogActivity(d.Username, "Create Firewall", fmt.Sprintf("Created firewall with ID %d and FQDN %s", id, fqdn))
		s.scheduleFirewall(id, intervalMin, cronExpr, 10*time.Second)
		// Post/Redirect/Get so a refresh does not re-submit the form (#31).
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}

	fws, err := s.store.ListFirewalls(ctx)
	if err != nil {
		s.logger.Error("failed to list firewalls", "err", err)
	}
	firstLogin, found, ferr := s.store.GetFirstLogin(ctx, d.Username)
	if ferr != nil {
		s.logger.Error("failed to get first_login", "user", d.Username, "err", ferr)
	}
	if found && firstLogin == 1 && !d.IsRadiusUser {
		http.Redirect(w, r, "/change_password", http.StatusFound)
		return
	}
	nextRuns := make(map[int]time.Time, len(fws))
	pendingHostKeys := make(map[int]*sshhostkey.PendingKey)
	for _, fw := range fws {
		if info, ok := s.sched.Info(BackupJobID(fw.ID)); ok {
			nextRuns[fw.ID] = info.NextRun
		}
		if s.hostKeyManager != nil {
			if pending, ok := s.hostKeyManager.Pending(fw.FQDN, fw.SSHPort); ok {
				pendingHostKeys[fw.ID] = &pending
			}
		}
	}
	s.render(w, "index.html", indexData{
		Base:            s.base(r, "Firewalls", "firewalls"),
		Firewalls:       fws,
		NextRuns:        nextRuns,
		PendingHostKeys: pendingHostKeys,
	})
}

// handleIndexCSV processes a bulk CSV upload from the index form.
func (s *Server) handleIndexCSV(w http.ResponseWriter, r *http.Request, file multipart.File, header *multipart.FileHeader, actor string) {
	ctx := r.Context()
	renderErr := func(msg string, fws []models.Firewall) {
		s.render(w, "index.html", indexData{Base: s.base(r, "Firewalls", "firewalls"), Error: msg, Firewalls: fws})
	}

	if header.Filename == "" {
		renderErr("No file selected", nil)
		return
	}
	if !strings.HasSuffix(strings.ToLower(header.Filename), ".csv") {
		renderErr("File must be a CSV", nil)
		return
	}

	cr := csv.NewReader(file)
	cr.FieldsPerRecord = -1
	records, err := cr.ReadAll()
	if err != nil {
		renderErr("Failed to process CSV: "+err.Error(), nil)
		return
	}
	if len(records) == 0 {
		renderErr("CSV must contain fqdn, interval_minutes, retention_count headers", nil)
		return
	}

	colIdx := make(map[string]int)
	for i, h := range records[0] {
		colIdx[strings.TrimSpace(h)] = i
	}
	for _, req := range []string{"fqdn", "interval_minutes", "retention_count"} {
		if _, ok := colIdx[req]; !ok {
			renderErr("CSV must contain fqdn, interval_minutes, retention_count headers", nil)
			return
		}
	}

	get := func(row []string, name string) (string, bool) {
		idx, ok := colIdx[name]
		if !ok || idx >= len(row) {
			return "", false
		}
		return row[idx], true
	}

	var rowErrors []string
	added := 0
	for i, row := range records[1:] {
		fqdnRaw, _ := get(row, "fqdn")
		fqdn := strings.TrimSpace(fqdnRaw)
		// Identify the row by line number and FQDN only. Never echo the raw
		// row, which contains the plaintext SCP password column.
		rowLabel := fmt.Sprintf("row %d (%s)", i+2, fqdn)

		username := s.cfg.DefaultSCPUser
		if v, ok := get(row, "username"); ok && strings.TrimSpace(v) != "" {
			username = strings.TrimSpace(v)
		}
		password := s.cfg.DefaultSCPPassword
		if v, ok := get(row, "password"); ok && strings.TrimSpace(v) != "" {
			password = strings.TrimSpace(v)
		}

		intervalRaw, _ := get(row, "interval_minutes")
		intervalMin, ierr := strconv.Atoi(strings.TrimSpace(intervalRaw))
		if ierr != nil {
			rowErrors = append(rowErrors, fmt.Sprintf("Invalid data in %s: %s", rowLabel, ierr.Error()))
			continue
		}
		retentionRaw, _ := get(row, "retention_count")
		retention, rerr := strconv.Atoi(strings.TrimSpace(retentionRaw))
		if rerr != nil {
			rowErrors = append(rowErrors, fmt.Sprintf("Invalid data in %s: %s", rowLabel, rerr.Error()))
			continue
		}
		sshRaw := "9422"
		if v, ok := get(row, "ssh_port"); ok && strings.TrimSpace(v) != "" {
			sshRaw = strings.TrimSpace(v)
		}
		sshPort, serr := strconv.Atoi(sshRaw)
		if serr != nil {
			rowErrors = append(rowErrors, fmt.Sprintf("Invalid data in %s: %s", rowLabel, serr.Error()))
			continue
		}

		if fqdn == "" {
			rowErrors = append(rowErrors, fmt.Sprintf("Missing FQDN in row %d", i+2))
			continue
		}

		id, aerr := s.store.AddFirewall(ctx, models.Firewall{
			FQDN: fqdn, Username: username, Password: password,
			IntervalMin: intervalMin, RetentionCount: retention,
			Status: "New", SSHPort: sshPort,
		})
		if aerr != nil {
			rowErrors = append(rowErrors, fmt.Sprintf("Invalid data in %s: %s", rowLabel, aerr.Error()))
			continue
		}
		added++
		s.store.LogActivity(actor, "Create Firewall", fmt.Sprintf("Created firewall with ID %d and FQDN %s via bulk upload", id, fqdn))
		s.scheduleFirewall(id, intervalMin, "", time.Duration(added*10)*time.Second)
	}

	if len(rowErrors) > 0 {
		fws, _ := s.store.ListFirewalls(ctx)
		renderErr("Some firewalls were not added due to errors: "+strings.Join(rowErrors, "; "), fws)
		return
	}
	http.Redirect(w, r, "/", http.StatusFound)
}

// scheduleFirewall registers a backup job, preferring a cron expression over
// the interval. No-op if a job already exists.
func (s *Server) scheduleFirewall(fwID, intervalMin int, cronExpr string, firstDelay time.Duration) {
	jobID := BackupJobID(fwID)
	if s.sched.Has(jobID) {
		return
	}
	if cronExpr != "" {
		if err := s.sched.ScheduleCron(jobID, cronExpr, func() { s.backup.Backup(fwID) }); err == nil {
			return
		} else {
			s.logger.Warn("invalid cron, using interval", "fw_id", fwID, "cron", cronExpr, "err", err)
		}
	}
	if intervalMin <= 0 {
		intervalMin = 180
	}
	s.sched.Schedule(jobID, time.Duration(intervalMin)*time.Minute, firstDelay, func() { s.backup.Backup(fwID) })
}

// handleListBackups shows the stored configurations for one firewall.
func (s *Server) handleListBackups(w http.ResponseWriter, r *http.Request) {
	fwID, err := strconv.Atoi(chi.URLParam(r, "fwID"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	firewall, err := s.store.GetFirewall(r.Context(), fwID)
	if errors.Is(err, database.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.logger.Error("failed to retrieve firewall for backups", "fw_id", fwID, "err", err)
		s.render(w, "backups.html", backupsData{Base: s.base(r, "Backups", "firewalls"), FwID: fwID, Error: "Failed to load firewall details"})
		return
	}
	base := s.base(r, "Backups · "+firewall.FQDN, "firewalls")
	backups, err := s.store.ListBackups(r.Context(), fwID)
	if err != nil {
		s.logger.Error("failed to retrieve backups", "fw", fwID, "err", err)
		s.render(w, "backups.html", backupsData{Base: base, FwID: fwID, FQDN: firewall.FQDN, Error: "Failed to load backups"})
		return
	}
	s.render(w, "backups.html", backupsData{Base: base, FwID: fwID, FQDN: firewall.FQDN, Backups: backups})
}

// handleDownload serves a stored configuration file, decrypting it on the fly
// when encryption at rest is enabled so the user always downloads plaintext.
func (s *Server) handleDownload(w http.ResponseWriter, r *http.Request) {
	filename := chi.URLParam(r, "*")
	diskPath, err := appsecurity.JoinWithin(s.cfg.BackupDir, filename)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	raw, err := os.ReadFile(diskPath)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	plain, err := s.cipher.Decrypt(raw)
	if err != nil {
		s.logger.Error("failed to decrypt backup for download", "file", filename, "err", err)
		http.Error(w, "failed to read backup", http.StatusInternalServerError)
		return
	}
	s.store.LogActivity(s.sess.User(r).Username, "Download Config", "Downloaded configuration file: "+filename)
	w.Header().Set("Content-Disposition", "attachment; filename=\""+filepath.Base(filename)+"\"")
	http.ServeContent(w, r, filepath.Base(filename), time.Time{}, bytes.NewReader(plain))
}

// handleDeleteFirewall removes a firewall, its backups, its files and its job.
func (s *Server) handleDeleteFirewall(w http.ResponseWriter, r *http.Request) {
	fwID, err := strconv.Atoi(chi.URLParam(r, "fwID"))
	if err != nil {
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}
	actor := s.sess.User(r).Username
	fqdn, err := s.store.DeleteFirewall(r.Context(), fwID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			s.store.LogActivity(actor, "Delete Firewall Failed", fmt.Sprintf("Firewall not found: fw_id %d", fwID))
		} else {
			s.logger.Error("failed to delete firewall", "fw", fwID, "err", err)
			s.store.LogActivity(actor, "Delete Firewall Failed", fmt.Sprintf("Failed to delete firewall fw_id %d: %s", fwID, err.Error()))
		}
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}
	if rerr := os.RemoveAll(filepath.Join(s.cfg.BackupDir, strconv.Itoa(fwID))); rerr != nil {
		s.logger.Error("failed to remove backup directory", "fw", fwID, "err", rerr)
	}
	s.sched.Remove(BackupJobID(fwID))
	s.store.LogActivity(actor, "Delete Firewall", fmt.Sprintf("Deleted firewall %s with ID %d", fqdn, fwID))
	http.Redirect(w, r, "/", http.StatusFound)
}

// handleErrors lists firewalls whose last backup failed.
func (s *Server) handleErrors(w http.ResponseWriter, r *http.Request) {
	base := s.base(r, "Errors", "firewalls")
	errs, err := s.store.ListErrors(r.Context())
	if err != nil {
		s.logger.Error("failed to retrieve errors", "err", err)
		s.render(w, "errors.html", errorsData{Base: base, Error: "Could not load backup failures. Retry the request or check the application log."})
		return
	}
	views := make([]backupErrorView, 0, len(errs))
	for _, failure := range errs {
		view := backupErrorView{BackupError: failure}
		if info, ok := s.sched.Info(BackupJobID(failure.ID)); ok {
			view.NextRun = info.NextRun
		}
		views = append(views, view)
	}
	s.render(w, "errors.html", errorsData{
		Base: base, Errors: views, RetryQueued: r.URL.Query().Get("retry") == "queued",
	})
}

// handleBackupNow triggers an asynchronous backup then returns to the index so
// the request does not block on the SSH/SCP timeout.
func (s *Server) handleBackupNow(w http.ResponseWriter, r *http.Request) {
	returnTo := "/"
	if r.FormValue("return_to") == "/errors" {
		returnTo = "/errors"
	}
	fwID, err := strconv.Atoi(chi.URLParam(r, "fwID"))
	if err != nil || fwID <= 0 {
		s.store.LogActivity(s.sess.User(r).Username, "Backup Now Failed", "Rejected manual backup with invalid firewall ID")
		http.Redirect(w, r, returnTo, http.StatusSeeOther)
		return
	}
	if _, err := s.store.GetFirewall(r.Context(), fwID); err != nil {
		s.logger.Warn("manual backup rejected", "fw_id", fwID, "err", err)
		s.store.LogActivity(s.sess.User(r).Username, "Backup Now Failed", fmt.Sprintf("Rejected manual backup for unknown fw_id %d", fwID))
		http.Redirect(w, r, returnTo, http.StatusSeeOther)
		return
	}
	s.store.LogActivity(s.sess.User(r).Username, "Backup Now", fmt.Sprintf("Manual backup triggered for fw_id %d", fwID))
	s.backup.Enqueue(fwID)
	if returnTo == "/errors" {
		returnTo += "?retry=queued"
	}
	http.Redirect(w, r, returnTo, http.StatusSeeOther)
}

// handleChangePassword renders and processes the password change form.
func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	d := s.sess.User(r)
	base := s.base(r, "Change Password", "password")

	if d.IsRadiusUser {
		s.store.LogActivity(d.Username, "Password Change Attempt", "Password change denied for RADIUS user")
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	if r.Method != http.MethodPost {
		s.render(w, "change_password.html", changePasswordData{
			Base: base, Success: r.URL.Query().Get("updated") == "1",
		})
		return
	}

	oldPassword := r.FormValue("old_password")
	newPassword := r.FormValue("new_password")
	confirm := r.FormValue("confirm_password")
	if err := appsecurity.ValidateNewPassword(oldPassword, newPassword, confirm); err != nil {
		s.store.LogActivity(d.Username, "Password Change Rejected", "Local password policy rejected the request")
		s.render(w, "change_password.html", changePasswordData{Base: base, Error: err.Error()})
		return
	}
	// Guessing the current password is rate limited like login guesses.
	rlKey := "change_password|" + d.Username
	if !s.limiter.acquire(rlKey) {
		s.store.LogActivity(d.Username, "Password Change Blocked", "Too many failed attempts")
		s.render(w, "change_password.html", changePasswordData{Base: base, Error: "Too many failed attempts. Please try again later."})
		return
	}
	ok, err := s.store.ChangePassword(ctx, d.Username, oldPassword, newPassword)
	if err != nil {
		s.logger.Error("failed to change password", "user", d.Username, "err", err)
		s.render(w, "change_password.html", changePasswordData{Base: base, Error: "Failed to change password"})
		return
	}
	if ok {
		s.limiter.reset(rlKey)
		s.store.LogActivity(d.Username, "Change Password", "Password changed successfully")
		// The store revoked every session of this user; keep only this one.
		if err := s.sess.PasswordChanged(w, r); err != nil {
			s.logger.Error("failed to refresh session after password change", "user", d.Username, "err", err)
		}
		http.Redirect(w, r, "/change_password?updated=1", http.StatusSeeOther)
		return
	}
	s.render(w, "change_password.html", changePasswordData{Base: base, Error: "Current password is incorrect."})
}

// handleSearch searches the newest configuration of every firewall.
func (s *Server) handleSearch(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	data := searchData{Base: s.base(r, "Search", "search")}

	if r.Method == http.MethodPost {
		started := time.Now()
		actor := s.sess.User(r).Username
		if actor == "" {
			actor = "unknown"
		}
		outcome := "empty"
		defer func() {
			duration := time.Since(started)
			details := fmt.Sprintf("outcome=%s results=%d truncated=%t duration_ms=%d", outcome, len(data.Results), data.Truncated, duration.Milliseconds())
			s.store.LogActivity(actor, "Configuration Search", details)
			s.logger.Info("configuration search completed", "actor", actor, "outcome", outcome,
				"result_count", len(data.Results), "truncated", data.Truncated, "dur_ms", duration.Milliseconds())
		}()
		query := r.FormValue("query")
		data.Query = query
		if query != "" {
			pattern, err := buildSearchPattern(query)
			if err != nil {
				outcome = "invalid"
				data.Error = "Invalid search pattern: " + err.Error()
				s.render(w, "search.html", data)
				return
			}

			refs, err := s.store.ListFirewallRefs(ctx)
			if err != nil {
				outcome = "error"
				data.Error = "An error occurred during search: " + err.Error()
				s.render(w, "search.html", data)
				return
			}
			for _, ref := range refs {
				results := s.searchFirewall(ref, pattern, maxSearchResults-len(data.Results))
				data.Results = append(data.Results, results...)
				if len(data.Results) >= maxSearchResults {
					data.Truncated = true
					break
				}
			}
			if data.Truncated {
				outcome = "truncated"
			} else if len(data.Results) > 0 {
				outcome = "success"
			}
		}
	}
	s.render(w, "search.html", data)
}

// maxSearchResults caps how many matching lines a single search buffers and
// renders. A broad query (e.g. "*") otherwise matches every line of every
// firewall's decrypted config, exhausting memory.
const maxSearchResults = 1000

// buildSearchPattern converts a user query into a case-insensitive regexp where
// '*' is a wildcard and everything else is treated literally. Invalid UTF-8 in
// the query is sanitized so the pattern always compiles.
func buildSearchPattern(query string) (*regexp.Regexp, error) {
	parts := strings.Split(query, "*")
	for i, p := range parts {
		parts[i] = regexp.QuoteMeta(strings.ToValidUTF8(p, ""))
	}
	return regexp.Compile("(?i)" + strings.Join(parts, ".*"))
}

// searchFirewall scans the newest .conf file of one firewall for pattern matches.
func (s *Server) searchFirewall(ref models.FirewallRef, pattern *regexp.Regexp, limit int) []searchResult {
	if limit <= 0 {
		return nil
	}
	fwDir := filepath.Join(s.cfg.BackupDir, strconv.Itoa(ref.ID))
	entries, err := os.ReadDir(fwDir)
	if err != nil {
		return nil
	}

	var latest string
	var latestMod time.Time
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".conf") {
			continue
		}
		info, ierr := e.Info()
		if ierr != nil {
			continue
		}
		if latest == "" || info.ModTime().After(latestMod) {
			latest = e.Name()
			latestMod = info.ModTime()
		}
	}
	if latest == "" {
		return nil
	}

	fpath := filepath.Join(fwDir, latest)
	raw, err := os.ReadFile(fpath)
	if err != nil {
		s.logger.Error("error reading file", "path", fpath, "err", err)
		return nil
	}
	plain, err := s.cipher.Decrypt(raw)
	if err != nil {
		s.logger.Error("error decrypting file", "path", fpath, "err", err)
		return nil
	}

	relName := filepath.ToSlash(filepath.Join(strconv.Itoa(ref.ID), latest))
	var results []searchResult
	sc := bufio.NewScanner(bytes.NewReader(plain))
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if pattern.MatchString(line) {
			trimmed := strings.TrimSpace(line)
			results = append(results, searchResult{
				FQDN:     ref.FQDN,
				Filename: relName,
				Line:     trimmed,
				Segments: searchLineSegments(trimmed, pattern),
			})
			if len(results) >= limit {
				break
			}
		}
	}
	return results
}

func searchLineSegments(line string, pattern *regexp.Regexp) []searchSegment {
	indexes := pattern.FindAllStringIndex(line, -1)
	if len(indexes) == 0 {
		return []searchSegment{{Text: line}}
	}
	segments := make([]searchSegment, 0, len(indexes)*2+1)
	last := 0
	for _, index := range indexes {
		if index[0] > last {
			segments = append(segments, searchSegment{Text: line[last:index[0]]})
		}
		if index[1] > index[0] {
			segments = append(segments, searchSegment{Text: line[index[0]:index[1]], Match: true})
		}
		last = index[1]
	}
	if last < len(line) {
		segments = append(segments, searchSegment{Text: line[last:]})
	}
	return segments
}

const activityPageSize = 100

const (
	activityQueryMaxRunes    = 256
	activityIdentityMaxRunes = 128
)

func parseActivityLogRequest(r *http.Request, location *time.Location) (activityLogRequest, error) {
	if location == nil {
		location = time.UTC
	}
	values := r.URL.Query()
	request := activityLogRequest{
		View: activityLogFilterView{
			Query:  strings.TrimSpace(values.Get("q")),
			User:   strings.TrimSpace(values.Get("user")),
			Action: strings.TrimSpace(values.Get("action")),
			From:   strings.TrimSpace(values.Get("from")),
			To:     strings.TrimSpace(values.Get("to")),
		},
		Page: 1,
	}
	if utf8.RuneCountInString(request.View.Query) > activityQueryMaxRunes {
		return request, errors.New("query is too long")
	}
	if utf8.RuneCountInString(request.View.User) > activityIdentityMaxRunes {
		return request, errors.New("user filter is too long")
	}
	if utf8.RuneCountInString(request.View.Action) > activityIdentityMaxRunes {
		return request, errors.New("action filter is too long")
	}
	request.Filter.Query = request.View.Query
	request.Filter.Username = request.View.User
	request.Filter.Action = request.View.Action
	if request.View.From != "" {
		from, err := time.ParseInLocation(time.DateOnly, request.View.From, location)
		if err != nil {
			return request, errors.New("invalid from date; use YYYY-MM-DD")
		}
		request.Filter.From = from
	}
	if request.View.To != "" {
		to, err := time.ParseInLocation(time.DateOnly, request.View.To, location)
		if err != nil {
			return request, errors.New("invalid to date; use YYYY-MM-DD")
		}
		request.Filter.To = to.AddDate(0, 0, 1)
	}
	if !request.Filter.From.IsZero() && !request.Filter.To.IsZero() && !request.Filter.From.Before(request.Filter.To) {
		return request, errors.New("from date must not be after to date")
	}
	if page, err := strconv.Atoi(values.Get("page")); err == nil && page > 0 {
		request.Page = page
	}
	return request, nil
}

func (view activityLogFilterView) hasFilters() bool {
	return view.Query != "" || view.User != "" || view.Action != "" || view.From != "" || view.To != ""
}

func activityLogPageURL(view activityLogFilterView, page int) string {
	values := url.Values{}
	for key, value := range map[string]string{
		"q": view.Query, "user": view.User, "action": view.Action, "from": view.From, "to": view.To,
	} {
		if value != "" {
			values.Set(key, value)
		}
	}
	if page > 1 {
		values.Set("page", strconv.Itoa(page))
	}
	if encoded := values.Encode(); encoded != "" {
		return "/activity_log?" + encoded
	}
	return "/activity_log"
}

// handleActivityLog renders a page of activity, newest first.
func (s *Server) handleActivityLog(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	base := s.base(r, "Activity Log", "activity")
	request, err := parseActivityLogRequest(r, s.cfg.TZ)
	if err != nil {
		s.render(w, "activity_log.html", activityLogData{
			Base: base, Error: err.Error(), Filters: request.View,
			HasFilters: request.View.hasFilters(), Page: 1, TotalPages: 1,
		})
		return
	}
	total, err := s.store.CountActivityLogs(ctx, request.Filter)
	if err != nil {
		s.logger.Error("failed to count activity logs", "err", err)
		s.render(w, "activity_log.html", activityLogData{
			Base: base, Error: "Failed to load activity-log count", Filters: request.View,
			HasFilters: request.View.hasFilters(), Page: 1, TotalPages: 1,
		})
		return
	}
	totalPages := (total + activityPageSize - 1) / activityPageSize
	if totalPages < 1 {
		totalPages = 1
	}
	if request.Page > totalPages {
		request.Page = totalPages
	}
	logs, err := s.store.ListActivityLogs(ctx, request.Filter, activityPageSize, (request.Page-1)*activityPageSize)
	if err != nil {
		s.logger.Error("failed to retrieve activity logs", "err", err)
		s.render(w, "activity_log.html", activityLogData{
			Base: base, Error: "Failed to load activity logs", Filters: request.View,
			HasFilters: request.View.hasFilters(), Page: request.Page, TotalPages: totalPages,
		})
		return
	}
	data := activityLogData{
		Base: base, Logs: logs, Filters: request.View, HasFilters: request.View.hasFilters(),
		Total: total, Page: request.Page, TotalPages: totalPages,
	}
	if request.Page > 1 {
		data.PrevURL = activityLogPageURL(request.View, request.Page-1)
	}
	if request.Page < totalPages {
		data.NextURL = activityLogPageURL(request.View, request.Page+1)
	}
	s.render(w, "activity_log.html", data)
}
