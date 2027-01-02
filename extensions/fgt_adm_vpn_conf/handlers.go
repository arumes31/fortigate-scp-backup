package fgtadmvpnconf

import (
	"bytes"
	"database/sql"
	"embed"
	"encoding/csv"
	"fmt"
	"html/template"
	"io"
	"mime"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/arumes31/fortigate-scp-backup/internal/webui"
)

//go:embed templates/fgt_adm_vpn_conf_index.html templates/fgt_adm_vpn_conf_edit_form.html static/*
var templatesFS embed.FS

const indexTemplate = "fgt_adm_vpn_conf_index.html"
const editFormTemplate = "fgt_adm_vpn_conf_edit_form.html"

func (e *Extension) parseTemplates() error {
	page, err := webui.ParsePage(templatesFS, "templates/"+indexTemplate, nil)
	if err != nil {
		return err
	}
	editTemplate, err := template.New(editFormTemplate).Funcs(template.FuncMap{"L": webui.Localize}).ParseFS(templatesFS, "templates/"+editFormTemplate)
	if err != nil {
		return err
	}
	e.page = page
	e.editTemplate = editTemplate
	return nil
}

// formGet returns the posted value for key, or def when the key is entirely
// absent (mirroring Python request.form.get(key, default)).
func formGet(r *http.Request, key, def string) string {
	if vs, ok := r.PostForm[key]; ok {
		if len(vs) > 0 {
			return vs[0]
		}
		return ""
	}
	return def
}

// formHas reports whether a key is present in the posted form (checkbox test).
func formHas(r *http.Request, key string) bool {
	return len(r.PostForm[key]) > 0
}

func (e *Extension) serverError(w http.ResponseWriter, err error) {
	e.logger.Error("fgt_adm_vpn_conf handler error", "err", err)
	http.Error(w, "An error occurred. Check logs for details.", http.StatusInternalServerError)
}

// ---- index ------------------------------------------------------------------

type indexData struct {
	Base                   webui.BaseData
	Configs                []configRow
	GraylogTimeframe       string
	AvailableIPsCount      int
	AvailableIPsPercentage string
}

// editFormData is an explicit browser-safe projection. Stored PSKs are
// deliberately absent so adding a template field cannot accidentally disclose
// either secret in the edit response.
type editFormData struct {
	Lang             string
	CSRFToken        string
	ID               int64
	Kundenname       string
	Standort         string
	RemoteipFull     string
	WanInterface     string
	LanInterface     string
	Firewallname     string
	CompanyName      string
	Radiusmgt        string
	GraylogEnabled   bool
	ClusterHostnames string
}

func browserSafeEditFormData(c *VpnConfig) editFormData {
	return editFormData{
		ID: c.ID, Kundenname: c.Kundenname, Standort: c.Standort,
		RemoteipFull: c.RemoteipFull, WanInterface: c.WanInterface,
		LanInterface: c.LanInterface, Firewallname: c.Firewallname, CompanyName: c.companyIdentifier(),
		Radiusmgt: c.Radiusmgt, GraylogEnabled: c.GraylogEnabled,
		ClusterHostnames: c.ClusterHostnames,
	}
}

func (e *Extension) index(w http.ResponseWriter, r *http.Request) {
	configs, err := e.allConfigs()
	if err != nil {
		e.logger.Error("fgt_adm_vpn_conf index error", "err", err)
		http.Error(w, "An error occurred in the FGT ADM VPN Config page. Check logs for details.", http.StatusInternalServerError)
		return
	}
	available, total, err := e.availableIPs()
	if err != nil {
		e.logger.Error("fgt_adm_vpn_conf index error", "err", err)
		http.Error(w, "An error occurred in the FGT ADM VPN Config page. Check logs for details.", http.StatusInternalServerError)
		return
	}
	count := len(available)
	pct := 0.0
	if total > 0 {
		pct = float64(count) / float64(total) * 100
	}

	rows := make([]configRow, 0, len(configs))
	for _, c := range configs {
		rows = append(rows, makeConfigRow(c, e.tz))
	}

	data := indexData{
		Base:                   e.pageBase(r, "FGT ADM VPN Config", "admvpn"),
		Configs:                rows,
		GraylogTimeframe:       e.graylogTimeframe(),
		AvailableIPsCount:      count,
		AvailableIPsPercentage: fmt.Sprintf("%.2f", pct),
	}

	if err := e.page.RenderHTTP(w, data); err != nil {
		e.serverError(w, err)
	}
}

// ---- add --------------------------------------------------------------------

func (e *Extension) add(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	kundenname := strings.TrimSpace(r.PostForm.Get("kundenname"))
	standort := strings.TrimSpace(r.PostForm.Get("standort"))
	if kundenname == "" || standort == "" {
		http.Error(w, "Error: Kundenname and Standort are required.", http.StatusBadRequest)
		return
	}

	remoteip, err := e.nextAvailableIP()
	if err != nil {
		e.serverError(w, err)
		return
	}
	if remoteip == "" {
		_, _ = w.Write([]byte("No available IP in the pool."))
		return
	}
	lastOctet := remoteip[strings.LastIndex(remoteip, ".")+1:]
	remoteip1st := "10.150.11." + lastOctet

	dnsName := "fgt-" + kundenname + "-" + standort
	dnsNameFull := dnsName + ".adm.eworx.at"

	firewallname := formGet(r, "firewallname", "")
	if firewallname == "" {
		firewallname = kundenname + "-" + standort
	}

	companyName := strings.TrimSpace(formGet(r, "connectwise_company_name", ""))
	if err := validateCompanyIdentifier(companyName); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	c := &VpnConfig{
		Kundenname:       kundenname,
		Standort:         standort,
		RemoteipFull:     remoteip,
		RemoteipFull1st:  remoteip1st,
		Ike2Username:     "vpn-adm-" + kundenname + "-" + standort,
		WanInterface:     formGet(r, "wan_interface", "wan1"),
		LanInterface:     formGet(r, "lan_interface", "loopback"),
		DnsName:          dnsName,
		Firewallname:     firewallname,
		CompanyName:      companyName,
		IpsecPskRo:       formGet(r, "ipsec_psk_ro", "psauto"),
		IpsecPskHci:      formGet(r, "ipsec_psk_hci", "psauto"),
		Radiusmgt:        formGet(r, "radiusmgt", "YES"),
		DnsNameFull:      dnsNameFull,
		GraylogEnabled:   formHas(r, "graylog_enabled"),
		ClusterHostnames: formGet(r, "cluster_hostnames", ""),
	}
	if err := validateVpnConfigFields(c); err != nil {
		http.Error(w, "Error: "+err.Error(), http.StatusBadRequest)
		return
	}
	if err := validateChangedNames(&VpnConfig{}, c); err != nil {
		http.Error(w, "Error: "+err.Error(), http.StatusBadRequest)
		return
	}
	if err := e.insertConfig(c); err != nil {
		e.serverError(w, err)
		return
	}
	e.log(r, "FGT ADM VPN - Add", fmt.Sprintf(
		"Added entry (ID: %d) for %s - %s; fields: %s",
		c.ID, kundenname, standort, strings.Join(admVPNAddFieldNames, ", "),
	))
	http.Redirect(w, r, e.Prefix()+"/", http.StatusSeeOther)
}

// ---- edit -------------------------------------------------------------------

// editForm renders the browser-safe edit fragment with its CSRF token.
func (e *Extension) editForm(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	c, err := e.getConfig(id)
	if err == sql.ErrNoRows {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		e.serverError(w, err)
		return
	}
	data := browserSafeEditFormData(c)
	data.Lang = "en"
	if e.pageBase != nil {
		base := e.pageBase(r, "FGT ADM VPN Config", "admvpn")
		data.Lang = base.Lang
		data.CSRFToken = base.CSRFToken
	}
	var buf bytes.Buffer
	if err := e.editTemplate.ExecuteTemplate(&buf, editFormTemplate, data); err != nil {
		e.serverError(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = buf.WriteTo(w)
}

func (e *Extension) editSubmit(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	c, err := e.getConfig(id)
	if err == sql.ErrNoRows {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		e.serverError(w, err)
		return
	}
	if err := parseBoundedEditForm(w, r); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	if r.MultipartForm != nil {
		defer func() { _ = r.MultipartForm.RemoveAll() }()
	}
	before := *c

	kundenname := strings.TrimSpace(r.PostForm.Get("kundenname"))
	standort := strings.TrimSpace(r.PostForm.Get("standort"))
	if kundenname == "" || standort == "" {
		http.Error(w, "Error: Kundenname and Standort are required.", http.StatusBadRequest)
		return
	}
	c.Kundenname = kundenname
	c.Standort = standort
	// An omitted interface field keeps the stored value.
	c.WanInterface = formGet(r, "wan_interface", c.WanInterface)
	c.LanInterface = formGet(r, "lan_interface", c.LanInterface)
	c.GraylogEnabled = formHas(r, "graylog_enabled")
	c.ClusterHostnames = formGet(r, "cluster_hostnames", "")

	newRemote := strings.TrimSpace(r.PostForm.Get("remoteip_full"))
	// Require a valid IPv4: RemoteipFull1st is derived from the last octet, so an
	// empty or IPv6 value would produce a broken "10.150.11." and drop the row
	// out of IP-pool accounting.
	ip4 := net.ParseIP(newRemote).To4()
	if ip4 == nil {
		http.Error(w, "Error: A valid IPv4 remote address is required.", http.StatusBadRequest)
		return
	}
	if newRemote != c.RemoteipFull {
		taken, err := e.remoteIPTaken(newRemote, c.ID)
		if err != nil {
			e.serverError(w, err)
			return
		}
		if taken {
			http.Error(w, fmt.Sprintf("Error: IP address %s is already in use by another entry.", newRemote), http.StatusBadRequest)
			return
		}
	}
	c.RemoteipFull = newRemote
	c.RemoteipFull1st = fmt.Sprintf("10.150.11.%d", ip4[3])

	if replacement := r.PostForm.Get("ipsec_psk_ro"); replacement != "" {
		c.IpsecPskRo = replacement
	}
	if replacement := r.PostForm.Get("ipsec_psk_hci"); replacement != "" {
		c.IpsecPskHci = replacement
	}
	c.Radiusmgt = r.PostForm.Get("radiusmgt")

	firewallname := formGet(r, "firewallname", "")
	if firewallname != "" {
		c.Firewallname = firewallname
	} else {
		c.Firewallname = c.Kundenname + "-" + c.Standort
	}

	companyName := strings.TrimSpace(formGet(r, "connectwise_company_name", ""))
	if err := validateCompanyIdentifier(companyName); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	c.CompanyName = companyName

	c.DnsName = "fgt-" + c.Kundenname + "-" + c.Standort
	c.DnsNameFull = c.DnsName + ".adm.eworx.at"
	c.Ike2Username = "vpn-adm-" + c.Kundenname + "-" + c.Standort

	if err := validateVpnConfigFields(c); err != nil {
		http.Error(w, "Error: "+err.Error(), http.StatusBadRequest)
		return
	}
	if err := validateChangedNames(&before, c); err != nil {
		http.Error(w, "Error: "+err.Error(), http.StatusBadRequest)
		return
	}
	if err := e.updateConfigFull(c); err != nil {
		e.serverError(w, err)
		return
	}
	changed := changedEditFieldNames(&before, c)
	if len(changed) == 0 {
		changed = []string{"none"}
	}
	e.log(r, "FGT ADM VPN - Edit", fmt.Sprintf(
		"Edited entry (ID: %d) for %s - %s; changed fields: %s",
		c.ID, c.Kundenname, c.Standort, strings.Join(changed, ", "),
	))
	http.Redirect(w, r, e.Prefix()+"/", http.StatusSeeOther)
}

const maxEditFormBytes = 1 << 20

var admVPNEditFieldNames = []string{
	"kundenname", "standort", "firewallname", "connectwise_company_name", "remoteip_full",
	"wan_interface", "lan_interface", "ipsec_psk_ro", "ipsec_psk_hci",
	"radiusmgt", "cluster_hostnames", "graylog_enabled",
}

var admVPNAddFieldNames = []string{
	"kundenname", "standort", "firewallname", "connectwise_company_name", "remoteip_full",
	"wan_interface", "lan_interface", "ipsec_psk_ro", "ipsec_psk_hci",
	"radiusmgt", "dns_name_full", "graylog_enabled", "cluster_hostnames",
}

// parseBoundedEditForm accepts the browser's multipart FormData request and the
// native form fallback, rejects files and ambiguous duplicate fields, and caps
// the entire request before any database mutation is attempted.
func parseBoundedEditForm(w http.ResponseWriter, r *http.Request) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxEditFormBytes)
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil {
		return err
	}
	switch mediaType {
	case "multipart/form-data":
		err = r.ParseMultipartForm(maxEditFormBytes)
	case "application/x-www-form-urlencoded":
		err = r.ParseForm()
	default:
		return fmt.Errorf("unsupported edit form content type")
	}
	if err != nil {
		return err
	}
	if r.MultipartForm != nil && len(r.MultipartForm.File) != 0 {
		return fmt.Errorf("edit form must not contain files")
	}
	for _, field := range admVPNEditFieldNames {
		if len(r.PostForm[field]) > 1 {
			return fmt.Errorf("duplicate edit field")
		}
	}
	return nil
}

func changedEditFieldNames(before, after *VpnConfig) []string {
	changed := make([]string, 0, len(admVPNEditFieldNames))
	compare := func(name string, isChanged bool) {
		if isChanged {
			changed = append(changed, name)
		}
	}
	compare("kundenname", before.Kundenname != after.Kundenname)
	compare("standort", before.Standort != after.Standort)
	compare("firewallname", before.Firewallname != after.Firewallname)
	compare("connectwise_company_name", before.CompanyName != after.CompanyName)
	compare("remoteip_full", before.RemoteipFull != after.RemoteipFull)
	compare("wan_interface", before.WanInterface != after.WanInterface)
	compare("lan_interface", before.LanInterface != after.LanInterface)
	compare("ipsec_psk_ro", before.IpsecPskRo != after.IpsecPskRo)
	compare("ipsec_psk_hci", before.IpsecPskHci != after.IpsecPskHci)
	compare("radiusmgt", before.Radiusmgt != after.Radiusmgt)
	compare("cluster_hostnames", before.ClusterHostnames != after.ClusterHostnames)
	compare("graylog_enabled", before.GraylogEnabled != after.GraylogEnabled)
	return changed
}

// ---- delete -----------------------------------------------------------------

func (e *Extension) delete(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	c, err := e.getConfig(id)
	if err == sql.ErrNoRows {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		e.serverError(w, err)
		return
	}
	if err := e.deleteConfig(id); err != nil {
		e.serverError(w, err)
		return
	}
	e.log(r, "FGT ADM VPN - Delete", fmt.Sprintf("Deleted config for %s - %s (ID: %d)", c.Kundenname, c.Standort, id))
	http.Redirect(w, r, e.Prefix()+"/", http.StatusSeeOther)
}

// ---- removal commands -------------------------------------------------------

// removalCommands returns the FortiGate CLI that tears down what this entry
// created. It is shown in the delete-confirmation modal so the operator removes
// the config from the device(s) before the entry is deleted from the app.
func (e *Extension) removalCommands(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	c, err := e.getConfig(id)
	if err == sql.ErrNoRows {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		e.serverError(w, err)
		return
	}
	if err := validateVpnConfigFields(c); err != nil {
		http.Error(w, "Error: this entry contains unsafe values; edit it first. "+err.Error(), http.StatusUnprocessableEntity)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, buildRemovalCommands(c))
}

// ---- generate ---------------------------------------------------------------

func (e *Extension) generateSingle(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		_, _ = w.Write([]byte("Entry not found."))
		return
	}
	c, err := e.getConfig(id)
	if err == sql.ErrNoRows {
		_, _ = w.Write([]byte("Entry not found."))
		return
	}
	if err != nil {
		e.serverError(w, err)
		return
	}
	buf, err := e.buildConfigZip(c)
	if err != nil {
		e.serverError(w, err)
		return
	}
	e.log(r, "FGT ADM VPN - Download", fmt.Sprintf("Generated and downloaded config for %s - %s (ID: %d)", c.Kundenname, c.Standort, id))
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="fgt_adm_config_%s-%s.zip"`, c.Kundenname, c.Standort))
	_, _ = w.Write(buf.Bytes())
}

// ---- export CSV -------------------------------------------------------------

func (e *Extension) exportCSV(w http.ResponseWriter, r *http.Request) {
	configs, err := e.allConfigs()
	if err != nil {
		e.serverError(w, err)
		return
	}
	// PSKs are left out unless explicitly requested; a secret-free export
	// re-imports without touching the stored keys.
	includeSecrets := r.URL.Query().Get("include_secrets") == "1"
	w.Header().Set("Content-Type", "text/csv")
	w.Header().Set("Content-Disposition", "attachment; filename=vpn_configs_backup.csv")

	if err := writeConfigsCSV(w, configs, includeSecrets); err != nil {
		e.logger.Error("ADM VPN CSV export failed", "err", err)
		return
	}
	if includeSecrets {
		e.log(r, "FGT ADM VPN - Export", "Exported all configs to CSV including IPsec PSKs")
		return
	}
	e.log(r, "FGT ADM VPN - Export", "Exported all configs to CSV")
}

// ---- export bookmarks -------------------------------------------------------

func (e *Extension) exportBookmarks(w http.ResponseWriter, r *http.Request) {
	configs, err := e.allConfigs()
	if err != nil {
		e.serverError(w, err)
		return
	}
	ts := time.Now().Unix()

	var b strings.Builder
	b.WriteString("<!DOCTYPE NETSCAPE-Bookmark-file-1>\n")
	b.WriteString("<!-- This is an automatically generated file.\n")
	b.WriteString("     It will be read and overwritten.\n")
	b.WriteString("     DO NOT EDIT! -->\n")
	b.WriteString(`<META HTTP-EQUIV="Content-Type" CONTENT="text/html; charset=UTF-8">` + "\n")
	b.WriteString("<TITLE>Bookmarks</TITLE>\n")
	b.WriteString("<H1>Bookmarks</H1>\n")
	b.WriteString("<DL><p>\n")
	fmt.Fprintf(&b, "    <DT><H3 ADD_DATE=\"%d\" LAST_MODIFIED=\"%d\">FGT ADM VPN</H3>\n", ts, ts)
	b.WriteString("    <DL><p>\n")
	for _, c := range configs {
		url := fmt.Sprintf("https://%s:9443", c.DnsNameFull)
		name := fmt.Sprintf("FGT ADM - %s - %s", c.Kundenname, c.Standort)
		fmt.Fprintf(&b, "        <DT><A HREF=\"%s\" ADD_DATE=\"%d\">%s</A>\n", url, ts, name)
	}
	b.WriteString("    </DL><p>\n")
	b.WriteString("</DL><p>\n")

	w.Header().Set("Content-Type", "text/html")
	w.Header().Set("Content-Disposition", "attachment; filename=fgt_adm_bookmarks.html")
	_, _ = io.WriteString(w, b.String())
	e.log(r, "FGT ADM VPN - Export Bookmarks", "Exported all DNS names to browser bookmarks")
}

// ---- Graylog DSV -----------------------------------------------------

func (e *Extension) graylogDSV(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !e.dsvAuthorized(r) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	configs, err := e.enabledConfigs()
	if err != nil {
		e.serverError(w, err)
		return
	}
	lines := []string{"Firewallname;Remote_IP;Status"}
	for _, c := range configs {
		if c.RemoteipFull == "" {
			continue
		}
		if c.ClusterHostnames != "" {
			for _, h := range splitHostnames(c.ClusterHostnames) {
				lines = append(lines, fmt.Sprintf("%s;%s;active", h, c.RemoteipFull))
			}
		} else if c.Firewallname != "" {
			lines = append(lines, fmt.Sprintf("%s;%s;active", c.Firewallname, c.RemoteipFull))
		}
	}
	w.Header().Set("Content-Type", "text/plain")
	_, _ = io.WriteString(w, strings.Join(lines, "\n"))
}

// ---- CSV import -------------------------------------------------------------

func (e *Extension) importCSV(w http.ResponseWriter, r *http.Request) {
	// Cap the upload so an oversized multipart body is rejected up front rather
	// than being read entirely into memory by FormFile/io.ReadAll below.
	r.Body = http.MaxBytesReader(w, r.Body, e.cfg.CSVMaxBytes)
	file, _, err := r.FormFile("file")
	if err != nil {
		_, _ = w.Write([]byte("No file uploaded."))
		return
	}
	defer func() { _ = file.Close() }()

	data, err := io.ReadAll(file)
	if err != nil {
		e.serverError(w, err)
		return
	}
	// utf-8-sig: strip a leading UTF-8 BOM if present.
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})

	cr := csv.NewReader(bytes.NewReader(data))
	cr.FieldsPerRecord = -1
	records, err := cr.ReadAll()
	if err != nil {
		_, _ = fmt.Fprintf(w, "Failed to parse CSV: %v", err)
		return
	}
	if len(records) == 0 {
		_, _ = w.Write([]byte("No file uploaded."))
		return
	}

	header := records[0]
	colMap := map[string]int{}
	headerLower := map[string]bool{}
	for i, h := range header {
		key := strings.ToLower(strings.TrimSpace(h))
		colMap[key] = i
		headerLower[key] = true
	}

	expectedCols := []string{
		"kundenname", "standort", "remoteip-full", "remoteip-full-1st",
		"ipsec-psk-ro", "ipsec-psk-hci", "radiusmgt", "wan-interface", "lan-interface", "firewallname",
		"connectwise company name",
	}
	var missing []string
	for _, col := range expectedCols {
		if !headerLower[col] {
			missing = append(missing, col)
		}
	}
	if len(missing) > 0 {
		_, _ = w.Write([]byte("Missing required CSV columns: " + strings.Join(missing, ", ")))
		return
	}

	cell := func(row []string, name string) string {
		if idx, ok := colMap[name]; ok && idx < len(row) {
			return csvUnescapeCell(strings.TrimSpace(row[idx]))
		}
		return ""
	}

	var errorsList []string
	for i, row := range records[1:] {
		rowNo := i + 2 // header is row 1, first data row is row 2
		if len(row) == 0 || cell(row, "kundenname") == "xxxx" {
			continue
		}

		kundenname := cell(row, "kundenname")
		standort := cell(row, "standort")

		firewallname := cell(row, "firewallname")
		if firewallname == "" {
			firewallname = kundenname + "-" + standort
		}

		dnsName := "fgt-" + kundenname + "-" + standort
		dnsNameFull := dnsName + ".adm.eworx.at"
		ike2 := "vpn-adm-" + kundenname + "-" + standort

		remoteip := cell(row, "remoteip-full")
		if remoteip == "" {
			remoteip, err = e.nextAvailableIP()
			if err != nil {
				errorsList = append(errorsList, fmt.Sprintf("Row %d: An unexpected error occurred: %v", rowNo, err))
				continue
			}
			if remoteip == "" {
				errorsList = append(errorsList, fmt.Sprintf("Row %d: No available IP in the pool during import.", rowNo))
				continue
			}
		}
		// Require IPv4 so the remoteip_full_1st derivation below stays well-formed.
		if net.ParseIP(remoteip).To4() == nil {
			errorsList = append(errorsList, fmt.Sprintf("Row %d: remoteip_full '%s' is not a valid IPv4 address.", rowNo, remoteip))
			continue
		}

		remoteip1st := cell(row, "remoteip-full-1st")
		if remoteip1st == "" {
			lastOctet := remoteip[strings.LastIndex(remoteip, ".")+1:]
			remoteip1st = "10.150.11." + lastOctet
		}

		ipsecRo := valueOr(cell(row, "ipsec-psk-ro"), "psauto")
		ipsecHci := valueOr(cell(row, "ipsec-psk-hci"), "psauto")
		radiusmgt := valueOr(cell(row, "radiusmgt"), "YES")
		wan := valueOr(cell(row, "wan-interface"), "wan1")
		lan := valueOr(cell(row, "lan-interface"), "loopback")

		graylogEnabled := true
		if _, ok := colMap["graylog_enabled"]; ok {
			graylogEnabled = strings.ToUpper(cell(row, "graylog_enabled")) == "YES"
		}
		clusterHostnames := ""
		if _, ok := colMap["cluster_hostnames"]; ok {
			clusterHostnames = cell(row, "cluster_hostnames")
		}

		companyName := cell(row, "connectwise company name")
		if err := validateCompanyIdentifier(companyName); err != nil {
			errorsList = append(errorsList, fmt.Sprintf("Row %d: %s", rowNo, err))
			continue
		}

		fwID, fwFound, err := e.findIDByFirewallname(firewallname)
		if err != nil {
			errorsList = append(errorsList, fmt.Sprintf("Row %d: An unexpected error occurred: %v", rowNo, err))
			continue
		}
		ripID, ripFound, err := e.findIDByRemoteip(remoteip)
		if err != nil {
			errorsList = append(errorsList, fmt.Sprintf("Row %d: An unexpected error occurred: %v", rowNo, err))
			continue
		}

		c := &VpnConfig{
			Kundenname:       kundenname,
			Standort:         standort,
			RemoteipFull:     remoteip,
			RemoteipFull1st:  remoteip1st,
			Ike2Username:     ike2,
			WanInterface:     wan,
			LanInterface:     lan,
			DnsName:          dnsName,
			Firewallname:     firewallname,
			CompanyName:      companyName,
			IpsecPskRo:       ipsecRo,
			IpsecPskHci:      ipsecHci,
			Radiusmgt:        radiusmgt,
			DnsNameFull:      dnsNameFull,
			GraylogEnabled:   graylogEnabled,
			ClusterHostnames: clusterHostnames,
		}

		// A blank PSK cell on an existing entry keeps its stored secret, so a
		// default (secret-free) export can be re-imported without rotating keys.
		existing := &VpnConfig{}
		if fwFound {
			existing, err = e.getConfig(fwID)
			if err != nil {
				errorsList = append(errorsList, fmt.Sprintf("Row %d: An unexpected error occurred: %v", rowNo, err))
				continue
			}
			if cell(row, "ipsec-psk-ro") == "" {
				c.IpsecPskRo = existing.IpsecPskRo
			}
			if cell(row, "ipsec-psk-hci") == "" {
				c.IpsecPskHci = existing.IpsecPskHci
			}
		}
		if err := validateVpnConfigFields(c); err != nil {
			errorsList = append(errorsList, fmt.Sprintf("Row %d: %s", rowNo, err))
			continue
		}
		if err := validateChangedNames(existing, c); err != nil {
			errorsList = append(errorsList, fmt.Sprintf("Row %d: %s", rowNo, err))
			continue
		}

		if fwFound {
			if ripFound && ripID != fwID {
				errorsList = append(errorsList, fmt.Sprintf("Row %d: Skipping row for firewallname '%s': remoteip_full '%s' is already in use by another entry (ID: %d).", rowNo, firewallname, remoteip, ripID))
				continue
			}
			if err := e.updateConfigImport(fwID, c); err != nil {
				errorsList = append(errorsList, fmt.Sprintf("Row %d: An unexpected error occurred: %v", rowNo, err))
				continue
			}
		} else {
			if ripFound {
				errorsList = append(errorsList, fmt.Sprintf("Row %d: Skipping insert for firewallname '%s': remoteip_full '%s' is already in use by an existing entry (ID: %d).", rowNo, firewallname, remoteip, ripID))
				continue
			}
			if err := e.insertConfig(c); err != nil {
				errorsList = append(errorsList, fmt.Sprintf("Row %d: An unexpected error occurred: %v", rowNo, err))
				continue
			}
		}
	}

	if len(errorsList) > 0 {
		e.log(r, "FGT ADM VPN - Import Failed", fmt.Sprintf("Import finished with errors: %d errors", len(errorsList)))
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		// The messages embed user-supplied CSV values (firewallname, remoteip);
		// escape each before writing into the HTML response so a crafted cell
		// cannot inject markup/script. "<br>" is our own trusted separator.
		escaped := make([]string, len(errorsList))
		for i, msg := range errorsList {
			escaped[i] = template.HTMLEscapeString(msg)
		}
		_, _ = io.WriteString(w, strings.Join(escaped, "<br>"))
		return
	}
	e.log(r, "FGT ADM VPN - Import Success", "Imported configs from CSV")
	http.Redirect(w, r, e.Prefix()+"/", http.StatusSeeOther)
}

// valueOr returns v if non-empty, else def (mirrors the "value if value else
// default" idiom used throughout import_csv).
func valueOr(v, def string) string {
	if v == "" {
		return def
	}
	return v
}
