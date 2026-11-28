// Package web はルート証明書の配布ページと管理用 Web UI を提供します。
package web

import (
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"homeca/internal/ca"
	"homeca/internal/pki"
	"homeca/internal/store"
)

//go:embed templates/*.html
var tmplFS embed.FS

type Web struct {
	CA            *ca.CA
	HTTPBase      string
	HTTPSBase     string
	ACMEDirectory string
	ACMEDomains   []string
	AdminUser     string
	AdminPassword string
	Log           *slog.Logger

	csrf  string
	pages map[string]*template.Template
}

func (w *Web) Init() error {
	b := make([]byte, 24)
	rand.Read(b)
	w.csrf = base64.RawURLEncoding.EncodeToString(b)
	funcs := template.FuncMap{
		"date": func(t time.Time) string { return t.Local().Format("2006-01-02") },
		"datetime": func(t time.Time) string {
			return t.Local().Format("2006-01-02 15:04")
		},
		"join": strings.Join,
	}
	w.pages = map[string]*template.Template{}
	for _, p := range []string{"index.html", "admin.html", "issue.html", "result.html", "error.html"} {
		t, err := template.New("layout.html").Funcs(funcs).ParseFS(tmplFS, "templates/layout.html", "templates/"+p)
		if err != nil {
			return err
		}
		w.pages[p] = t
	}
	return nil
}

func (w *Web) render(rw http.ResponseWriter, page string, status int, data map[string]any) {
	data["CSRF"] = w.csrf
	data["RootCN"] = w.CA.Root.Subject.CommonName
	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	rw.WriteHeader(status)
	if err := w.pages[page].Execute(rw, data); err != nil {
		w.Log.Error("template", "page", page, "err", err)
	}
}

func (w *Web) errorPage(rw http.ResponseWriter, status int, msg string) {
	w.render(rw, "error.html", status, map[string]any{"Title": "エラー", "Message": msg})
}

func secHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		hd := rw.Header()
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("X-Frame-Options", "DENY")
		hd.Set("Referrer-Policy", "no-referrer")
		hd.Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'")
		h.ServeHTTP(rw, r)
	})
}

// RegisterPublic は HTTP/HTTPS 両方で公開するページを登録します。
func (w *Web) RegisterPublic(mux *http.ServeMux) {
	mux.Handle("GET /{$}", secHeaders(http.HandlerFunc(w.index)))
	mux.HandleFunc("GET /root.crt", w.rootDER)
	mux.HandleFunc("GET /certs/root.crt", w.rootDER)
	mux.HandleFunc("GET /root.pem", w.rootPEM)
	mux.HandleFunc("GET /root.mobileconfig", w.mobileconfig)
	mux.HandleFunc("GET /certs/intermediate.crt", w.interDER)
	mux.HandleFunc("GET /intermediate.pem", w.interPEM)
	mux.HandleFunc("GET /crl/intermediate.crl", w.interCRL)
	mux.HandleFunc("GET /crl/root.crl", w.rootCRL)
	mux.HandleFunc("GET /healthz", func(rw http.ResponseWriter, r *http.Request) { rw.Write([]byte("ok\n")) })
}

// RegisterAdmin は管理 UI を登録します(HTTPS 側でのみ使用)。
func (w *Web) RegisterAdmin(mux *http.ServeMux) {
	a := func(h http.HandlerFunc) http.Handler { return secHeaders(w.auth(h)) }
	mux.Handle("GET /admin", a(w.adminList))
	mux.Handle("GET /admin/{$}", a(w.adminList))
	mux.Handle("GET /admin/issue", a(w.issueForm))
	mux.Handle("POST /admin/issue", a(w.issuePost))
	mux.Handle("POST /admin/revoke", a(w.revokePost))
	mux.Handle("GET /admin/cert/{serial}", a(w.certDownload))
}

func (w *Web) auth(next http.HandlerFunc) http.HandlerFunc {
	want := sha256.Sum256([]byte(w.AdminUser + "\x00" + w.AdminPassword))
	return func(rw http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		got := sha256.Sum256([]byte(u + "\x00" + p))
		if !ok || subtle.ConstantTimeCompare(want[:], got[:]) != 1 {
			if ok {
				w.Log.Warn("admin login failed", "remote", r.RemoteAddr)
				time.Sleep(time.Second)
			}
			rw.Header().Set("WWW-Authenticate", `Basic realm="HomeCA Admin", charset="UTF-8"`)
			http.Error(rw, "認証が必要です", http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodPost {
			if subtle.ConstantTimeCompare([]byte(r.FormValue("csrf")), []byte(w.csrf)) != 1 {
				w.errorPage(rw, http.StatusForbidden, "フォームの有効期限が切れました。ページを再読み込みしてやり直してください。")
				return
			}
			if o := r.Header.Get("Origin"); o != "" && o != "null" {
				if ou, err := url.Parse(o); err != nil || ou.Host != r.Host {
					w.errorPage(rw, http.StatusForbidden, "不正な送信元です。")
					return
				}
			}
		}
		next(rw, r)
	}
}

// ---- 公開ページ ----

func (w *Web) index(rw http.ResponseWriter, r *http.Request) {
	data := map[string]any{
		"Title":         "ルート証明書のインストール",
		"Root":          w.CA.Root,
		"Inter":         w.CA.Inter,
		"Fingerprint":   pki.Fingerprint(w.CA.Root),
		"HTTPBase":      w.HTTPBase,
		"HTTPSBase":     w.HTTPSBase,
		"ACMEDirectory": w.ACMEDirectory,
		"ACMEDomains":   strings.Join(w.ACMEDomains, ", "),
	}
	w.render(rw, "index.html", 200, data)
}

func download(rw http.ResponseWriter, ctype, name string, body []byte) {
	rw.Header().Set("Content-Type", ctype)
	rw.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, name))
	rw.Header().Set("Content-Length", strconv.Itoa(len(body)))
	rw.Write(body)
}

func (w *Web) rootDER(rw http.ResponseWriter, r *http.Request) {
	download(rw, "application/x-x509-ca-cert", "home-root-ca.crt", w.CA.Root.Raw)
}

func (w *Web) rootPEM(rw http.ResponseWriter, r *http.Request) {
	download(rw, "application/x-pem-file", "home-root-ca.pem", pki.CertPEM(w.CA.Root.Raw))
}

func (w *Web) interDER(rw http.ResponseWriter, r *http.Request) {
	download(rw, "application/pkix-cert", "intermediate.crt", w.CA.Inter.Raw)
}

func (w *Web) interPEM(rw http.ResponseWriter, r *http.Request) {
	download(rw, "application/x-pem-file", "intermediate.pem", pki.CertPEM(w.CA.Inter.Raw))
}

func (w *Web) interCRL(rw http.ResponseWriter, r *http.Request) {
	b, err := w.CA.CRL()
	if err != nil {
		http.Error(rw, "CRL を生成できません", 500)
		return
	}
	rw.Header().Set("Content-Type", "application/pkix-crl")
	rw.Write(b)
}

func (w *Web) rootCRL(rw http.ResponseWriter, r *http.Request) {
	b, _, err := w.CA.RootCRL()
	if err != nil {
		http.Error(rw, "ルート CRL がありません", 404)
		return
	}
	rw.Header().Set("Content-Type", "application/pkix-crl")
	rw.Write(b)
}

func uuidFrom(seed string) string {
	h := sha256.Sum256([]byte(seed))
	b := h[:16]
	b[6] = b[6]&0x0f | 0x50 // version 5 相当
	b[8] = b[8]&0x3f | 0x80
	x := strings.ToUpper(hex.EncodeToString(b))
	return x[0:8] + "-" + x[8:12] + "-" + x[12:16] + "-" + x[16:20] + "-" + x[20:32]
}

func xmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;")
	return r.Replace(s)
}

// mobileconfig は iOS / iPadOS / macOS 用の構成プロファイルを返します。
func (w *Web) mobileconfig(rw http.ResponseWriter, r *http.Request) {
	root := w.CA.Root
	fp := strings.ReplaceAll(pki.Fingerprint(root), ":", "")
	cn := xmlEscape(root.Subject.CommonName)
	body := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>PayloadContent</key>
	<array>
		<dict>
			<key>PayloadCertificateFileName</key>
			<string>home-root-ca.cer</string>
			<key>PayloadContent</key>
			<data>%s</data>
			<key>PayloadDescription</key>
			<string>自宅ネットワークのルート証明書</string>
			<key>PayloadDisplayName</key>
			<string>%s</string>
			<key>PayloadIdentifier</key>
			<string>local.homeca.root.%s</string>
			<key>PayloadType</key>
			<string>com.apple.security.root</string>
			<key>PayloadUUID</key>
			<string>%s</string>
			<key>PayloadVersion</key>
			<integer>1</integer>
		</dict>
	</array>
	<key>PayloadDescription</key>
	<string>自宅ネットワークのサーバーを信頼するためのルート証明書をインストールします。</string>
	<key>PayloadDisplayName</key>
	<string>%s</string>
	<key>PayloadIdentifier</key>
	<string>local.homeca.profile.%s</string>
	<key>PayloadRemovalDisallowed</key>
	<false/>
	<key>PayloadType</key>
	<string>Configuration</string>
	<key>PayloadUUID</key>
	<string>%s</string>
	<key>PayloadVersion</key>
	<integer>1</integer>
</dict>
</plist>
`, base64.StdEncoding.EncodeToString(root.Raw), cn, fp[:16], uuidFrom("payload"+fp), cn, fp[:16], uuidFrom("profile"+fp))
	download(rw, "application/x-apple-aspen-config", "home-root-ca.mobileconfig", []byte(body))
}

// ---- 管理 UI ----

type certView struct {
	store.CertRecord
	Status   string
	StatusCl string
	Names    string
}

func (w *Web) adminList(rw http.ResponseWriter, r *http.Request) {
	now := time.Now()
	var certs []certView
	active, revoked := 0, 0
	for _, c := range w.CA.List() {
		v := certView{CertRecord: c, Names: strings.Join(append(append([]string{}, c.DNSNames...), c.IPAddresses...), ", ")}
		switch {
		case c.Revoked:
			v.Status, v.StatusCl = "失効", "bad"
			revoked++
		case now.After(c.NotAfter):
			v.Status, v.StatusCl = "期限切れ", "muted"
		case c.NotAfter.Sub(now) < 14*24*time.Hour:
			v.Status, v.StatusCl = "まもなく期限", "warn"
			active++
		default:
			v.Status, v.StatusCl = "有効", "ok"
			active++
		}
		certs = append(certs, v)
	}
	data := map[string]any{
		"Title":         "証明書の管理",
		"Certs":         certs,
		"Active":        active,
		"Revoked":       revoked,
		"Inter":         w.CA.Inter,
		"InterDaysLeft": int(time.Until(w.CA.Inter.NotAfter).Hours() / 24),
		"ACMEDirectory": w.ACMEDirectory,
		"ACMEDomains":   strings.Join(w.ACMEDomains, ", "),
	}
	if _, rl, err := w.CA.RootCRL(); err != nil {
		data["RootCRLWarn"] = "ルートCRL (root.crl) が読めません。rootca crl を実行して data/ca に配置してください。"
	} else if left := time.Until(rl.NextUpdate); left < 30*24*time.Hour {
		data["RootCRLWarn"] = fmt.Sprintf("ルートCRLの期限 (%s) が近づいています。オフラインで rootca crl を実行して更新してください。", rl.NextUpdate.Local().Format("2006-01-02"))
	}
	w.render(rw, "admin.html", 200, data)
}

func (w *Web) issueForm(rw http.ResponseWriter, r *http.Request) {
	w.render(rw, "issue.html", 200, map[string]any{"Title": "証明書の発行", "Days": 397, "Max": pki.MaxLeafDays, "KeyType": "ec256"})
}

func (w *Web) issuePost(rw http.ResponseWriter, r *http.Request) {
	fail := func(msg string) {
		w.render(rw, "issue.html", http.StatusBadRequest, map[string]any{
			"Title": "証明書の発行", "Error": msg, "Max": pki.MaxLeafDays,
			"CN": r.FormValue("cn"), "SANs": r.FormValue("sans"), "Days": r.FormValue("days"),
			"CSR": r.FormValue("csr"), "KeyType": r.FormValue("keytype"), "ClientAuth": r.FormValue("clientauth") == "on",
		})
	}
	days, err := strconv.Atoi(strings.TrimSpace(r.FormValue("days")))
	if err != nil {
		fail("有効日数を数値で入力してください")
		return
	}
	dns, ips, err := pki.ParseSANs(r.FormValue("sans"))
	if err != nil {
		fail(err.Error())
		return
	}
	var pub crypto.PublicKey
	var keyPEM []byte
	if csrText := strings.TrimSpace(r.FormValue("csr")); csrText != "" {
		blk, _ := pem.Decode([]byte(csrText))
		if blk == nil || !strings.Contains(blk.Type, "CERTIFICATE REQUEST") {
			fail("CSR は PEM 形式 (-----BEGIN CERTIFICATE REQUEST-----) で貼り付けてください")
			return
		}
		csr, err := x509.ParseCertificateRequest(blk.Bytes)
		if err != nil || csr.CheckSignature() != nil {
			fail("CSR を解析・検証できません")
			return
		}
		pub = csr.PublicKey
		if len(dns)+len(ips) == 0 {
			dns, ips = csr.DNSNames, csr.IPAddresses
			if len(dns)+len(ips) == 0 && csr.Subject.CommonName != "" {
				dns, ips, _ = pki.ParseSANs(csr.Subject.CommonName)
			}
		}
	} else {
		k, err := pki.GenerateKey(r.FormValue("keytype"))
		if err != nil {
			fail(err.Error())
			return
		}
		pub = k.Public()
		if keyPEM, err = pki.KeyPEM(k); err != nil {
			fail(err.Error())
			return
		}
	}
	cert, err := w.CA.Issue(ca.IssueRequest{
		CommonName:  strings.TrimSpace(r.FormValue("cn")),
		DNSNames:    dns,
		IPAddresses: ips,
		PublicKey:   pub,
		Days:        days,
		ClientAuth:  r.FormValue("clientauth") == "on",
		Source:      "manual",
	})
	if err != nil {
		fail(err.Error())
		return
	}
	serial := pki.SerialHex(cert.SerialNumber)
	w.Log.Info("certificate issued (manual)", "serial", serial, "dns", dns, "ips", ips)
	data := map[string]any{
		"Title":     "発行しました",
		"Serial":    serial,
		"Cert":      cert,
		"Names":     strings.Join(append(append([]string{}, cert.DNSNames...), ipStrings(cert.IPAddresses)...), ", "),
		"CertPEM":   string(pki.CertPEM(cert.Raw)),
		"ChainPEM":  string(w.CA.ChainPEM(cert.Raw)),
		"KeyPEM":    string(keyPEM),
		"FileBase":  fileBase(cert),
		"HasKey":    keyPEM != nil,
		"RootPEM":   string(pki.CertPEM(w.CA.Root.Raw)),
		"NotAfter":  cert.NotAfter,
		"FromCSR":   keyPEM == nil,
		"NoteNoKey": "秘密鍵はサーバーに保存されません。このページを閉じる前に必ずダウンロードしてください。",
	}
	w.render(rw, "result.html", 200, data)
}

func ipStrings(ips []net.IP) []string {
	var out []string
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	return out
}

func fileBase(c *x509.Certificate) string {
	n := c.Subject.CommonName
	if n == "" && len(c.DNSNames) > 0 {
		n = c.DNSNames[0]
	}
	n = strings.NewReplacer("*", "wildcard", "/", "_", ":", "_", " ", "_").Replace(n)
	if n == "" {
		n = "cert"
	}
	return n
}

func (w *Web) revokePost(rw http.ResponseWriter, r *http.Request) {
	serial := r.FormValue("serial")
	reason, _ := strconv.Atoi(r.FormValue("reason"))
	if err := w.CA.Revoke(serial, reason); err != nil {
		if errors.Is(err, ca.ErrNotFound) {
			w.errorPage(rw, 404, err.Error())
			return
		}
		w.errorPage(rw, 400, err.Error())
		return
	}
	w.Log.Info("certificate revoked (manual)", "serial", serial, "reason", reason)
	http.Redirect(rw, r, "/admin?revoked="+url.QueryEscape(serial), http.StatusSeeOther)
}

func (w *Web) certDownload(rw http.ResponseWriter, r *http.Request) {
	serial := strings.TrimSuffix(r.PathValue("serial"), ".pem")
	rec, ok := w.CA.Get(serial)
	if !ok {
		w.errorPage(rw, 404, "証明書が見つかりません")
		return
	}
	c, err := x509.ParseCertificate(rec.DER)
	if err != nil {
		w.errorPage(rw, 500, err.Error())
		return
	}
	download(rw, "application/x-pem-file", fileBase(c)+"-fullchain.pem", w.CA.ChainPEM(rec.DER))
}
