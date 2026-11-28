// caserver は中間CAを使って証明書を発行するサーバーです(ACME / Web UI / 配布ページ)。
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"homeca/internal/acme"
	"homeca/internal/ca"
	"homeca/internal/pki"
	"homeca/internal/store"
	"homeca/internal/web"
)

type config struct {
	DataDir      string
	Hostnames    []string
	HTTPURL      string
	HTTPSURL     string
	ListenHTTP   string
	ListenHTTPS  string
	AdminUser    string
	AdminPass    string
	ACMEDomains  []string
	ACMECIDRs    []*net.IPNet
	ACMECertDays int
	ACMEDNS      string
}

func env(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func list(s string) []string {
	var out []string
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, strings.ToLower(f))
		}
	}
	return out
}

func loadConfig() (*config, error) {
	c := &config{
		DataDir:     env("CA_DATA_DIR", "/data"),
		Hostnames:   list(env("CA_HOSTNAMES", "")),
		ListenHTTP:  env("LISTEN_HTTP", ":8080"),
		ListenHTTPS: env("LISTEN_HTTPS", ":8443"),
		AdminUser:   env("ADMIN_USER", "admin"),
		AdminPass:   os.Getenv("ADMIN_PASSWORD"),
		ACMEDomains: list(env("ACME_ALLOWED_DOMAINS", "home.arpa")),
		ACMEDNS:     env("ACME_DNS_SERVER", ""),
	}
	if len(c.Hostnames) == 0 {
		return nil, errors.New("CA_HOSTNAMES を設定してください(例: 192.168.1.10,ca.home.arpa)")
	}
	if len(c.AdminPass) < 12 {
		return nil, errors.New("ADMIN_PASSWORD を12文字以上で設定してください")
	}
	first := c.Hostnames[0]
	if strings.Contains(first, ":") {
		first = "[" + first + "]"
	}
	c.HTTPURL = strings.TrimRight(env("CA_HTTP_URL", "http://"+first+":8080"), "/")
	c.HTTPSURL = strings.TrimRight(env("CA_HTTPS_URL", "https://"+first+":8443"), "/")
	for _, u := range []string{c.HTTPURL, c.HTTPSURL} {
		if pu, err := url.Parse(u); err != nil || pu.Host == "" || pu.Path != "" {
			return nil, fmt.Errorf("URL が不正です(パスなしで指定): %s", u)
		}
	}
	days, err := strconv.Atoi(env("ACME_CERT_DAYS", "90"))
	if err != nil || days < 1 || days > pki.MaxLeafDays {
		return nil, fmt.Errorf("ACME_CERT_DAYS は 1〜%d で指定してください", pki.MaxLeafDays)
	}
	c.ACMECertDays = days
	cidrs := env("ACME_ALLOWED_CIDRS", "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,127.0.0.0/8,fc00::/7,fe80::/10,::1/128")
	if cidrs != "*" {
		for _, s := range list(cidrs) {
			_, n, err := net.ParseCIDR(s)
			if err != nil {
				return nil, fmt.Errorf("ACME_ALLOWED_CIDRS が不正です: %s", s)
			}
			c.ACMECIDRs = append(c.ACMECIDRs, n)
		}
	}
	return c, nil
}

// serverCert は CA サーバー自身の TLS 証明書を管理します。
type serverCert struct {
	ca    *ca.CA
	dir   string
	names []string
	cur   atomic.Pointer[tls.Certificate]
	log   *slog.Logger
}

func (s *serverCert) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c := s.cur.Load()
	if c == nil {
		return nil, errors.New("no certificate")
	}
	return c, nil
}

func (s *serverCert) ensure() error {
	crtPath, keyPath := filepath.Join(s.dir, "tls.crt"), filepath.Join(s.dir, "tls.key")
	var dns []string
	var ips []net.IP
	for _, n := range s.names {
		if ip := net.ParseIP(n); ip != nil {
			ips = append(ips, ip)
		} else {
			dns = append(dns, n)
		}
	}
	if pair, err := tls.LoadX509KeyPair(crtPath, keyPath); err == nil {
		leaf := pair.Leaf
		ok := leaf != nil && time.Until(leaf.NotAfter) > 30*24*time.Hour && leaf.CheckSignatureFrom(s.ca.Inter) == nil
		if ok {
			have := append(append([]string{}, leaf.DNSNames...), ipStr(leaf.IPAddresses)...)
			want := append(append([]string{}, dns...), ipStr(ips)...)
			slices.Sort(have)
			slices.Sort(want)
			ok = slices.Equal(have, want)
		}
		if ok {
			s.cur.Store(&pair)
			return nil
		}
	}
	key, err := pki.GenerateKey("ec256")
	if err != nil {
		return err
	}
	cert, err := s.ca.Issue(ca.IssueRequest{DNSNames: dns, IPAddresses: ips, PublicKey: key.Public(), Days: 90, Source: "server"})
	if err != nil {
		return fmt.Errorf("サーバー証明書を発行できません: %w", err)
	}
	keyPEM, _ := pki.KeyPEM(key)
	chain := s.ca.ChainPEM(cert.Raw)
	if err := pki.WriteFileAtomic(keyPath, keyPEM, 0o600); err != nil {
		return err
	}
	if err := pki.WriteFileAtomic(crtPath, chain, 0o644); err != nil {
		return err
	}
	pair, err := tls.X509KeyPair(chain, keyPEM)
	if err != nil {
		return err
	}
	s.cur.Store(&pair)
	s.log.Info("server certificate issued", "names", s.names, "notAfter", cert.NotAfter)
	return nil
}

func ipStr(ips []net.IP) []string {
	var out []string
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	return out
}

func main() {
	log := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if err := run(log); err != nil {
		log.Error(err.Error())
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	st, err := store.Open(filepath.Join(cfg.DataDir, "state.json"))
	if err != nil {
		return fmt.Errorf("state.json を開けません: %w", err)
	}
	c, err := ca.Load(filepath.Join(cfg.DataDir, "ca"), cfg.HTTPURL, st)
	if err != nil {
		return fmt.Errorf("中間CAを読み込めません: %v\n先に `docker compose run --rm rootca init` と `docker compose run --rm rootca intermediate ...` を実行してください", err)
	}
	if _, _, err := c.RootCRL(); err != nil {
		log.Warn("ルートCRL (data/ca/root.crl) がありません。rootca crl を実行してください")
	}
	if cdp := c.Inter.CRLDistributionPoints; len(cdp) > 0 && !strings.HasPrefix(cdp[0], cfg.HTTPURL+"/") {
		log.Warn("中間CAに埋め込まれた CRL の URL が CA_HTTP_URL と一致しません", "intermediate", cdp[0], "CA_HTTP_URL", cfg.HTTPURL)
	}

	sc := &serverCert{ca: c, dir: filepath.Join(cfg.DataDir, "server"), names: cfg.Hostnames, log: log}
	if err := sc.ensure(); err != nil {
		return err
	}

	acmeSrv := acme.New(acme.Config{
		BaseURL:        cfg.HTTPSURL,
		AllowedDomains: cfg.ACMEDomains,
		AllowedCIDRs:   cfg.ACMECIDRs,
		CertDays:       cfg.ACMECertDays,
		DNSServer:      cfg.ACMEDNS,
	}, c, st, log)

	ui := &web.Web{
		CA: c, HTTPBase: cfg.HTTPURL, HTTPSBase: cfg.HTTPSURL,
		ACMEDirectory: acmeSrv.DirectoryURL(), ACMEDomains: cfg.ACMEDomains,
		AdminUser: cfg.AdminUser, AdminPassword: cfg.AdminPass, Log: log,
	}
	if err := ui.Init(); err != nil {
		return err
	}

	toHTTPS := func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, cfg.HTTPSURL+r.URL.RequestURI(), http.StatusFound)
	}
	httpMux := http.NewServeMux()
	ui.RegisterPublic(httpMux)
	httpMux.HandleFunc("/admin", toHTTPS)
	httpMux.HandleFunc("/admin/", toHTTPS)
	httpMux.HandleFunc("/acme/", toHTTPS)

	httpsMux := http.NewServeMux()
	ui.RegisterPublic(httpsMux)
	ui.RegisterAdmin(httpsMux)
	httpsMux.Handle("/acme/", acmeSrv.Handler())

	httpSrv := &http.Server{Addr: cfg.ListenHTTP, Handler: logMW(log, httpMux), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second}
	httpsSrv := &http.Server{
		Addr: cfg.ListenHTTPS, Handler: logMW(log, httpsMux), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second,
		TLSConfig: &tls.Config{GetCertificate: sc.get, MinVersion: tls.VersionTLS12},
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		t := time.NewTicker(6 * time.Hour)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if err := sc.ensure(); err != nil {
					log.Error("server cert renew", "err", err)
				}
				if _, err := c.CRL(); err != nil {
					log.Error("crl refresh", "err", err)
				}
				if _, rl, err := c.RootCRL(); err == nil && time.Until(rl.NextUpdate) < 30*24*time.Hour {
					log.Warn("ルートCRLの期限が近づいています。rootca crl で更新してください", "nextUpdate", rl.NextUpdate)
				}
				st.Prune(time.Now())
			}
		}
	}()

	errc := make(chan error, 2)
	go func() { errc <- httpSrv.ListenAndServe() }()
	go func() { errc <- httpsSrv.ListenAndServeTLS("", "") }()
	log.Info("homeca started", "http", cfg.HTTPURL, "https", cfg.HTTPSURL, "acme", acmeSrv.DirectoryURL(), "root", c.Root.Subject.CommonName, "fingerprint", pki.Fingerprint(c.Root))

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	log.Info("shutting down")
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	httpSrv.Shutdown(sctx)
	httpsSrv.Shutdown(sctx)
	return nil
}

type statusWriter struct {
	http.ResponseWriter
	code int
}

func (w *statusWriter) WriteHeader(c int) { w.code = c; w.ResponseWriter.WriteHeader(c) }

func logMW(log *slog.Logger, h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sw := &statusWriter{ResponseWriter: w, code: 200}
		start := time.Now()
		h.ServeHTTP(sw, r)
		if r.URL.Path == "/healthz" {
			return
		}
		log.Info("http", "method", r.Method, "path", r.URL.Path, "status", sw.code, "remote", r.RemoteAddr, "ms", time.Since(start).Milliseconds())
	})
}
