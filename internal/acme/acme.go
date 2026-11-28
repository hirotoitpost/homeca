// Package acme は RFC 8555 の ACME サーバーです(http-01 / dns-01 対応)。
package acme

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"

	"homeca/internal/ca"
	"homeca/internal/pki"
	"homeca/internal/store"
)

const (
	errPrefix      = "urn:ietf:params:acme:error:"
	orderLifetime  = 7 * 24 * time.Hour
	authzLifetime  = 7 * 24 * time.Hour
	authzValidity  = 7 * 24 * time.Hour
	maxIdentifiers = 100
)

type Problem = store.Problem

func prob(typ string, status int, format string, a ...any) *Problem {
	return &Problem{Type: errPrefix + typ, Detail: fmt.Sprintf(format, a...), Status: status}
}

type probErr struct{ p *Problem }

func (e *probErr) Error() string { return e.p.Detail }

func perr(typ string, status int, format string, a ...any) error {
	return &probErr{prob(typ, status, format, a...)}
}

type Config struct {
	BaseURL        string // 例 https://192.168.1.10:8443
	AllowedDomains []string
	AllowedCIDRs   []*net.IPNet
	CertDays       int
	DNSServer      string // 例 192.168.1.1:53(空ならシステム既定)
}

type Server struct {
	cfg        Config
	ca         *ca.CA
	st         *store.Store
	log        *slog.Logger
	nonces     *nonceStore
	resolver   *net.Resolver
	httpClient *http.Client
	sem        chan struct{}
}

func New(cfg Config, c *ca.CA, st *store.Store, log *slog.Logger) *Server {
	cfg.BaseURL = strings.TrimRight(cfg.BaseURL, "/")
	if cfg.CertDays <= 0 {
		cfg.CertDays = 90
	}
	res := net.DefaultResolver
	if cfg.DNSServer != "" {
		srv := cfg.DNSServer
		if _, _, err := net.SplitHostPort(srv); err != nil {
			srv = net.JoinHostPort(srv, "53")
		}
		res = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 5 * time.Second}
			return d.DialContext(ctx, network, srv)
		}}
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, Resolver: res}
	client := &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			Proxy:             nil,
			DialContext:       dialer.DialContext,
			DisableKeepAlives: true,
			// RFC 8555 8.3: HTTPS へリダイレクトされた場合、証明書は検証しない
			TLSClientConfig: insecureTLS(),
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("リダイレクトが多すぎます")
			}
			if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
				return errors.New("http/https 以外へのリダイレクトです")
			}
			if p := req.URL.Port(); p != "" && p != "80" && p != "443" {
				return errors.New("80/443 以外のポートへのリダイレクトです")
			}
			return nil
		},
	}
	return &Server{cfg: cfg, ca: c, st: st, log: log, nonces: newNonceStore(), resolver: res, httpClient: client, sem: make(chan struct{}, 8)}
}

// DirectoryURL は ACME ディレクトリの URL です。
func (s *Server) DirectoryURL() string { return s.url("/acme/directory") }

func (s *Server) url(p string) string { return s.cfg.BaseURL + p }

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /acme/directory", s.directory)
	mux.HandleFunc("HEAD /acme/new-nonce", s.newNonce)
	mux.HandleFunc("GET /acme/new-nonce", s.newNonce)
	mux.HandleFunc("POST /acme/new-account", s.newAccount)
	mux.HandleFunc("POST /acme/new-order", s.newOrder)
	mux.HandleFunc("POST /acme/revoke-cert", s.revokeCert)
	mux.HandleFunc("POST /acme/key-change", s.keyChange)
	mux.HandleFunc("POST /acme/account/{id}", s.account)
	mux.HandleFunc("POST /acme/account/{id}/orders", s.accountOrders)
	mux.HandleFunc("POST /acme/order/{id}", s.order)
	mux.HandleFunc("POST /acme/order/{id}/finalize", s.finalize)
	mux.HandleFunc("POST /acme/authz/{id}", s.authz)
	mux.HandleFunc("POST /acme/chall/{id}", s.challenge)
	mux.HandleFunc("POST /acme/cert/{id}", s.cert)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.clientAllowed(r) {
			writeProblem(w, prob("unauthorized", http.StatusForbidden, "このネットワークからの ACME 要求は許可されていません"))
			return
		}
		h := w.Header()
		h.Set("Replay-Nonce", s.nonces.issue())
		h.Set("Cache-Control", "no-store")
		h.Add("Link", fmt.Sprintf(`<%s>;rel="index"`, s.DirectoryURL()))
		mux.ServeHTTP(w, r)
	})
}

func (s *Server) clientAllowed(r *http.Request) bool {
	if len(s.cfg.AllowedCIDRs) == 0 {
		return true
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	for _, n := range s.cfg.AllowedCIDRs {
		if ip != nil && n.Contains(ip) {
			return true
		}
	}
	return false
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeProblem(w http.ResponseWriter, p *Problem) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(p.Status)
	json.NewEncoder(w).Encode(p)
}

func (s *Server) fail(w http.ResponseWriter, err error) {
	var pe *probErr
	if errors.As(err, &pe) {
		writeProblem(w, pe.p)
		return
	}
	s.log.Error("acme internal error", "err", err)
	writeProblem(w, prob("serverInternal", 500, "内部エラー"))
}

// ---- nonce ----

type nonceStore struct {
	mu sync.Mutex
	m  map[string]time.Time
}

func newNonceStore() *nonceStore { return &nonceStore{m: map[string]time.Time{}} }

func (n *nonceStore) issue() string {
	t := randToken(16)
	now := time.Now()
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.m) > 20000 {
		for k, exp := range n.m {
			if now.After(exp) {
				delete(n.m, k)
			}
		}
		if len(n.m) > 20000 {
			n.m = map[string]time.Time{}
		}
	}
	n.m[t] = now.Add(time.Hour)
	return t
}

func (n *nonceStore) consume(t string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	exp, ok := n.m[t]
	delete(n.m, t)
	return ok && time.Now().Before(exp)
}

// ---- JWS リクエスト ----

type authMode int

const (
	needKID authMode = iota
	needJWK
	eitherKey
)

type request struct {
	payload   []byte
	postAsGet bool
	account   *store.Account // kid の場合
	jwk       json.RawMessage
	pub       crypto.PublicKey
	thumb     string
}

func (s *Server) parse(r *http.Request, mode authMode) (*request, *Problem) {
	mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if mt != "application/jose+json" {
		return nil, prob("malformed", http.StatusUnsupportedMediaType, "Content-Type は application/jose+json が必要です")
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		return nil, prob("malformed", 400, "本文を読めません")
	}
	var msg struct {
		Protected string `json:"protected"`
		Payload   string `json:"payload"`
		Signature string `json:"signature"`
	}
	if err := json.Unmarshal(body, &msg); err != nil || msg.Protected == "" || msg.Signature == "" {
		return nil, prob("malformed", 400, "JWS(flattened JSON)として解釈できません")
	}
	hb, err := b64d(msg.Protected)
	if err != nil {
		return nil, prob("malformed", 400, "protected ヘッダが不正です")
	}
	var hdr struct {
		Alg   string          `json:"alg"`
		Nonce string          `json:"nonce"`
		URL   string          `json:"url"`
		JWK   json.RawMessage `json:"jwk"`
		KID   string          `json:"kid"`
	}
	if err := json.Unmarshal(hb, &hdr); err != nil {
		return nil, prob("malformed", 400, "protected ヘッダが不正です")
	}
	if hdr.Alg == "" || hdr.Alg == "none" || strings.HasPrefix(hdr.Alg, "HS") {
		return nil, prob("badSignatureAlgorithm", 400, "署名アルゴリズム %q は使用できません", hdr.Alg)
	}
	if !s.nonces.consume(hdr.Nonce) {
		return nil, prob("badNonce", 400, "nonce が無効です")
	}
	u, err := url.Parse(hdr.URL)
	if err != nil || u.Path != r.URL.Path {
		return nil, prob("unauthorized", 401, "url ヘッダがリクエスト先と一致しません")
	}
	hasJWK := len(hdr.JWK) > 0 && string(hdr.JWK) != "null"
	hasKID := hdr.KID != ""
	if hasJWK == hasKID {
		return nil, prob("malformed", 400, "jwk と kid はどちらか一方だけを指定してください")
	}
	if mode == needKID && !hasKID {
		return nil, prob("malformed", 400, "kid が必要です")
	}
	if mode == needJWK && !hasJWK {
		return nil, prob("malformed", 400, "jwk が必要です")
	}
	req := &request{}
	if hasJWK {
		pub, thumb, err := parseJWK(hdr.JWK)
		if err != nil {
			return nil, prob("badPublicKey", 400, "jwk: %v", err)
		}
		req.pub, req.thumb, req.jwk = pub, thumb, hdr.JWK
	} else {
		ku, err := url.Parse(hdr.KID)
		if err != nil || !strings.HasPrefix(ku.Path, "/acme/account/") {
			return nil, prob("accountDoesNotExist", 400, "kid が不正です")
		}
		id := path.Base(ku.Path)
		var acct *store.Account
		s.st.View(func(st *store.State) {
			if a := st.Accounts[id]; a != nil {
				c := *a
				acct = &c
			}
		})
		if acct == nil {
			return nil, prob("accountDoesNotExist", 400, "アカウントが存在しません")
		}
		if acct.Status != "valid" {
			return nil, prob("unauthorized", 401, "アカウントは無効化されています")
		}
		pub, thumb, err := parseJWK(acct.JWK)
		if err != nil {
			return nil, prob("serverInternal", 500, "保存された鍵を読めません")
		}
		req.pub, req.thumb, req.account = pub, thumb, acct
	}
	sig, err := b64d(msg.Signature)
	if err != nil {
		return nil, prob("malformed", 400, "signature が不正です")
	}
	if err := verifyJWS(hdr.Alg, req.pub, []byte(msg.Protected+"."+msg.Payload), sig); err != nil {
		return nil, prob("malformed", 400, "JWS 署名の検証に失敗しました: %v", err)
	}
	if msg.Payload == "" {
		req.postAsGet = true
	} else if req.payload, err = b64d(msg.Payload); err != nil {
		return nil, prob("malformed", 400, "payload が不正です")
	}
	return req, nil
}

// ---- オブジェクト表現 ----

func (s *Server) acctObj(a *store.Account) map[string]any {
	contact := a.Contact
	if contact == nil {
		contact = []string{}
	}
	return map[string]any{"status": a.Status, "contact": contact, "orders": s.url("/acme/account/" + a.ID + "/orders")}
}

func (s *Server) orderObj(o *store.Order) map[string]any {
	var authz []string
	for _, id := range o.AuthzIDs {
		authz = append(authz, s.url("/acme/authz/"+id))
	}
	m := map[string]any{
		"status":         o.Status,
		"expires":        o.Expires.UTC().Format(time.RFC3339),
		"identifiers":    o.Identifiers,
		"authorizations": authz,
		"finalize":       s.url("/acme/order/" + o.ID + "/finalize"),
	}
	if o.CertSerial != "" {
		m["certificate"] = s.url("/acme/cert/" + o.CertSerial)
	}
	if o.Error != nil {
		m["error"] = o.Error
	}
	return m
}

func (s *Server) chalObj(c *store.Challenge) map[string]any {
	m := map[string]any{"type": c.Type, "url": s.url("/acme/chall/" + c.ID), "status": c.Status, "token": c.Token}
	if c.Validated != nil {
		m["validated"] = c.Validated.UTC().Format(time.RFC3339)
	}
	if c.Error != nil {
		m["error"] = c.Error
	}
	return m
}

func (s *Server) authzObj(st *store.State, a *store.Authz) map[string]any {
	chs := []map[string]any{}
	for _, id := range a.ChallengeIDs {
		if c := st.Challenges[id]; c != nil {
			chs = append(chs, s.chalObj(c))
		}
	}
	m := map[string]any{
		"identifier": a.Identifier,
		"status":     a.Status,
		"expires":    a.Expires.UTC().Format(time.RFC3339),
		"challenges": chs,
	}
	if a.Wildcard {
		m["wildcard"] = true
	}
	return m
}

func authzStatus(a *store.Authz, now time.Time) string {
	if (a.Status == "pending" || a.Status == "valid") && now.After(a.Expires) {
		a.Status = "expired"
	}
	return a.Status
}

func refreshOrder(st *store.State, o *store.Order, now time.Time) {
	if o.Status != "pending" {
		return
	}
	if now.After(o.Expires) {
		o.Status = "invalid"
		o.Error = prob("malformed", 403, "注文の有効期限が切れました")
		return
	}
	all := true
	for _, id := range o.AuthzIDs {
		a := st.Authzs[id]
		if a == nil {
			o.Status = "invalid"
			return
		}
		switch authzStatus(a, now) {
		case "valid":
		case "pending":
			all = false
		default:
			o.Status = "invalid"
			o.Error = prob("unauthorized", 403, "%s の認可に失敗しました", a.Identifier.Value)
			return
		}
	}
	if all {
		o.Status = "ready"
	}
}

// ---- ハンドラ ----

func (s *Server) directory(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{
		"newNonce":   s.url("/acme/new-nonce"),
		"newAccount": s.url("/acme/new-account"),
		"newOrder":   s.url("/acme/new-order"),
		"revokeCert": s.url("/acme/revoke-cert"),
		"keyChange":  s.url("/acme/key-change"),
		"meta": map[string]any{
			"website":                 s.cfg.BaseURL + "/",
			"externalAccountRequired": false,
		},
	})
}

func (s *Server) newNonce(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) newAccount(w http.ResponseWriter, r *http.Request) {
	req, p := s.parse(r, needJWK)
	if p != nil {
		writeProblem(w, p)
		return
	}
	var in struct {
		Contact            []string `json:"contact"`
		OnlyReturnExisting bool     `json:"onlyReturnExisting"`
	}
	if req.postAsGet || json.Unmarshal(req.payload, &in) != nil {
		writeProblem(w, prob("malformed", 400, "payload が不正です"))
		return
	}
	for _, c := range in.Contact {
		if !strings.HasPrefix(c, "mailto:") {
			writeProblem(w, prob("unsupportedContact", 400, "連絡先は mailto: のみ対応です"))
			return
		}
	}
	var obj map[string]any
	var id string
	created := false
	err := s.st.Update(func(st *store.State) error {
		for _, a := range st.Accounts {
			if a.Thumbprint == req.thumb {
				id, obj = a.ID, s.acctObj(a)
				return nil
			}
		}
		if in.OnlyReturnExisting {
			return perr("accountDoesNotExist", 400, "アカウントが存在しません")
		}
		a := &store.Account{ID: randToken(12), Thumbprint: req.thumb, JWK: req.jwk, Status: "valid", Contact: in.Contact, CreatedAt: time.Now()}
		st.Accounts[a.ID] = a
		id, obj, created = a.ID, s.acctObj(a), true
		return nil
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	w.Header().Set("Location", s.url("/acme/account/"+id))
	if created {
		s.log.Info("acme account created", "id", id)
		writeJSON(w, http.StatusCreated, obj)
		return
	}
	writeJSON(w, 200, obj)
}

func (s *Server) account(w http.ResponseWriter, r *http.Request) {
	req, p := s.parse(r, needKID)
	if p != nil {
		writeProblem(w, p)
		return
	}
	id := r.PathValue("id")
	if req.account.ID != id {
		writeProblem(w, prob("unauthorized", 403, "他のアカウントは操作できません"))
		return
	}
	var in struct {
		Contact []string `json:"contact"`
		Status  string   `json:"status"`
	}
	if !req.postAsGet {
		if err := json.Unmarshal(req.payload, &in); err != nil {
			writeProblem(w, prob("malformed", 400, "payload が不正です"))
			return
		}
		if in.Status != "" && in.Status != "deactivated" {
			writeProblem(w, prob("malformed", 400, "status には deactivated のみ指定できます"))
			return
		}
	}
	var obj map[string]any
	err := s.st.Update(func(st *store.State) error {
		a := st.Accounts[id]
		if !req.postAsGet {
			if in.Contact != nil {
				a.Contact = in.Contact
			}
			if in.Status == "deactivated" {
				a.Status = "deactivated"
			}
		}
		obj = s.acctObj(a)
		return nil
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, 200, obj)
}

func (s *Server) accountOrders(w http.ResponseWriter, r *http.Request) {
	req, p := s.parse(r, needKID)
	if p != nil {
		writeProblem(w, p)
		return
	}
	if req.account.ID != r.PathValue("id") {
		writeProblem(w, prob("unauthorized", 403, "他のアカウントは参照できません"))
		return
	}
	urls := []string{}
	s.st.View(func(st *store.State) {
		for _, o := range st.Orders {
			if o.AccountID == req.account.ID && o.Status != "invalid" {
				urls = append(urls, s.url("/acme/order/"+o.ID))
			}
		}
	})
	writeJSON(w, 200, map[string]any{"orders": urls})
}

func (s *Server) checkIdentifier(id store.Identifier) (value string, p *Problem) {
	if id.Type != "dns" {
		return "", prob("unsupportedIdentifier", 400, "識別子の種類 %q には対応していません(dns のみ)", id.Type)
	}
	v := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(id.Value)), ".")
	base := strings.TrimPrefix(v, "*.")
	if !pki.ValidDNSName(v) || strings.Contains(base, "*") || net.ParseIP(base) != nil {
		return "", prob("rejectedIdentifier", 400, "%q は有効なホスト名ではありません", id.Value)
	}
	if len(s.cfg.AllowedDomains) > 0 {
		ok := false
		for _, d := range s.cfg.AllowedDomains {
			if base == d || strings.HasSuffix(base, "."+d) {
				ok = true
				break
			}
		}
		if !ok {
			return "", prob("rejectedIdentifier", 400, "%s は許可されたドメイン (%s) ではありません", v, strings.Join(s.cfg.AllowedDomains, ", "))
		}
	}
	for _, c := range []*x509.Certificate{s.ca.Inter, s.ca.Root} {
		if err := pki.CheckNameConstraints(c, []string{v}, nil); err != nil {
			return "", prob("rejectedIdentifier", 400, "%v", err)
		}
	}
	return v, nil
}

func (s *Server) newOrder(w http.ResponseWriter, r *http.Request) {
	req, p := s.parse(r, needKID)
	if p != nil {
		writeProblem(w, p)
		return
	}
	var in struct {
		Identifiers []store.Identifier `json:"identifiers"`
	}
	if req.postAsGet || json.Unmarshal(req.payload, &in) != nil || len(in.Identifiers) == 0 {
		writeProblem(w, prob("malformed", 400, "identifiers が必要です"))
		return
	}
	if len(in.Identifiers) > maxIdentifiers {
		writeProblem(w, prob("rejectedIdentifier", 400, "識別子が多すぎます"))
		return
	}
	seen := map[string]bool{}
	var ids []store.Identifier
	for _, id := range in.Identifiers {
		v, p := s.checkIdentifier(id)
		if p != nil {
			writeProblem(w, p)
			return
		}
		if !seen[v] {
			seen[v] = true
			ids = append(ids, store.Identifier{Type: "dns", Value: v})
		}
	}
	now := time.Now()
	var obj map[string]any
	var oid string
	err := s.st.Update(func(st *store.State) error {
		o := &store.Order{ID: randToken(12), AccountID: req.account.ID, Status: "pending", Expires: now.Add(orderLifetime), Identifiers: ids, CreatedAt: now}
		for _, id := range ids {
			wild := strings.HasPrefix(id.Value, "*.")
			base := strings.TrimPrefix(id.Value, "*.")
			var reuse *store.Authz
			for _, a := range st.Authzs {
				if a.AccountID == req.account.ID && a.Identifier.Value == base && a.Wildcard == wild &&
					a.Status == "valid" && a.Expires.After(now.Add(24*time.Hour)) {
					reuse = a
					break
				}
			}
			if reuse != nil {
				o.AuthzIDs = append(o.AuthzIDs, reuse.ID)
				continue
			}
			a := &store.Authz{ID: randToken(12), AccountID: req.account.ID, Identifier: store.Identifier{Type: "dns", Value: base},
				Wildcard: wild, Status: "pending", Expires: now.Add(authzLifetime)}
			types := []string{"http-01", "dns-01"}
			if wild {
				types = []string{"dns-01"}
			}
			for _, t := range types {
				c := &store.Challenge{ID: randToken(12), AuthzID: a.ID, Type: t, Token: randToken(32), Status: "pending"}
				st.Challenges[c.ID] = c
				a.ChallengeIDs = append(a.ChallengeIDs, c.ID)
			}
			st.Authzs[a.ID] = a
			o.AuthzIDs = append(o.AuthzIDs, a.ID)
		}
		refreshOrder(st, o, now)
		st.Orders[o.ID] = o
		oid, obj = o.ID, s.orderObj(o)
		return nil
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	s.log.Info("acme order created", "order", oid, "account", req.account.ID, "identifiers", ids)
	w.Header().Set("Location", s.url("/acme/order/"+oid))
	writeJSON(w, http.StatusCreated, obj)
}

func (s *Server) order(w http.ResponseWriter, r *http.Request) {
	req, p := s.parse(r, needKID)
	if p != nil {
		writeProblem(w, p)
		return
	}
	var obj map[string]any
	err := s.st.Update(func(st *store.State) error {
		o := st.Orders[r.PathValue("id")]
		if o == nil {
			return perr("malformed", 404, "注文が見つかりません")
		}
		if o.AccountID != req.account.ID {
			return perr("unauthorized", 403, "他のアカウントの注文です")
		}
		refreshOrder(st, o, time.Now())
		obj = s.orderObj(o)
		return nil
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, 200, obj)
}

func (s *Server) authz(w http.ResponseWriter, r *http.Request) {
	req, p := s.parse(r, needKID)
	if p != nil {
		writeProblem(w, p)
		return
	}
	var in struct {
		Status string `json:"status"`
	}
	if !req.postAsGet {
		if json.Unmarshal(req.payload, &in) != nil || (in.Status != "" && in.Status != "deactivated") {
			writeProblem(w, prob("malformed", 400, "payload が不正です"))
			return
		}
	}
	var obj map[string]any
	err := s.st.Update(func(st *store.State) error {
		a := st.Authzs[r.PathValue("id")]
		if a == nil {
			return perr("malformed", 404, "認可が見つかりません")
		}
		if a.AccountID != req.account.ID {
			return perr("unauthorized", 403, "他のアカウントの認可です")
		}
		authzStatus(a, time.Now())
		if in.Status == "deactivated" && (a.Status == "pending" || a.Status == "valid") {
			a.Status = "deactivated"
		}
		obj = s.authzObj(st, a)
		return nil
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, 200, obj)
}

type validationJob struct {
	chID, azID, typ, domain, token, keyAuth string
}

func (s *Server) challenge(w http.ResponseWriter, r *http.Request) {
	req, p := s.parse(r, needKID)
	if p != nil {
		writeProblem(w, p)
		return
	}
	var obj map[string]any
	var job *validationJob
	var azID string
	err := s.st.Update(func(st *store.State) error {
		c := st.Challenges[r.PathValue("id")]
		if c == nil {
			return perr("malformed", 404, "チャレンジが見つかりません")
		}
		a := st.Authzs[c.AuthzID]
		if a == nil || a.AccountID != req.account.ID {
			return perr("unauthorized", 403, "他のアカウントのチャレンジです")
		}
		authzStatus(a, time.Now())
		if !req.postAsGet && c.Status == "pending" && a.Status == "pending" {
			c.Status = "processing"
			job = &validationJob{chID: c.ID, azID: a.ID, typ: c.Type, domain: a.Identifier.Value, token: c.Token, keyAuth: c.Token + "." + req.thumb}
		}
		azID = a.ID
		obj = s.chalObj(c)
		return nil
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	if job != nil {
		go s.validate(*job)
	}
	w.Header().Add("Link", fmt.Sprintf(`<%s>;rel="up"`, s.url("/acme/authz/"+azID)))
	writeJSON(w, 200, obj)
}

func (s *Server) validate(j validationJob) {
	s.sem <- struct{}{}
	defer func() { <-s.sem }()
	var p *Problem
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			time.Sleep(3 * time.Second)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		if j.typ == "http-01" {
			p = s.checkHTTP01(ctx, j.domain, j.token, j.keyAuth)
		} else {
			p = s.checkDNS01(ctx, j.domain, j.keyAuth)
		}
		cancel()
		if p == nil {
			break
		}
	}
	now := time.Now()
	s.st.Update(func(st *store.State) error {
		c, a := st.Challenges[j.chID], st.Authzs[j.azID]
		if c == nil || a == nil {
			return nil
		}
		if p == nil {
			c.Status, c.Validated = "valid", &now
			if a.Status == "pending" {
				a.Status, a.Expires = "valid", now.Add(authzValidity)
			}
		} else {
			c.Status, c.Error = "invalid", p
			if a.Status == "pending" {
				a.Status = "invalid"
			}
		}
		return nil
	})
	if p == nil {
		s.log.Info("acme challenge valid", "type", j.typ, "domain", j.domain)
	} else {
		s.log.Warn("acme challenge failed", "type", j.typ, "domain", j.domain, "detail", p.Detail)
	}
}

func (s *Server) checkHTTP01(ctx context.Context, domain, token, keyAuth string) *Problem {
	u := "http://" + domain + "/.well-known/acme-challenge/" + token
	hr, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	hr.Header.Set("User-Agent", "homeca-acme-validator")
	resp, err := s.httpClient.Do(hr)
	if err != nil {
		return prob("connection", 400, "%s に接続できません: %v", u, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return prob("unauthorized", 403, "%s が HTTP %d を返しました", u, resp.StatusCode)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	if string(bytes.TrimSpace(body)) != keyAuth {
		return prob("unauthorized", 403, "%s の応答がキー認証と一致しません", u)
	}
	return nil
}

func (s *Server) checkDNS01(ctx context.Context, domain, keyAuth string) *Problem {
	name := "_acme-challenge." + domain
	txts, err := s.resolver.LookupTXT(ctx, name)
	if err != nil {
		return prob("dns", 400, "%s の TXT レコードを取得できません: %v", name, err)
	}
	sum := sha256.Sum256([]byte(keyAuth))
	want := b64(sum[:])
	for _, t := range txts {
		if strings.TrimSpace(t) == want {
			return nil
		}
	}
	return prob("unauthorized", 403, "%s に正しい TXT レコードがありません", name)
}

func (s *Server) finalize(w http.ResponseWriter, r *http.Request) {
	req, p := s.parse(r, needKID)
	if p != nil {
		writeProblem(w, p)
		return
	}
	var in struct {
		CSR string `json:"csr"`
	}
	if req.postAsGet || json.Unmarshal(req.payload, &in) != nil || in.CSR == "" {
		writeProblem(w, prob("malformed", 400, "csr が必要です"))
		return
	}
	der, err := b64d(in.CSR)
	if err != nil {
		writeProblem(w, prob("badCSR", 400, "CSR の形式が不正です"))
		return
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil || csr.CheckSignature() != nil {
		writeProblem(w, prob("badCSR", 400, "CSR を解析・検証できません"))
		return
	}
	oid := r.PathValue("id")
	var names []string
	err = s.st.Update(func(st *store.State) error {
		o := st.Orders[oid]
		if o == nil {
			return perr("malformed", 404, "注文が見つかりません")
		}
		if o.AccountID != req.account.ID {
			return perr("unauthorized", 403, "他のアカウントの注文です")
		}
		refreshOrder(st, o, time.Now())
		if o.Status != "ready" {
			return perr("orderNotReady", 403, "注文の状態が %s のため発行できません", o.Status)
		}
		if len(csr.IPAddresses)+len(csr.EmailAddresses)+len(csr.URIs) > 0 {
			return perr("badCSR", 400, "CSR に DNS 名以外の SAN が含まれています")
		}
		want := map[string]bool{}
		for _, id := range o.Identifiers {
			want[id.Value] = true
		}
		got := map[string]bool{}
		for _, n := range csr.DNSNames {
			got[strings.ToLower(n)] = true
		}
		if cn := strings.ToLower(csr.Subject.CommonName); cn != "" {
			got[cn] = true
		}
		if len(got) != len(want) {
			return perr("badCSR", 400, "CSR の名前が注文の識別子と一致しません")
		}
		for n := range got {
			if !want[n] {
				return perr("badCSR", 400, "CSR の名前 %s は注文に含まれていません", n)
			}
		}
		for _, id := range o.Identifiers {
			names = append(names, id.Value)
		}
		o.Status = "processing"
		return nil
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	cn := strings.ToLower(csr.Subject.CommonName)
	if cn == "" {
		cn = names[0]
	}
	cert, ierr := s.ca.Issue(ca.IssueRequest{CommonName: cn, DNSNames: names, PublicKey: csr.PublicKey, Days: s.cfg.CertDays, Source: "acme", AccountID: req.account.ID})
	var obj map[string]any
	err = s.st.Update(func(st *store.State) error {
		o := st.Orders[oid]
		if ierr != nil {
			o.Status, o.Error = "invalid", prob("badCSR", 400, "%v", ierr)
		} else {
			o.Status, o.CertSerial = "valid", pki.SerialHex(cert.SerialNumber)
		}
		obj = s.orderObj(o)
		return nil
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	if ierr != nil {
		writeProblem(w, prob("badCSR", 400, "%v", ierr))
		return
	}
	s.log.Info("acme certificate issued", "serial", pki.SerialHex(cert.SerialNumber), "names", names)
	w.Header().Set("Location", s.url("/acme/order/"+oid))
	writeJSON(w, 200, obj)
}

func (s *Server) cert(w http.ResponseWriter, r *http.Request) {
	req, p := s.parse(r, needKID)
	if p != nil {
		writeProblem(w, p)
		return
	}
	rec, ok := s.ca.Get(r.PathValue("id"))
	if !ok {
		writeProblem(w, prob("malformed", 404, "証明書が見つかりません"))
		return
	}
	if rec.AccountID != req.account.ID {
		writeProblem(w, prob("unauthorized", 403, "他のアカウントの証明書です"))
		return
	}
	w.Header().Set("Content-Type", "application/pem-certificate-chain")
	w.WriteHeader(200)
	w.Write(s.ca.ChainPEM(rec.DER))
}

func (s *Server) revokeCert(w http.ResponseWriter, r *http.Request) {
	req, p := s.parse(r, eitherKey)
	if p != nil {
		writeProblem(w, p)
		return
	}
	var in struct {
		Certificate string `json:"certificate"`
		Reason      int    `json:"reason"`
	}
	if req.postAsGet || json.Unmarshal(req.payload, &in) != nil {
		writeProblem(w, prob("malformed", 400, "payload が不正です"))
		return
	}
	der, err := b64d(in.Certificate)
	if err != nil {
		writeProblem(w, prob("malformed", 400, "certificate が不正です"))
		return
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		writeProblem(w, prob("malformed", 400, "certificate を解析できません"))
		return
	}
	rec, ok := s.ca.Get(pki.SerialHex(cert.SerialNumber))
	if !ok || !bytes.Equal(rec.DER, der) {
		writeProblem(w, prob("malformed", 404, "この CA が発行した証明書ではありません"))
		return
	}
	authorized := false
	if req.account != nil {
		authorized = rec.AccountID != "" && rec.AccountID == req.account.ID
	} else if e, ok := cert.PublicKey.(interface{ Equal(crypto.PublicKey) bool }); ok {
		authorized = e.Equal(req.pub)
	}
	if !authorized {
		writeProblem(w, prob("unauthorized", 403, "この証明書を失効させる権限がありません"))
		return
	}
	switch in.Reason {
	case 0, 1, 3, 4, 5:
	default:
		writeProblem(w, prob("badRevocationReason", 400, "失効理由 %d は使えません", in.Reason))
		return
	}
	if err := s.ca.Revoke(rec.Serial, in.Reason); err != nil {
		if errors.Is(err, ca.ErrAlreadyRevoked) {
			writeProblem(w, prob("alreadyRevoked", 400, "既に失効しています"))
			return
		}
		s.fail(w, err)
		return
	}
	s.log.Info("acme certificate revoked", "serial", rec.Serial, "reason", in.Reason)
	w.WriteHeader(200)
}

func (s *Server) keyChange(w http.ResponseWriter, r *http.Request) {
	writeProblem(w, prob("malformed", 400, "鍵の変更 (key-change) には対応していません。新しいアカウントを作成してください"))
}
