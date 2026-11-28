// Package ca は中間CAによる証明書の発行・失効・CRL 生成を行います。
package ca

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"homeca/internal/pki"
	"homeca/internal/store"
)

// ErrNotFound は証明書が見つからないときのエラーです。
var ErrNotFound = errors.New("証明書が見つかりません")

// ErrAlreadyRevoked は失効済みのときのエラーです。
var ErrAlreadyRevoked = errors.New("既に失効しています")

type CA struct {
	Dir      string
	Root     *x509.Certificate
	Inter    *x509.Certificate
	interKey crypto.Signer
	httpBase string
	st       *store.Store

	mu      sync.Mutex
	crl     []byte
	crlNext time.Time
}

// Load は dir から root.crt / intermediate.crt / intermediate.key を読み込みます。
func Load(dir, httpBase string, st *store.Store) (*CA, error) {
	root, err := pki.ReadCertFile(filepath.Join(dir, "root.crt"))
	if err != nil {
		return nil, fmt.Errorf("root.crt: %w", err)
	}
	inter, err := pki.ReadCertFile(filepath.Join(dir, "intermediate.crt"))
	if err != nil {
		return nil, fmt.Errorf("intermediate.crt: %w", err)
	}
	kb, err := os.ReadFile(filepath.Join(dir, "intermediate.key"))
	if err != nil {
		return nil, fmt.Errorf("intermediate.key: %w", err)
	}
	key, err := pki.ParseKeyPEM(kb)
	if err != nil {
		return nil, fmt.Errorf("intermediate.key: %w", err)
	}
	if err := inter.CheckSignatureFrom(root); err != nil {
		return nil, fmt.Errorf("中間CAがルートCAで署名されていません: %w", err)
	}
	if !pki.SameKey(key, inter.PublicKey) {
		return nil, errors.New("intermediate.key と intermediate.crt が対応していません")
	}
	if time.Now().After(inter.NotAfter) {
		return nil, errors.New("中間CAの有効期限が切れています")
	}
	return &CA{Dir: dir, Root: root, Inter: inter, interKey: key, httpBase: httpBase, st: st}, nil
}

type IssueRequest struct {
	CommonName  string
	DNSNames    []string
	IPAddresses []net.IP
	PublicKey   crypto.PublicKey
	Days        int
	ClientAuth  bool
	Source      string
	AccountID   string
}

// Issue は証明書を発行して記録します。
func (c *CA) Issue(req IssueRequest) (*x509.Certificate, error) {
	if len(req.DNSNames)+len(req.IPAddresses) == 0 {
		return nil, errors.New("ホスト名またはIPアドレスを1つ以上指定してください")
	}
	if req.Days < 1 || req.Days > pki.MaxLeafDays {
		return nil, fmt.Errorf("有効日数は 1〜%d 日で指定してください", pki.MaxLeafDays)
	}
	if err := pki.CheckPublicKey(req.PublicKey); err != nil {
		return nil, err
	}
	for _, n := range req.DNSNames {
		if !pki.ValidDNSName(n) {
			return nil, fmt.Errorf("ホスト名が不正です: %q", n)
		}
	}
	for _, ca := range []*x509.Certificate{c.Inter, c.Root} {
		if err := pki.CheckNameConstraints(ca, req.DNSNames, req.IPAddresses); err != nil {
			return nil, err
		}
	}
	serial, err := pki.NewSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now().Truncate(time.Second)
	notBefore := now.Add(-5 * time.Minute)
	notAfter := now.Add(time.Duration(req.Days) * 24 * time.Hour)
	if notAfter.After(c.Inter.NotAfter) {
		notAfter = c.Inter.NotAfter
	}
	cn := req.CommonName
	if cn == "" {
		if len(req.DNSNames) > 0 {
			cn = req.DNSNames[0]
		} else {
			cn = req.IPAddresses[0].String()
		}
	}
	if len(cn) > 64 {
		cn = ""
	}
	ku := x509.KeyUsageDigitalSignature
	if _, ok := req.PublicKey.(*rsa.PublicKey); ok {
		ku |= x509.KeyUsageKeyEncipherment
	}
	eku := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	if req.ClientAuth {
		eku = append(eku, x509.ExtKeyUsageClientAuth)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              ku,
		ExtKeyUsage:           eku,
		BasicConstraintsValid: true,
		DNSNames:              req.DNSNames,
		IPAddresses:           req.IPAddresses,
		CRLDistributionPoints: []string{c.httpBase + "/crl/intermediate.crl"},
		IssuingCertificateURL: []string{c.httpBase + "/certs/intermediate.crt"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.Inter, req.PublicKey, c.interKey)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	var ips []string
	for _, ip := range cert.IPAddresses {
		ips = append(ips, ip.String())
	}
	rec := &store.CertRecord{
		Serial:      pki.SerialHex(serial),
		CommonName:  cn,
		DNSNames:    cert.DNSNames,
		IPAddresses: ips,
		NotBefore:   cert.NotBefore,
		NotAfter:    cert.NotAfter,
		IssuedAt:    now,
		Source:      req.Source,
		AccountID:   req.AccountID,
		DER:         der,
	}
	if err := c.st.Update(func(s *store.State) error {
		s.Certs[rec.Serial] = rec
		return nil
	}); err != nil {
		return nil, err
	}
	return cert, nil
}

// ChainPEM は末端証明書+中間CA の PEM を返します(ルートは含めません)。
func (c *CA) ChainPEM(leafDER []byte) []byte {
	return append(pki.CertPEM(leafDER), pki.CertPEM(c.Inter.Raw)...)
}

// Get は記録を返します(コピー)。
func (c *CA) Get(serial string) (store.CertRecord, bool) {
	var rec store.CertRecord
	var ok bool
	c.st.View(func(s *store.State) {
		if r := s.Certs[serial]; r != nil {
			rec, ok = *r, true
		}
	})
	return rec, ok
}

// List は発行日の新しい順に記録を返します。
func (c *CA) List() []store.CertRecord {
	var out []store.CertRecord
	c.st.View(func(s *store.State) {
		for _, r := range s.Certs {
			out = append(out, *r)
		}
	})
	sort.Slice(out, func(i, j int) bool { return out[i].IssuedAt.After(out[j].IssuedAt) })
	return out
}

// Revoke は証明書を失効させ、CRL を作り直します。
func (c *CA) Revoke(serial string, reason int) error {
	switch reason {
	case 0, 1, 3, 4, 5:
	default:
		return errors.New("失効理由が不正です")
	}
	err := c.st.Update(func(s *store.State) error {
		r := s.Certs[serial]
		if r == nil {
			return ErrNotFound
		}
		if r.Revoked {
			return ErrAlreadyRevoked
		}
		r.Revoked = true
		r.RevokedAt = time.Now()
		r.RevocationReason = reason
		return nil
	})
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.generateCRLLocked()
}

// CRL は中間CAの CRL (DER) を返します。期限が近ければ作り直します。
func (c *CA) CRL() ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.crl == nil || time.Until(c.crlNext) < 3*24*time.Hour {
		if err := c.generateCRLLocked(); err != nil {
			return nil, err
		}
	}
	return c.crl, nil
}

func (c *CA) generateCRLLocked() error {
	now := time.Now()
	var entries []x509.RevocationListEntry
	var num int64
	err := c.st.Update(func(s *store.State) error {
		for _, r := range s.Certs {
			if !r.Revoked || now.After(r.NotAfter) {
				continue
			}
			n, ok := new(big.Int).SetString(r.Serial, 16)
			if !ok {
				continue
			}
			entries = append(entries, x509.RevocationListEntry{SerialNumber: n, RevocationTime: r.RevokedAt, ReasonCode: r.RevocationReason})
		}
		s.CRLNumber++
		num = s.CRLNumber
		return nil
	})
	if err != nil {
		return err
	}
	next := now.Add(7 * 24 * time.Hour)
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:                    big.NewInt(num),
		ThisUpdate:                now.Add(-5 * time.Minute),
		NextUpdate:                next,
		RevokedCertificateEntries: entries,
	}, c.Inter, c.interKey)
	if err != nil {
		return err
	}
	c.crl, c.crlNext = der, next
	return nil
}

// RootCRL はオフラインのルートCAが発行した CRL (DER) を返します。
func (c *CA) RootCRL() ([]byte, *x509.RevocationList, error) {
	b, err := os.ReadFile(filepath.Join(c.Dir, "root.crl"))
	if err != nil {
		return nil, nil, err
	}
	rl, err := x509.ParseRevocationList(b)
	if err != nil {
		return nil, nil, err
	}
	return b, rl, nil
}
