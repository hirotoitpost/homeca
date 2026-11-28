// Package store は CA の状態を JSON ファイルに永続化します。
package store

import (
	"encoding/json"
	"errors"
	"os"
	"sync"
	"time"

	"homeca/internal/pki"
)

// Problem は ACME のエラー(RFC 7807)です。
type Problem struct {
	Type   string `json:"type"`
	Detail string `json:"detail,omitempty"`
	Status int    `json:"status,omitempty"`
}

// CertRecord は発行済み証明書の記録です(秘密鍵は保存しません)。
type CertRecord struct {
	Serial           string    `json:"serial"`
	CommonName       string    `json:"commonName"`
	DNSNames         []string  `json:"dnsNames,omitempty"`
	IPAddresses      []string  `json:"ipAddresses,omitempty"`
	NotBefore        time.Time `json:"notBefore"`
	NotAfter         time.Time `json:"notAfter"`
	IssuedAt         time.Time `json:"issuedAt"`
	Source           string    `json:"source"` // manual / acme / server
	AccountID        string    `json:"accountId,omitempty"`
	Revoked          bool      `json:"revoked,omitempty"`
	RevokedAt        time.Time `json:"revokedAt,omitempty"`
	RevocationReason int       `json:"revocationReason,omitempty"`
	DER              []byte    `json:"der"`
}

type Account struct {
	ID         string          `json:"id"`
	Thumbprint string          `json:"thumbprint"`
	JWK        json.RawMessage `json:"jwk"`
	Status     string          `json:"status"`
	Contact    []string        `json:"contact,omitempty"`
	CreatedAt  time.Time       `json:"createdAt"`
}

type Identifier struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type Order struct {
	ID          string       `json:"id"`
	AccountID   string       `json:"accountId"`
	Status      string       `json:"status"`
	Expires     time.Time    `json:"expires"`
	Identifiers []Identifier `json:"identifiers"`
	AuthzIDs    []string     `json:"authzIds"`
	CertSerial  string       `json:"certSerial,omitempty"`
	Error       *Problem     `json:"error,omitempty"`
	CreatedAt   time.Time    `json:"createdAt"`
}

type Authz struct {
	ID           string     `json:"id"`
	AccountID    string     `json:"accountId"`
	Identifier   Identifier `json:"identifier"`
	Wildcard     bool       `json:"wildcard,omitempty"`
	Status       string     `json:"status"`
	Expires      time.Time  `json:"expires"`
	ChallengeIDs []string   `json:"challengeIds"`
}

type Challenge struct {
	ID        string     `json:"id"`
	AuthzID   string     `json:"authzId"`
	Type      string     `json:"type"`
	Token     string     `json:"token"`
	Status    string     `json:"status"`
	Validated *time.Time `json:"validated,omitempty"`
	Error     *Problem   `json:"error,omitempty"`
}

type State struct {
	Certs      map[string]*CertRecord `json:"certs"`
	Accounts   map[string]*Account    `json:"accounts"`
	Orders     map[string]*Order      `json:"orders"`
	Authzs     map[string]*Authz      `json:"authzs"`
	Challenges map[string]*Challenge  `json:"challenges"`
	CRLNumber  int64                  `json:"crlNumber"`
}

type Store struct {
	mu   sync.RWMutex
	path string
	s    *State
}

// Open は状態ファイルを読み込みます(なければ新規作成)。
func Open(path string) (*Store, error) {
	st := &State{}
	b, err := os.ReadFile(path)
	switch {
	case err == nil:
		if err := json.Unmarshal(b, st); err != nil {
			return nil, err
		}
	case errors.Is(err, os.ErrNotExist):
	default:
		return nil, err
	}
	if st.Certs == nil {
		st.Certs = map[string]*CertRecord{}
	}
	if st.Accounts == nil {
		st.Accounts = map[string]*Account{}
	}
	if st.Orders == nil {
		st.Orders = map[string]*Order{}
	}
	if st.Authzs == nil {
		st.Authzs = map[string]*Authz{}
	}
	if st.Challenges == nil {
		st.Challenges = map[string]*Challenge{}
	}
	s := &Store{path: path, s: st}
	return s, s.saveLocked()
}

// View は読み取り専用で状態にアクセスします。fn の外にポインタを持ち出さないこと。
func (s *Store) View(fn func(*State)) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	fn(s.s)
}

// Update は状態を変更して保存します。fn がエラーを返した場合は保存しません
// (fn は変更前に検証を済ませてください)。
func (s *Store) Update(fn func(*State) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := fn(s.s); err != nil {
		return err
	}
	return s.saveLocked()
}

func (s *Store) saveLocked() error {
	b, err := json.MarshalIndent(s.s, "", "  ")
	if err != nil {
		return err
	}
	return pki.WriteFileAtomic(s.path, b, 0o600)
}

// Prune は期限切れから30日以上たった ACME の一時オブジェクトを削除します。
func (s *Store) Prune(now time.Time) error {
	cutoff := now.Add(-30 * 24 * time.Hour)
	return s.Update(func(st *State) error {
		for id, o := range st.Orders {
			if o.Expires.Before(cutoff) {
				delete(st.Orders, id)
			}
		}
		for id, a := range st.Authzs {
			if a.Expires.Before(cutoff) {
				for _, cid := range a.ChallengeIDs {
					delete(st.Challenges, cid)
				}
				delete(st.Authzs, id)
			}
		}
		return nil
	})
}
