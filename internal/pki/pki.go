// Package pki は鍵・証明書まわりの共通ヘルパーです(標準ライブラリのみ使用)。
package pki

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// MaxLeafDays は末端証明書の最大有効日数(Apple が非公開CAにも課す上限 825 日)。
const MaxLeafDays = 825

const encKeyPEMType = "HOMECA ENCRYPTED PRIVATE KEY"
const pbkdf2Iter = 600000

// NewSerial は 128bit の正のランダムなシリアル番号を返します。
func NewSerial() (*big.Int, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	b[0] = b[0]&0x3f | 0x40 // 正の値かつ常に16バイト
	return new(big.Int).SetBytes(b), nil
}

// SerialHex はシリアル番号を大文字16進で返します。
func SerialHex(n *big.Int) string { return fmt.Sprintf("%X", n) }

// GenerateKey は種類を指定して秘密鍵を作ります。
func GenerateKey(kind string) (crypto.Signer, error) {
	switch kind {
	case "", "ec256":
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "ec384":
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "rsa2048":
		return rsa.GenerateKey(rand.Reader, 2048)
	case "rsa3072":
		return rsa.GenerateKey(rand.Reader, 3072)
	case "rsa4096":
		return rsa.GenerateKey(rand.Reader, 4096)
	}
	return nil, fmt.Errorf("未対応の鍵種別です: %s (ec256/ec384/rsa2048/rsa3072/rsa4096)", kind)
}

// CheckPublicKey は署名対象として受け付ける公開鍵かを確認します。
func CheckPublicKey(pub crypto.PublicKey) error {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if k.N.BitLen() < 2048 {
			return errors.New("RSA鍵は2048bit以上が必要です")
		}
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256(), elliptic.P384(), elliptic.P521():
		default:
			return errors.New("未対応の楕円曲線です")
		}
	case ed25519.PublicKey:
	default:
		return errors.New("未対応の公開鍵です")
	}
	return nil
}

// CertPEM は DER を PEM にします。
func CertPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// KeyPEM は秘密鍵を PKCS#8 PEM にします。
func KeyPEM(k crypto.Signer) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// ParseKeyPEM は PKCS#8 / SEC1 / PKCS#1 の PEM 秘密鍵を読みます。
func ParseKeyPEM(data []byte) (crypto.Signer, error) {
	for {
		var b *pem.Block
		b, data = pem.Decode(data)
		if b == nil {
			return nil, errors.New("PEM秘密鍵が見つかりません")
		}
		var k any
		var err error
		switch b.Type {
		case "PRIVATE KEY":
			k, err = x509.ParsePKCS8PrivateKey(b.Bytes)
		case "EC PRIVATE KEY":
			k, err = x509.ParseECPrivateKey(b.Bytes)
		case "RSA PRIVATE KEY":
			k, err = x509.ParsePKCS1PrivateKey(b.Bytes)
		case encKeyPEMType:
			return nil, errors.New("暗号化された鍵です。DecryptKeyPEM を使ってください")
		default:
			continue
		}
		if err != nil {
			return nil, err
		}
		s, ok := k.(crypto.Signer)
		if !ok {
			return nil, errors.New("署名に使えない鍵です")
		}
		return s, nil
	}
}

// ParseCertPEM は最初の CERTIFICATE ブロックを読みます(DER もそのまま受け付けます)。
func ParseCertPEM(data []byte) (*x509.Certificate, error) {
	for {
		b, rest := pem.Decode(data)
		if b == nil {
			if len(data) > 0 && data[0] == 0x30 {
				return x509.ParseCertificate(data)
			}
			return nil, errors.New("証明書が見つかりません")
		}
		if b.Type == "CERTIFICATE" {
			return x509.ParseCertificate(b.Bytes)
		}
		data = rest
	}
}

// ReadCertFile は証明書ファイルを読みます。
func ReadCertFile(path string) (*x509.Certificate, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseCertPEM(b)
}

// EncryptKeyPEM は秘密鍵を PBKDF2-SHA256 + AES-256-GCM で暗号化した PEM にします。
func EncryptKeyPEM(k crypto.Signer, pass string) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, err
	}
	salt := make([]byte, 16)
	nonce := make([]byte, 12)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	gcm, err := gcmFor(pass, salt, pbkdf2Iter)
	if err != nil {
		return nil, err
	}
	ct := gcm.Seal(nil, nonce, der, []byte(encKeyPEMType))
	return pem.EncodeToMemory(&pem.Block{
		Type: encKeyPEMType,
		Headers: map[string]string{
			"Cipher":     "AES-256-GCM",
			"KDF":        "PBKDF2-SHA256",
			"Iterations": strconv.Itoa(pbkdf2Iter),
			"Salt":       base64.StdEncoding.EncodeToString(salt),
			"Nonce":      base64.StdEncoding.EncodeToString(nonce),
		},
		Bytes: ct,
	}), nil
}

// DecryptKeyPEM は EncryptKeyPEM の逆です。
func DecryptKeyPEM(data []byte, pass string) (crypto.Signer, error) {
	b, _ := pem.Decode(data)
	if b == nil || b.Type != encKeyPEMType {
		return nil, errors.New("暗号化鍵ファイルの形式が違います")
	}
	iter, err := strconv.Atoi(b.Headers["Iterations"])
	if err != nil || iter < 1000 {
		return nil, errors.New("暗号化鍵ファイルのヘッダが不正です")
	}
	salt, err1 := base64.StdEncoding.DecodeString(b.Headers["Salt"])
	nonce, err2 := base64.StdEncoding.DecodeString(b.Headers["Nonce"])
	if err1 != nil || err2 != nil {
		return nil, errors.New("暗号化鍵ファイルのヘッダが不正です")
	}
	gcm, err := gcmFor(pass, salt, iter)
	if err != nil {
		return nil, err
	}
	der, err := gcm.Open(nil, nonce, b.Bytes, []byte(encKeyPEMType))
	if err != nil {
		return nil, errors.New("パスフレーズが違うか、ファイルが壊れています")
	}
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	return k.(crypto.Signer), nil
}

func gcmFor(pass string, salt []byte, iter int) (cipher.AEAD, error) {
	key, err := pbkdf2.Key(sha256.New, pass, salt, iter, 32)
	if err != nil {
		return nil, err
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

// Fingerprint は SHA-256 フィンガープリント(コロン区切り)を返します。
func Fingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}

// WriteFileAtomic は一時ファイル経由で安全に書き込みます。
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(name, perm); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// ValidDNSName はホスト名として妥当か(ワイルドカードは "*." 先頭のみ)を返します。
func ValidDNSName(name string) bool {
	name = strings.TrimPrefix(name, "*.")
	if name == "" || len(name) > 253 {
		return false
	}
	for _, l := range strings.Split(name, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, r := range l {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}

// ParseSANs は改行・カンマ・空白区切りの名前一覧を DNS 名と IP に振り分けます。
func ParseSANs(s string) (dns []string, ips []net.IP, err error) {
	seen := map[string]bool{}
	for _, f := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r' || r == ' ' || r == '\t'
	}) {
		f = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(f)), ".")
		if f == "" || seen[f] {
			continue
		}
		seen[f] = true
		if ip := net.ParseIP(f); ip != nil {
			ips = append(ips, ip)
			continue
		}
		if !ValidDNSName(f) {
			return nil, nil, fmt.Errorf("ホスト名が不正です: %q", f)
		}
		dns = append(dns, f)
	}
	return dns, ips, nil
}

func matchDomain(name, constraint string) bool {
	c := strings.ToLower(constraint)
	if strings.HasPrefix(c, ".") {
		return strings.HasSuffix(name, c)
	}
	return name == c || strings.HasSuffix(name, "."+c)
}

// CheckNameConstraints は CA 証明書の名前制約に収まるかを事前に確認します。
func CheckNameConstraints(ca *x509.Certificate, dns []string, ips []net.IP) error {
	for _, n := range dns {
		name := strings.TrimPrefix(strings.ToLower(n), "*.")
		if len(ca.PermittedDNSDomains) > 0 {
			ok := false
			for _, c := range ca.PermittedDNSDomains {
				if matchDomain(name, c) {
					ok = true
					break
				}
			}
			if !ok {
				return fmt.Errorf("%s は %q の名前制約 (許可: %s) の範囲外です", n, ca.Subject.CommonName, strings.Join(ca.PermittedDNSDomains, ", "))
			}
		}
		for _, c := range ca.ExcludedDNSDomains {
			if matchDomain(name, c) {
				return fmt.Errorf("%s は %q の名前制約で除外されています", n, ca.Subject.CommonName)
			}
		}
	}
	for _, ip := range ips {
		if len(ca.PermittedIPRanges) > 0 {
			ok := false
			for _, r := range ca.PermittedIPRanges {
				if r.Contains(ip) {
					ok = true
					break
				}
			}
			if !ok {
				return fmt.Errorf("%s は %q のIP名前制約の範囲外です", ip, ca.Subject.CommonName)
			}
		}
		for _, r := range ca.ExcludedIPRanges {
			if r.Contains(ip) {
				return fmt.Errorf("%s は %q のIP名前制約で除外されています", ip, ca.Subject.CommonName)
			}
		}
	}
	return nil
}

// SameKey は秘密鍵と公開鍵が対応するかを返します。
func SameKey(k crypto.Signer, pub crypto.PublicKey) bool {
	e, ok := k.Public().(interface{ Equal(crypto.PublicKey) bool })
	return ok && e.Equal(pub)
}
