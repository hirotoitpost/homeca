// rootca はオフラインで使うルートCAの管理ツールです。
// ルート秘密鍵は暗号化して保存し、普段はネットワークから切り離して保管します。
package main

import (
	"bufio"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"homeca/internal/pki"
)

const usage = `rootca — 自宅ネットワーク用ルートCA(オフライン運用)

使い方:
  rootca init          ルートCAを新規作成する
  rootca intermediate  中間CAを作成し、CAサーバー用のファイルを書き出す
  rootca crl           ルートCRLを再発行する(年1回程度、期限前に実行)
  rootca revoke        中間CAを失効させる
  rootca show          ルートCAと発行済み中間CAを表示する

各コマンドの詳細は "rootca <コマンド> -h" を参照。
パスフレーズは環境変数 ROOTCA_PASSPHRASE でも渡せます(未設定なら入力を求めます)。
`

type dbIssued struct {
	Serial    string    `json:"serial"`
	CN        string    `json:"cn"`
	NotBefore time.Time `json:"notBefore"`
	NotAfter  time.Time `json:"notAfter"`
}

type dbRevoked struct {
	Serial string    `json:"serial"`
	Time   time.Time `json:"time"`
	Reason int       `json:"reason"`
}

type rootDB struct {
	CRLNumber int64       `json:"crlNumber"`
	Issued    []dbIssued  `json:"issued"`
	Revoked   []dbRevoked `json:"revoked"`
}

var stdin = bufio.NewReader(os.Stdin)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "init":
		err = cmdInit(os.Args[2:])
	case "intermediate":
		err = cmdIntermediate(os.Args[2:])
	case "crl":
		err = cmdCRL(os.Args[2:])
	case "revoke":
		err = cmdRevoke(os.Args[2:])
	case "show":
		err = cmdShow(os.Args[2:])
	case "-h", "--help", "help":
		fmt.Print(usage)
		return
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "エラー:", err)
		os.Exit(1)
	}
}

func readLine(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	s, err := stdin.ReadString('\n')
	if err != nil && s == "" {
		return "", err
	}
	return strings.TrimRight(s, "\r\n"), nil
}

func passphrase(confirm bool) (string, error) {
	if p := os.Getenv("ROOTCA_PASSPHRASE"); p != "" {
		return p, nil
	}
	fmt.Fprintln(os.Stderr, "※ 入力文字は画面に表示されます。周囲に注意してください。")
	p, err := readLine("ルートCA鍵のパスフレーズ: ")
	if err != nil {
		return "", err
	}
	if confirm {
		if len(p) < 12 {
			return "", errors.New("パスフレーズは12文字以上にしてください")
		}
		p2, err := readLine("確認のためもう一度: ")
		if err != nil {
			return "", err
		}
		if p != p2 {
			return "", errors.New("パスフレーズが一致しません")
		}
	}
	return p, nil
}

func loadDB(dir string) (*rootDB, error) {
	db := &rootDB{}
	b, err := os.ReadFile(filepath.Join(dir, "root-db.json"))
	if err != nil {
		return nil, err
	}
	return db, json.Unmarshal(b, db)
}

func saveDB(dir string, db *rootDB) error {
	b, _ := json.MarshalIndent(db, "", "  ")
	return pki.WriteFileAtomic(filepath.Join(dir, "root-db.json"), b, 0o600)
}

func loadRoot(dir string) (*x509.Certificate, crypto.Signer, *rootDB, error) {
	cert, err := pki.ReadCertFile(filepath.Join(dir, "root.crt"))
	if err != nil {
		return nil, nil, nil, fmt.Errorf("ルート証明書を読めません (%s): %w", dir, err)
	}
	db, err := loadDB(dir)
	if err != nil {
		return nil, nil, nil, err
	}
	enc, err := os.ReadFile(filepath.Join(dir, "root.key.enc"))
	if err != nil {
		return nil, nil, nil, err
	}
	pass, err := passphrase(false)
	if err != nil {
		return nil, nil, nil, err
	}
	key, err := pki.DecryptKeyPEM(enc, pass)
	if err != nil {
		return nil, nil, nil, err
	}
	if !pki.SameKey(key, cert.PublicKey) {
		return nil, nil, nil, errors.New("ルート鍵と証明書が対応していません")
	}
	return cert, key, db, nil
}

func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	dir := fs.String("dir", "/root-ca", "ルートCAの保存先(USBメモリ等のオフライン媒体を推奨)")
	cn := fs.String("cn", "Home Network Root CA", "ルートCAの名前 (CN)")
	org := fs.String("org", "Home Network", "組織名 (O)")
	years := fs.Int("years", 20, "有効年数")
	keyType := fs.String("key", "ec384", "鍵種別 ec384 / rsa4096")
	crlDays := fs.Int("crl-days", 365, "ルートCRLの有効日数")
	force := fs.Bool("force", false, "既存のルートCAを上書きする(危険)")
	fs.Parse(args)

	if _, err := os.Stat(filepath.Join(*dir, "root.crt")); err == nil && !*force {
		return fmt.Errorf("%s には既にルートCAがあります(上書きは -force)", *dir)
	}
	if *years < 1 || *years > 30 {
		return errors.New("-years は 1〜30 で指定してください")
	}
	pass, err := passphrase(true)
	if err != nil {
		return err
	}
	key, err := pki.GenerateKey(*keyType)
	if err != nil {
		return err
	}
	serial, err := pki.NewSerial()
	if err != nil {
		return err
	}
	now := time.Now().Add(-5 * time.Minute).Truncate(time.Second)
	subj := pkix.Name{CommonName: *cn}
	if *org != "" {
		subj.Organization = []string{*org}
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               subj,
		NotBefore:             now,
		NotAfter:              now.AddDate(*years, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            1,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return err
	}
	cert, _ := x509.ParseCertificate(der)
	encKey, err := pki.EncryptKeyPEM(key, pass)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*dir, 0o700); err != nil {
		return err
	}
	if err := pki.WriteFileAtomic(filepath.Join(*dir, "root.key.enc"), encKey, 0o600); err != nil {
		return err
	}
	if err := pki.WriteFileAtomic(filepath.Join(*dir, "root.crt"), pki.CertPEM(der), 0o644); err != nil {
		return err
	}
	db := &rootDB{}
	if err := writeRootCRL(*dir, "", cert, key, db, *crlDays); err != nil {
		return err
	}
	fmt.Printf("ルートCAを作成しました: %s\n  CN: %s\n  有効期限: %s\n  SHA-256: %s\n",
		*dir, cert.Subject.CommonName, cert.NotAfter.Format("2006-01-02"), pki.Fingerprint(cert))
	fmt.Println("次は `rootca intermediate` で中間CAを作成してください。")
	return nil
}

func writeRootCRL(dir, out string, root *x509.Certificate, key crypto.Signer, db *rootDB, days int) error {
	if days < 1 || days > 3650 {
		return errors.New("CRL有効日数は 1〜3650 で指定してください")
	}
	db.CRLNumber++
	now := time.Now().Add(-5 * time.Minute)
	var entries []x509.RevocationListEntry
	for _, r := range db.Revoked {
		n, ok := new(big.Int).SetString(r.Serial, 16)
		if !ok {
			continue
		}
		entries = append(entries, x509.RevocationListEntry{SerialNumber: n, RevocationTime: r.Time, ReasonCode: r.Reason})
	}
	next := now.AddDate(0, 0, days)
	if next.After(root.NotAfter) {
		next = root.NotAfter
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:                    big.NewInt(db.CRLNumber),
		ThisUpdate:                now,
		NextUpdate:                next,
		RevokedCertificateEntries: entries,
	}, root, key)
	if err != nil {
		return err
	}
	if err := pki.WriteFileAtomic(filepath.Join(dir, "root.crl"), der, 0o644); err != nil {
		return err
	}
	if out != "" {
		if err := pki.WriteFileAtomic(filepath.Join(out, "root.crl"), der, 0o644); err != nil {
			return err
		}
	}
	fmt.Printf("ルートCRLを書き出しました(次回更新期限: %s)\n", next.Format("2006-01-02"))
	return saveDB(dir, db)
}

func splitList(s string) []string {
	var out []string
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, strings.ToLower(f))
		}
	}
	return out
}

func cmdIntermediate(args []string) error {
	fs := flag.NewFlagSet("intermediate", flag.ExitOnError)
	dir := fs.String("dir", "/root-ca", "ルートCAの保存先")
	out := fs.String("out", "/data/ca", "CAサーバーのデータ(ca)ディレクトリ")
	cn := fs.String("cn", "Home Network Intermediate CA", "中間CAの名前 (CN)")
	years := fs.Int("years", 5, "有効年数")
	keyType := fs.String("key", "ec384", "鍵種別 ec256 / ec384 / rsa3072 / rsa4096")
	httpURL := fs.String("http-url", "", "CAサーバーのHTTP URL(例 http://192.168.1.10:8080)。CRL/AIA の配布先として証明書に埋め込まれます【必須】")
	permitDNS := fs.String("permit-dns", "", "発行を許可するDNSドメイン(カンマ区切り, 例 home.arpa,lan)。空なら制限なし")
	permitIP := fs.String("permit-ip", "", "発行を許可するIP範囲(カンマ区切り, 例 192.168.0.0/16)。空なら制限なし")
	force := fs.Bool("force", false, "既存の中間CAを上書きする")
	fs.Parse(args)

	if *httpURL == "" {
		return errors.New("-http-url を指定してください(例 -http-url http://192.168.1.10:8080)")
	}
	base := strings.TrimRight(*httpURL, "/")
	if !strings.HasPrefix(base, "http://") {
		return errors.New("-http-url は http:// で始めてください(CRL は HTTP で配布するのが標準です)")
	}
	if _, err := os.Stat(filepath.Join(*out, "intermediate.key")); err == nil && !*force {
		return fmt.Errorf("%s には既に中間CAがあります(上書きは -force)", *out)
	}
	var ipNets []*net.IPNet
	for _, s := range splitList(*permitIP) {
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			return fmt.Errorf("-permit-ip が不正です: %s", s)
		}
		ipNets = append(ipNets, n)
	}
	dnsList := splitList(*permitDNS)

	root, rootKey, db, err := loadRoot(*dir)
	if err != nil {
		return err
	}
	key, err := pki.GenerateKey(*keyType)
	if err != nil {
		return err
	}
	serial, err := pki.NewSerial()
	if err != nil {
		return err
	}
	now := time.Now().Add(-5 * time.Minute).Truncate(time.Second)
	notAfter := now.AddDate(*years, 0, 0)
	if notAfter.After(root.NotAfter) {
		notAfter = root.NotAfter
	}
	subj := pkix.Name{CommonName: *cn, Organization: root.Subject.Organization}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               subj,
		NotBefore:             now,
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		CRLDistributionPoints: []string{base + "/crl/root.crl"},
		IssuingCertificateURL: []string{base + "/certs/root.crt"},
		PermittedDNSDomains:   dnsList,
		PermittedIPRanges:     ipNets,
	}
	if len(dnsList) > 0 || len(ipNets) > 0 {
		tmpl.PermittedDNSDomainsCritical = true
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, root, key.Public(), rootKey)
	if err != nil {
		return err
	}
	cert, _ := x509.ParseCertificate(der)
	keyPEM, err := pki.KeyPEM(key)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*out, 0o700); err != nil {
		return err
	}
	// 既存の中間CAは日付付きで退避しておく
	stamp := time.Now().Format("20060102-150405")
	for _, f := range []string{"intermediate.key", "intermediate.crt"} {
		p := filepath.Join(*out, f)
		if _, err := os.Stat(p); err == nil {
			if err := os.Rename(p, p+"."+stamp+".bak"); err != nil {
				return err
			}
		}
	}
	if err := pki.WriteFileAtomic(filepath.Join(*out, "intermediate.key"), keyPEM, 0o600); err != nil {
		return err
	}
	if err := pki.WriteFileAtomic(filepath.Join(*out, "intermediate.crt"), pki.CertPEM(der), 0o644); err != nil {
		return err
	}
	if err := pki.WriteFileAtomic(filepath.Join(*out, "root.crt"), pki.CertPEM(root.Raw), 0o644); err != nil {
		return err
	}
	rootCRL, err := os.ReadFile(filepath.Join(*dir, "root.crl"))
	if err != nil {
		return err
	}
	if err := pki.WriteFileAtomic(filepath.Join(*out, "root.crl"), rootCRL, 0o644); err != nil {
		return err
	}
	db.Issued = append(db.Issued, dbIssued{Serial: pki.SerialHex(serial), CN: *cn, NotBefore: cert.NotBefore, NotAfter: cert.NotAfter})
	if err := saveDB(*dir, db); err != nil {
		return err
	}
	fmt.Printf("中間CAを作成しました: %s\n  CN: %s\n  シリアル: %s\n  有効期限: %s\n", *out, cert.Subject.CommonName, pki.SerialHex(serial), cert.NotAfter.Format("2006-01-02"))
	if len(dnsList) > 0 || len(ipNets) > 0 {
		fmt.Printf("  名前制約: DNS=%v IP=%v\n", dnsList, *permitIP)
	}
	fmt.Println("ルートCAの媒体を取り外して安全な場所に保管してください。")
	return nil
}

func cmdCRL(args []string) error {
	fs := flag.NewFlagSet("crl", flag.ExitOnError)
	dir := fs.String("dir", "/root-ca", "ルートCAの保存先")
	out := fs.String("out", "/data/ca", "CRLのコピー先(CAサーバーのcaディレクトリ, 空ならコピーしない)")
	days := fs.Int("days", 365, "CRLの有効日数")
	fs.Parse(args)
	root, key, db, err := loadRoot(*dir)
	if err != nil {
		return err
	}
	return writeRootCRL(*dir, *out, root, key, db, *days)
}

func cmdRevoke(args []string) error {
	fs := flag.NewFlagSet("revoke", flag.ExitOnError)
	dir := fs.String("dir", "/root-ca", "ルートCAの保存先")
	out := fs.String("out", "/data/ca", "CRLのコピー先")
	serial := fs.String("serial", "", "失効させる中間CAのシリアル(16進)【必須】")
	reason := fs.Int("reason", 0, "失効理由 0=未指定 1=鍵の危殆化 4=置き換え 5=運用終了")
	days := fs.Int("days", 365, "CRLの有効日数")
	fs.Parse(args)
	s := strings.ToUpper(strings.ReplaceAll(*serial, ":", ""))
	if s == "" {
		return errors.New("-serial を指定してください(rootca show で確認できます)")
	}
	root, key, db, err := loadRoot(*dir)
	if err != nil {
		return err
	}
	found := false
	for _, i := range db.Issued {
		if i.Serial == s {
			found = true
		}
	}
	if !found {
		return fmt.Errorf("シリアル %s の中間CAは記録にありません", s)
	}
	for _, r := range db.Revoked {
		if r.Serial == s {
			return errors.New("既に失効済みです")
		}
	}
	db.Revoked = append(db.Revoked, dbRevoked{Serial: s, Time: time.Now(), Reason: *reason})
	return writeRootCRL(*dir, *out, root, key, db, *days)
}

func cmdShow(args []string) error {
	fs := flag.NewFlagSet("show", flag.ExitOnError)
	dir := fs.String("dir", "/root-ca", "ルートCAの保存先")
	fs.Parse(args)
	cert, err := pki.ReadCertFile(filepath.Join(*dir, "root.crt"))
	if err != nil {
		return err
	}
	db, err := loadDB(*dir)
	if err != nil {
		return err
	}
	fmt.Printf("ルートCA: %s\n  有効期限: %s\n  SHA-256: %s\n", cert.Subject.CommonName, cert.NotAfter.Format("2006-01-02"), pki.Fingerprint(cert))
	if b, err := os.ReadFile(filepath.Join(*dir, "root.crl")); err == nil {
		if crl, err := x509.ParseRevocationList(b); err == nil {
			fmt.Printf("  ルートCRL 次回更新期限: %s\n", crl.NextUpdate.Format("2006-01-02"))
		}
	}
	revoked := map[string]bool{}
	for _, r := range db.Revoked {
		revoked[r.Serial] = true
	}
	fmt.Println("発行済み中間CA:")
	for _, i := range db.Issued {
		st := "有効"
		if revoked[i.Serial] {
			st = "失効"
		} else if time.Now().After(i.NotAfter) {
			st = "期限切れ"
		}
		fmt.Printf("  [%s] %s  シリアル %s  〜%s\n", st, i.CN, i.Serial, i.NotAfter.Format("2006-01-02"))
	}
	return nil
}
