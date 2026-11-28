package pki

import (
	"crypto/x509"
	"net"
	"testing"
)

func TestEncryptDecrypt(t *testing.T) {
	k, err := GenerateKey("ec384")
	if err != nil {
		t.Fatal(err)
	}
	b, err := EncryptKeyPEM(k, "passphrase-123")
	if err != nil {
		t.Fatal(err)
	}
	k2, err := DecryptKeyPEM(b, "passphrase-123")
	if err != nil || !SameKey(k2, k.Public()) {
		t.Fatalf("roundtrip failed: %v", err)
	}
	if _, err := DecryptKeyPEM(b, "wrong"); err == nil {
		t.Fatal("wrong passphrase accepted")
	}
}

func TestNameConstraints(t *testing.T) {
	_, n, _ := net.ParseCIDR("192.168.0.0/16")
	ca := &x509.Certificate{PermittedDNSDomains: []string{"home.arpa"}, PermittedIPRanges: []*net.IPNet{n}}
	ok := [][]string{{"home.arpa"}, {"nas.home.arpa"}, {"*.apps.home.arpa"}}
	for _, d := range ok {
		if err := CheckNameConstraints(ca, d, nil); err != nil {
			t.Errorf("%v: %v", d, err)
		}
	}
	for _, d := range []string{"evilhome.arpa", "example.com"} {
		if CheckNameConstraints(ca, []string{d}, nil) == nil {
			t.Errorf("%s should be rejected", d)
		}
	}
	if CheckNameConstraints(ca, nil, []net.IP{net.ParseIP("10.0.0.1")}) == nil {
		t.Error("10.0.0.1 should be rejected")
	}
}

func TestParseSANs(t *testing.T) {
	d, ip, err := ParseSANs("NAS.home.arpa.\n192.168.1.2, *.x.home.arpa nas.home.arpa")
	if err != nil || len(d) != 2 || len(ip) != 1 || d[0] != "nas.home.arpa" {
		t.Fatalf("%v %v %v", d, ip, err)
	}
	if _, _, err := ParseSANs("bad_name"); err == nil {
		t.Fatal("bad name accepted")
	}
}
