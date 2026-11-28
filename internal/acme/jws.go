package acme

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	_ "crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func b64d(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

func randToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b64(b)
}

type jwkJSON struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
	N   string `json:"n"`
	E   string `json:"e"`
}

// parseJWK は JWK を公開鍵に変換し、RFC 7638 のサムプリントを返します。
func parseJWK(raw []byte) (crypto.PublicKey, string, error) {
	var j jwkJSON
	if err := json.Unmarshal(raw, &j); err != nil {
		return nil, "", err
	}
	var pub crypto.PublicKey
	var canon string
	switch j.Kty {
	case "EC":
		var curve elliptic.Curve
		switch j.Crv {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		case "P-521":
			curve = elliptic.P521()
		default:
			return nil, "", fmt.Errorf("未対応の曲線 %q", j.Crv)
		}
		x, err1 := b64d(j.X)
		y, err2 := b64d(j.Y)
		size := (curve.Params().BitSize + 7) / 8
		if err1 != nil || err2 != nil || len(x) != size || len(y) != size {
			return nil, "", errors.New("EC 鍵の座標が不正です")
		}
		k := &ecdsa.PublicKey{Curve: curve, X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
		if !curve.IsOnCurve(k.X, k.Y) {
			return nil, "", errors.New("EC 鍵が曲線上にありません")
		}
		pub = k
		canon = fmt.Sprintf(`{"crv":"%s","kty":"EC","x":"%s","y":"%s"}`, j.Crv, j.X, j.Y)
	case "RSA":
		n, err1 := b64d(j.N)
		e, err2 := b64d(j.E)
		if err1 != nil || err2 != nil || len(e) == 0 || len(e) > 4 {
			return nil, "", errors.New("RSA 鍵が不正です")
		}
		k := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		if k.N.BitLen() < 2048 || k.E < 3 {
			return nil, "", errors.New("RSA 鍵は 2048bit 以上が必要です")
		}
		pub = k
		canon = fmt.Sprintf(`{"e":"%s","kty":"RSA","n":"%s"}`, j.E, j.N)
	case "OKP":
		x, err := b64d(j.X)
		if j.Crv != "Ed25519" || err != nil || len(x) != ed25519.PublicKeySize {
			return nil, "", errors.New("OKP 鍵は Ed25519 のみ対応です")
		}
		pub = ed25519.PublicKey(x)
		canon = fmt.Sprintf(`{"crv":"Ed25519","kty":"OKP","x":"%s"}`, j.X)
	default:
		return nil, "", fmt.Errorf("未対応の鍵種別 %q", j.Kty)
	}
	sum := sha256.Sum256([]byte(canon))
	return pub, b64(sum[:]), nil
}

func hashFor(alg string) crypto.Hash {
	switch alg[len(alg)-3:] {
	case "384":
		return crypto.SHA384
	case "512":
		return crypto.SHA512
	}
	return crypto.SHA256
}

// verifyJWS は JWS の署名を検証します。
func verifyJWS(alg string, pub crypto.PublicKey, input, sig []byte) error {
	switch alg {
	case "RS256", "RS384", "RS512", "PS256", "PS384", "PS512":
		k, ok := pub.(*rsa.PublicKey)
		if !ok {
			return errors.New("alg と鍵種別が一致しません")
		}
		h := hashFor(alg)
		d := h.New()
		d.Write(input)
		if alg[0] == 'P' {
			return rsa.VerifyPSS(k, h, d.Sum(nil), sig, nil)
		}
		return rsa.VerifyPKCS1v15(k, h, d.Sum(nil), sig)
	case "ES256", "ES384", "ES512":
		k, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return errors.New("alg と鍵種別が一致しません")
		}
		want := map[string]elliptic.Curve{"ES256": elliptic.P256(), "ES384": elliptic.P384(), "ES512": elliptic.P521()}[alg]
		if k.Curve != want {
			return errors.New("alg と曲線が一致しません")
		}
		size := (k.Curve.Params().BitSize + 7) / 8
		if len(sig) != 2*size {
			return errors.New("署名長が不正です")
		}
		h := hashFor(alg).New()
		h.Write(input)
		r := new(big.Int).SetBytes(sig[:size])
		s := new(big.Int).SetBytes(sig[size:])
		if !ecdsa.Verify(k, h.Sum(nil), r, s) {
			return errors.New("署名が一致しません")
		}
		return nil
	case "EdDSA":
		k, ok := pub.(ed25519.PublicKey)
		if !ok {
			return errors.New("alg と鍵種別が一致しません")
		}
		if !ed25519.Verify(k, input, sig) {
			return errors.New("署名が一致しません")
		}
		return nil
	}
	return fmt.Errorf("未対応の署名アルゴリズム %q", alg)
}
