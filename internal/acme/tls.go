package acme

import "crypto/tls"

// http-01 の検証で HTTPS にリダイレクトされた場合は証明書を検証しない(RFC 8555 8.3)。
func insecureTLS() *tls.Config { return &tls.Config{InsecureSkipVerify: true} }
