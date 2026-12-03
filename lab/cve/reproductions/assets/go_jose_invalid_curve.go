// CVE-2016-9121: go-jose (v1) ECDH-ES does not validate that the received ephemeral public
// key (epk) is on the curve. We encrypt a JWE to a P-256 recipient, tamper the epk in the
// protected header to an OFF-CURVE point, and call Decrypt.
//
// Three outcomes are distinguished (jose_rejected / stdlib_backstop / silent):
//   - jose_rejected: go-jose itself rejects the point ("not on declared curve") => PATCHED.
//   - stdlib_backstop: go-jose forwards the point and crypto/elliptic.ScalarMult panics =>
//       the jose layer is MISSING its check (vulnerable), but modern Go stdlib prevents a
//       silent wrong shared secret.
//   - silent: Decrypt returns without rejecting the invalid point => fully vulnerable.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"os"
	"strings"

	jose "gopkg.in/square/go-jose.v1"
)

func emit(m map[string]interface{}) {
	b, _ := json.Marshal(m)
	os.Stdout.Write(b)
	os.Exit(0)
}

func b64(x *big.Int) string { return base64.RawURLEncoding.EncodeToString(x.Bytes()) }

func main() {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	enc, err := jose.NewEncrypter(jose.ECDH_ES, jose.A256GCM, &priv.PublicKey)
	if err != nil {
		emit(map[string]interface{}{"error": "encrypter: " + err.Error()})
	}
	obj, err := enc.Encrypt([]byte("ecclab"))
	if err != nil {
		emit(map[string]interface{}{"error": "encrypt: " + err.Error()})
	}
	compact, _ := obj.CompactSerialize()
	parts := strings.Split(compact, ".")
	hdrRaw, _ := base64.RawURLEncoding.DecodeString(parts[0])
	var hdr map[string]interface{}
	json.Unmarshal(hdrRaw, &hdr)
	hdr["epk"] = map[string]interface{}{"kty": "EC", "crv": "P-256", "x": b64(big.NewInt(1)), "y": b64(big.NewInt(1))}
	newHdr, _ := json.Marshal(hdr)
	parts[0] = base64.RawURLEncoding.EncodeToString(newHdr)
	tampered := strings.Join(parts, ".")

	parsed, perr := jose.ParseEncrypted(tampered)
	if perr != nil {
		emit(map[string]interface{}{"invalid_point_rejected": true, "outcome": "jose_rejected", "stage": "parse", "detail": perr.Error()})
	}
	func() {
		defer func() {
			if r := recover(); r != nil {
				// go-jose forwarded the invalid point; the Go stdlib caught it.
				emit(map[string]interface{}{"invalid_point_rejected": false, "outcome": "stdlib_backstop", "detail": "panic: " + strings_r(r)})
			}
		}()
		_, derr := parsed.Decrypt(priv)
		if derr != nil {
			emit(map[string]interface{}{"invalid_point_rejected": true, "outcome": "jose_rejected", "stage": "decrypt", "detail": derr.Error()})
		}
		emit(map[string]interface{}{"invalid_point_rejected": false, "outcome": "silent", "detail": "decrypt returned without rejecting invalid epk"})
	}()
}

func strings_r(v interface{}) string {
	b, _ := json.Marshal(v)
	s := string(b)
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}
