// CVE-2016-9121: go-jose (v1) ECDH-ES does not validate that the received ephemeral public
// key (epk) is on the curve. We encrypt a JWE to a P-256 recipient, then tamper the epk in
// the protected header to an OFF-CURVE point and call Decrypt. A vulnerable version proceeds
// with key agreement (invalid_point_rejected=false); a patched one rejects the invalid point.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"strings"

	jose "gopkg.in/square/go-jose.v1"
)

func emit(m map[string]interface{}, code int) {
	b, _ := json.Marshal(m)
	os.Stdout.Write(b)
	os.Exit(code)
}

func b64(x *big.Int) string {
	return base64.RawURLEncoding.EncodeToString(x.Bytes())
}

func main() {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		emit(map[string]interface{}{"error": err.Error()}, 3)
	}
	enc, err := jose.NewEncrypter(jose.ECDH_ES, jose.A256GCM, &priv.PublicKey)
	if err != nil {
		emit(map[string]interface{}{"error": "encrypter: " + err.Error()}, 3)
	}
	obj, err := enc.Encrypt([]byte("ecclab"))
	if err != nil {
		emit(map[string]interface{}{"error": "encrypt: " + err.Error()}, 3)
	}
	compact, err := obj.CompactSerialize()
	if err != nil {
		emit(map[string]interface{}{"error": "serialize: " + err.Error()}, 3)
	}
	parts := strings.Split(compact, ".")
	hdrRaw, _ := base64.RawURLEncoding.DecodeString(parts[0])
	var hdr map[string]interface{}
	json.Unmarshal(hdrRaw, &hdr)
	// Replace epk with an off-curve point (x=1,y=1 is not on P-256).
	hdr["epk"] = map[string]interface{}{
		"kty": "EC", "crv": "P-256",
		"x": b64(big.NewInt(1)), "y": b64(big.NewInt(1)),
	}
	newHdr, _ := json.Marshal(hdr)
	parts[0] = base64.RawURLEncoding.EncodeToString(newHdr)
	tampered := strings.Join(parts, ".")

	parsed, err := jose.ParseEncrypted(tampered)
	if err != nil {
		// parse rejected the invalid header -> treated as rejection
		emit(map[string]interface{}{"invalid_point_rejected": true, "stage": "parse", "detail": err.Error()}, 0)
	}
	_, err = parsed.Decrypt(priv)
	rejected := err != nil
	emit(map[string]interface{}{"invalid_point_rejected": rejected, "stage": "decrypt",
		"detail": fmt.Sprintf("%v", err)}, 0)
}
