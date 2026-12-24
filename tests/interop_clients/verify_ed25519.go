// Independent Go implementation of the Bloomforce Ed25519 wire vector.
package main
import (
  "crypto/ed25519"
  "encoding/base64"
  "encoding/json"
  "fmt"
  "os"
)
type Vector struct {
  PublicKeyB64 string `json:"public_key_b64"`
  Payload string `json:"signed_payload_utf8"`
  SignatureB64 string `json:"signature_b64"`
}
func main() {
  data, err := os.ReadFile("tests/interop_vectors/ed25519_identity_v1.json")
  if err != nil { panic(err) }
  var v Vector
  if err = json.Unmarshal(data, &v); err != nil { panic(err) }
  publicKey, err := base64.StdEncoding.DecodeString(v.PublicKeyB64)
  if err != nil { panic(err) }
  signature, err := base64.StdEncoding.DecodeString(v.SignatureB64)
  if err != nil { panic(err) }
  if len(publicKey) != ed25519.PublicKeySize || !ed25519.Verify(ed25519.PublicKey(publicKey), []byte(v.Payload), signature) {
    panic("independent Go client rejected conformance vector")
  }
  fmt.Println("Independent Go Ed25519 interoperability vector: PASS")
}
