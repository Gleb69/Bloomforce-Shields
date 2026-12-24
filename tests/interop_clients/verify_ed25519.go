// Independent Go implementation of Bloomforce protocol conformance vectors.
package main
import (
  "crypto/ed25519"
  "encoding/base64"
  "encoding/json"
  "fmt"
  "os"
  "time"
)
type SignatureVector struct {
  PublicKeyB64 string `json:"public_key_b64"`
  Payload string `json:"signed_payload_utf8"`
  SignatureB64 string `json:"signature_b64"`
}
func readJSON(path string, target any) {
  data, err := os.ReadFile(path); if err != nil { panic(err) }
  if err = json.Unmarshal(data,target); err != nil { panic(err) }
}
func exactKeys(m map[string]any, expected ...string) bool {
  if len(m) != len(expected) { return false }
  for _, key := range expected { if _, ok := m[key]; !ok { return false } }
  return true
}
func stringsOnly(value any) bool {
  values, ok := value.([]any); if !ok { return false }
  for _, item := range values { if _, ok := item.(string); !ok { return false } }
  return true
}
func validEnvelope(m map[string]any) bool {
  if !exactKeys(m,"protocol_version","message_id","sender_id","recipient_id","message_type","timestamp","payload","provenance","permissions") { return false }
  if m["protocol_version"] != "1.0" { return false }
  kinds := map[string]bool{"INFORMATION_EXCHANGE":true,"CAPABILITY_REQUEST":true,"INCIDENT_REPORT":true,"ACKNOWLEDGEMENT":true}
  kind, ok := m["message_type"].(string); if !ok || !kinds[kind] { return false }
  for _, key := range []string{"message_id","sender_id","recipient_id"} {
    value, ok := m[key].(string); if !ok || value == "" { return false }
  }
  stamp, ok := m["timestamp"].(string); if !ok { return false }
  if _, err := time.Parse(time.RFC3339,stamp); err != nil { return false }
  payload, ok := m["payload"].(map[string]any); if !ok { return false }
  allowedPayload := map[string]bool{"content":true,"classification":true,"source":true,"confidence":true,"evidence_references":true}
  for key := range payload { if !allowedPayload[key] { return false } }
  if _, ok := payload["content"].(string); !ok { return false }
  classes := map[string]bool{"PUBLIC":true,"UNTRUSTED":true,"SENSITIVE":true,"RESTRICTED":true}
  class, ok := payload["classification"].(string); if !ok || !classes[class] { return false }
  confidences := map[string]bool{"LOW":true,"MODERATE":true,"HIGH":true,"CONFIRMED":true}
  confidence, ok := payload["confidence"].(string); if !ok || !confidences[confidence] { return false }
  if source, exists := payload["source"]; exists { if _, ok = source.(string); !ok { return false } }
  if refs, exists := payload["evidence_references"]; exists && !stringsOnly(refs) { return false }
  provenance, ok := m["provenance"].(map[string]any); if !ok || !exactKeys(provenance,"origin","integrity_verified","evidence_references") { return false }
  if _, ok = provenance["origin"].(string); !ok { return false }
  if _, ok = provenance["integrity_verified"].(bool); !ok { return false }
  if !stringsOnly(provenance["evidence_references"]) { return false }
  permissions, ok := m["permissions"].(map[string]any); if !ok || !exactKeys(permissions,"requested","granted") { return false }
  if !stringsOnly(permissions["requested"]) || !stringsOnly(permissions["granted"]) { return false }
  capabilities := map[string]bool{"READ_PUBLIC_INFORMATION":true,"SUBMIT_SANITIZED_EVENT":true}
  for _, list := range []any{permissions["requested"],permissions["granted"]} {
    for _, item := range list.([]any) { if !capabilities[item.(string)] { return false } }
  }
  return len(permissions["granted"].([]any)) == 0
}
func main() {
  var v SignatureVector
  readJSON("tests/interop_vectors/ed25519_identity_v1.json",&v)
  publicKey, err := base64.StdEncoding.DecodeString(v.PublicKeyB64); if err != nil { panic(err) }
  signature, err := base64.StdEncoding.DecodeString(v.SignatureB64); if err != nil { panic(err) }
  if len(publicKey) != ed25519.PublicKeySize || !ed25519.Verify(ed25519.PublicKey(publicKey),[]byte(v.Payload),signature) { panic("invalid Ed25519 vector") }
  var envelope map[string]any
  readJSON("tests/interop_vectors/message_envelope_v1.json",&envelope)
  if !validEnvelope(envelope) { panic("independent Go client rejected valid message envelope") }
  for _, mutate := range []func(map[string]any){
    func(m map[string]any) { m["protocol_version"] = "2.0" },
    func(m map[string]any) { m["unrecognized"] = true },
    func(m map[string]any) { m["permissions"].(map[string]any)["granted"] = []any{"ADMIN"} },
  } {
    data, _ := json.Marshal(envelope); var invalid map[string]any; _ = json.Unmarshal(data,&invalid)
    mutate(invalid); if validEnvelope(invalid) { panic("independent Go client accepted invalid message envelope") }
  }
  fmt.Println("Independent Go Ed25519 and message-envelope vectors: PASS")
}
