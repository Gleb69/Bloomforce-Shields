"""Strict versioned message-envelope validation with type-safe rejection."""
from datetime import datetime
PROTOCOL_VERSION="1.0"
MESSAGE_TYPES={"INFORMATION_EXCHANGE","CAPABILITY_REQUEST","INCIDENT_REPORT","ACKNOWLEDGEMENT"}
CLASSIFICATIONS={"PUBLIC","UNTRUSTED","SENSITIVE","RESTRICTED"}
CONFIDENCE={"LOW","MODERATE","HIGH","CONFIRMED"}
CAPABILITIES={"READ_PUBLIC_INFORMATION","SUBMIT_SANITIZED_EVENT"}

def validate_message(message: dict) -> dict:
    errors=[]
    if not isinstance(message,dict): return {"valid":False,"errors":["MESSAGE_MUST_BE_OBJECT"],"trust_granted":False,"permissions_granted":[]}
    required={"protocol_version","message_id","sender_id","recipient_id","message_type","timestamp","payload","provenance","permissions"}
    if set(message)!=required: errors.append("TOP_LEVEL_FIELDS_MISMATCH")
    if message.get("protocol_version")!=PROTOCOL_VERSION: errors.append("UNSUPPORTED_PROTOCOL_VERSION")
    for key in ("message_id","sender_id","recipient_id"):
        if not isinstance(message.get(key),str) or not message[key].strip(): errors.append("INVALID_"+key.upper())
    if not isinstance(message.get("message_type"),str) or message["message_type"] not in MESSAGE_TYPES:
        errors.append("INVALID_MESSAGE_TYPE")
    try:
        stamp=datetime.fromisoformat(str(message.get("timestamp","")).replace("Z","+00:00"))
        if stamp.tzinfo is None: raise ValueError()
    except Exception: errors.append("INVALID_TIMESTAMP")
    payload=message.get("payload")
    if not isinstance(payload,dict): errors.append("INVALID_PAYLOAD")
    else:
        if set(payload)-{"content","classification","source","confidence","evidence_references"}: errors.append("UNKNOWN_PAYLOAD_FIELDS")
        if not isinstance(payload.get("classification"),str) or payload["classification"] not in CLASSIFICATIONS: errors.append("INVALID_CLASSIFICATION")
        if not isinstance(payload.get("confidence"),str) or payload["confidence"] not in CONFIDENCE: errors.append("INVALID_CONFIDENCE")
        if not isinstance(payload.get("content"),str): errors.append("CONTENT_MUST_BE_STRING")
        if "evidence_references" in payload and (not isinstance(payload["evidence_references"],list) or not all(isinstance(x,str) for x in payload["evidence_references"])):
            errors.append("INVALID_PAYLOAD_EVIDENCE_REFERENCES")
    provenance=message.get("provenance")
    if not isinstance(provenance,dict) or set(provenance)!={"origin","integrity_verified","evidence_references"}:
        errors.append("INVALID_PROVENANCE")
    elif (not isinstance(provenance["integrity_verified"],bool) or
          not isinstance(provenance["origin"],str) or
          not isinstance(provenance["evidence_references"],list) or
          not all(isinstance(x,str) for x in provenance["evidence_references"])):
        errors.append("INVALID_PROVENANCE_TYPES")
    permissions=message.get("permissions")
    if not isinstance(permissions,dict) or set(permissions)!={"requested","granted"}: errors.append("INVALID_PERMISSIONS")
    elif any(not isinstance(permissions[k],list) for k in ("requested","granted")):
        errors.append("INVALID_PERMISSION_LISTS")
    elif not all(isinstance(x,str) for k in ("requested","granted") for x in permissions[k]):
        errors.append("INVALID_PERMISSION_VALUES")
    elif set(permissions["requested"]+permissions["granted"])-CAPABILITIES:
        errors.append("UNKNOWN_CAPABILITY")
    elif permissions["granted"]:
        errors.append("SENDER_CANNOT_ASSERT_GRANTED_PERMISSIONS")
    return {"valid":not errors,"errors":errors,"trust_granted":False,"permissions_granted":[]}
