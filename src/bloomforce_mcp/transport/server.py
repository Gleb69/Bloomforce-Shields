"""Minimal mTLS HTTP adapter for signed Bloomforce messages.

Requires a TLS server context configured with CERT_REQUIRED and a trusted client CA.
The request signature is additionally checked against the independently enrolled key.
"""
from __future__ import annotations
import json, ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable
from .signing import verify_request
from ..storage.sqlite import SQLiteStore

def _unique_json_object(pairs):
    result = {}
    for key,value in pairs:
        if key in result:
            raise ValueError("DUPLICATE_JSON_KEY")
        result[key] = value
    return result

class BloomforceHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    def __init__(self, address, tls_context: ssl.SSLContext, store: SQLiteStore,
                 message_handler: Callable[[dict], dict], *, max_body_bytes: int = 1_048_576):
        if tls_context.protocol not in (ssl.PROTOCOL_TLS_SERVER, ssl.PROTOCOL_TLS):
            raise ValueError("server TLS context required")
        if tls_context.verify_mode != ssl.CERT_REQUIRED:
            raise ValueError("mutual TLS is required; configure CERT_REQUIRED and a client CA")
        if not isinstance(max_body_bytes,int) or max_body_bytes < 1:
            raise ValueError("max_body_bytes must be positive")
        self.store,self.message_handler,self.max_body_bytes = store,message_handler,max_body_bytes
        super().__init__(address,self._handler())
        self.socket = tls_context.wrap_socket(self.socket,server_side=True)

    def _handler(self):
        server = self
        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                self.connection.settimeout(10)
                if self.path != "/v1/messages":
                    self.send_error(404); return
                if self.headers.get("Content-Type","").split(";",1)[0].strip().lower() != "application/json":
                    self.send_error(415); return
                try:
                    length = int(self.headers.get("Content-Length","-1"))
                    if length < 0 or length > server.max_body_bytes:
                        self.send_error(413); return
                    body = self.rfile.read(length)
                    if len(body) != length:
                        raise ValueError("INCOMPLETE_REQUEST_BODY")
                    identity = verify_request(dict(self.headers.items()),method="POST",path=self.path,
                                              body=body,store=server.store)
                    message = json.loads(body,object_pairs_hook=_unique_json_object)
                    if not isinstance(message,dict):
                        raise ValueError("JSON_OBJECT_REQUIRED")
                    if message.get("sender_id") != identity["agent_id"]:
                        raise PermissionError("SENDER_IDENTITY_MISMATCH")
                    response = server.message_handler(message)
                    encoded = json.dumps(response,sort_keys=True,separators=(",",":")).encode()
                    if len(encoded) > server.max_body_bytes:
                        raise ValueError("RESPONSE_TOO_LARGE")
                    self.send_response(200); self.send_header("Content-Type","application/json")
                    self.send_header("Content-Length",str(len(encoded))); self.end_headers(); self.wfile.write(encoded)
                except (ValueError,PermissionError,json.JSONDecodeError) as exc:
                    body = json.dumps({"accepted":False,"reason":str(exc)}).encode()
                    self.send_response(400); self.send_header("Content-Type","application/json")
                    self.send_header("Content-Length",str(len(body))); self.end_headers(); self.wfile.write(body)
            def log_message(self, fmt, *args):
                return
        return Handler

    def serve_tls(self):
        self.serve_forever()
