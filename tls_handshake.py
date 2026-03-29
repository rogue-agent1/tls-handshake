#!/usr/bin/env python3
"""TLS 1.3 handshake simulation with key exchange and cipher negotiation."""
import sys, hashlib, os, hmac

class TLSRecord:
    def __init__(self, content_type, data):
        self.content_type = content_type; self.data = data

class TLSClient:
    def __init__(self):
        self.client_random = os.urandom(32)
        self.cipher_suites = ["TLS_AES_256_GCM_SHA384","TLS_AES_128_GCM_SHA256","TLS_CHACHA20_POLY1305_SHA256"]
        self.state = "INIT"; self.master_secret = None
    def client_hello(self):
        self.state = "HELLO_SENT"
        return {"type":"ClientHello","random":self.client_random.hex()[:16],
                "ciphers":self.cipher_suites,"extensions":["server_name","key_share","psk"]}
    def handle_server_hello(self, msg):
        self.server_random = bytes.fromhex(msg["random"])
        self.cipher = msg["cipher"]; self.state = "NEGOTIATED"
        self.master_secret = hashlib.sha256(self.client_random + self.server_random).digest()
        return self.master_secret.hex()[:16]

class TLSServer:
    def __init__(self):
        self.server_random = os.urandom(32)
        self.supported = ["TLS_AES_256_GCM_SHA384","TLS_AES_128_GCM_SHA256"]
        self.cert = {"subject":"example.com","issuer":"CA","serial":"ABC123"}
    def handle_client_hello(self, msg):
        for c in msg["ciphers"]:
            if c in self.supported:
                return {"type":"ServerHello","random":self.server_random.hex()[:16],
                        "cipher":c,"certificate":self.cert}
        return None

def main():
    client, server = TLSClient(), TLSServer()
    ch = client.client_hello()
    print(f"  ClientHello: ciphers={len(ch['ciphers'])}, random={ch['random']}")
    sh = server.handle_client_hello(ch)
    print(f"  ServerHello: cipher={sh['cipher']}, cert={sh['certificate']['subject']}")
    secret = client.handle_server_hello(sh)
    print(f"  Negotiated: {client.cipher}")
    print(f"  Master secret: {secret}...")
    print(f"  Handshake complete! State={client.state}")

if __name__ == "__main__": main()
