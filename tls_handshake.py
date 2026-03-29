#!/usr/bin/env python3
"""TLS handshake — simplified protocol simulator."""
import hashlib, os, sys

class TLSClient:
    def __init__(self):
        self.client_random = os.urandom(16).hex()[:32]
        self.cipher_suites = ["TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305"]
        self.session_key = None
    def client_hello(self):
        return {"type": "ClientHello", "version": "TLS 1.3", "random": self.client_random,
                "cipher_suites": self.cipher_suites}
    def process_server_hello(self, msg):
        self.server_random = msg["random"]
        self.cipher = msg["cipher_suite"]
        self.session_key = hashlib.sha256(f"{self.client_random}{self.server_random}".encode()).hexdigest()[:32]
    def finished(self):
        verify = hashlib.sha256(f"client_finished:{self.session_key}".encode()).hexdigest()[:16]
        return {"type": "Finished", "verify_data": verify}

class TLSServer:
    def __init__(self, cert="server.example.com"):
        self.cert = cert; self.server_random = os.urandom(16).hex()[:32]
        self.session_key = None
    def server_hello(self, client_hello):
        cipher = client_hello["cipher_suites"][0]
        self.client_random = client_hello["random"]
        self.session_key = hashlib.sha256(f"{self.client_random}{self.server_random}".encode()).hexdigest()[:32]
        return {"type": "ServerHello", "version": "TLS 1.3", "random": self.server_random,
                "cipher_suite": cipher, "certificate": self.cert}

if __name__ == "__main__":
    client = TLSClient(); server = TLSServer()
    print("=== TLS 1.3 Handshake ===\n")
    ch = client.client_hello()
    print(f"1. Client -> Server: {ch['type']}")
    print(f"   Random: {ch['random'][:16]}...")
    print(f"   Ciphers: {ch['cipher_suites']}")
    sh = server.server_hello(ch)
    print(f"\n2. Server -> Client: {sh['type']}")
    print(f"   Random: {sh['random'][:16]}...")
    print(f"   Cipher: {sh['cipher_suite']}")
    print(f"   Cert: {sh['certificate']}")
    client.process_server_hello(sh)
    fin = client.finished()
    print(f"\n3. Client -> Server: {fin['type']}")
    print(f"   Verify: {fin['verify_data']}")
    print(f"\n=== Handshake Complete ===")
    print(f"Session key (client): {client.session_key[:16]}...")
    print(f"Session key (server): {server.session_key[:16]}...")
    print(f"Keys match: {client.session_key == server.session_key}")
