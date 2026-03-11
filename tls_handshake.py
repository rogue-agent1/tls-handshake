#!/usr/bin/env python3
"""TLS 1.3 handshake simulation — key exchange and encrypted channel.

One file. Zero deps. Does one thing well.

Simulates the TLS 1.3 handshake: ECDH key exchange, key derivation via
HKDF, and authenticated encryption. Educational — not production crypto.
"""
import hashlib, hmac, os, struct, sys

# Simplified ECDH using Diffie-Hellman over a large prime (not real ECC)
DH_PRIME = 0xFFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA237327FFFFFFFFFFFFFFFF
DH_GEN = 2

def dh_keypair():
    priv = int.from_bytes(os.urandom(32), 'big') % (DH_PRIME - 2) + 1
    pub = pow(DH_GEN, priv, DH_PRIME)
    return priv, pub

def dh_shared(priv, other_pub):
    return pow(other_pub, priv, DH_PRIME)

def hkdf_extract(salt, ikm):
    if isinstance(ikm, int):
        ikm = ikm.to_bytes(256, 'big').lstrip(b'\x00') or b'\x00'
    return hmac.new(salt or b'\x00' * 32, ikm, hashlib.sha256).digest()

def hkdf_expand(prk, info, length):
    blocks = []
    prev = b''
    i = 1
    while len(b''.join(blocks)) < length:
        prev = hmac.new(prk, prev + info + bytes([i]), hashlib.sha256).digest()
        blocks.append(prev)
        i += 1
    return b''.join(blocks)[:length]

def derive_keys(shared_secret):
    """Derive client/server traffic keys from shared secret."""
    early_secret = hkdf_extract(b'\x00' * 32, b'\x00' * 32)
    handshake_secret = hkdf_extract(early_secret, shared_secret)
    client_key = hkdf_expand(handshake_secret, b"tls13 c hs traffic", 32)
    server_key = hkdf_expand(handshake_secret, b"tls13 s hs traffic", 32)
    client_iv = hkdf_expand(handshake_secret, b"tls13 c hs iv", 12)
    server_iv = hkdf_expand(handshake_secret, b"tls13 s hs iv", 12)
    return {
        "client_key": client_key, "client_iv": client_iv,
        "server_key": server_key, "server_iv": server_iv,
    }

# Simple XOR cipher for demo (real TLS uses AES-GCM or ChaCha20-Poly1305)
def xor_encrypt(key, iv, plaintext):
    stream = hkdf_expand(key, iv, len(plaintext))
    return bytes(a ^ b for a, b in zip(plaintext, stream))

def xor_decrypt(key, iv, ciphertext):
    return xor_encrypt(key, iv, ciphertext)  # XOR is symmetric

class TLSClient:
    def __init__(self):
        self.priv, self.pub = dh_keypair()
        self.keys = None

    def client_hello(self):
        """Send ClientHello with key share."""
        self.client_random = os.urandom(32)
        return {
            "type": "ClientHello",
            "version": "TLS 1.3",
            "random": self.client_random.hex()[:16],
            "cipher_suites": ["TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"],
            "key_share": self.pub,
        }

    def process_server_hello(self, server_hello):
        shared = dh_shared(self.priv, server_hello["key_share"])
        shared_bytes = shared.to_bytes(256, 'big').lstrip(b'\x00')
        self.keys = derive_keys(shared_bytes)
        return self.keys

    def encrypt(self, plaintext):
        if isinstance(plaintext, str): plaintext = plaintext.encode()
        return xor_encrypt(self.keys["client_key"], self.keys["client_iv"], plaintext)

    def decrypt(self, ciphertext):
        return xor_decrypt(self.keys["server_key"], self.keys["server_iv"], ciphertext)

class TLSServer:
    def __init__(self):
        self.priv, self.pub = dh_keypair()
        self.keys = None

    def server_hello(self, client_hello):
        self.server_random = os.urandom(32)
        shared = dh_shared(self.priv, client_hello["key_share"])
        shared_bytes = shared.to_bytes(256, 'big').lstrip(b'\x00')
        self.keys = derive_keys(shared_bytes)
        return {
            "type": "ServerHello",
            "version": "TLS 1.3",
            "random": self.server_random.hex()[:16],
            "cipher_suite": "TLS_AES_256_GCM_SHA384",
            "key_share": self.pub,
        }

    def encrypt(self, plaintext):
        if isinstance(plaintext, str): plaintext = plaintext.encode()
        return xor_encrypt(self.keys["server_key"], self.keys["server_iv"], plaintext)

    def decrypt(self, ciphertext):
        return xor_decrypt(self.keys["client_key"], self.keys["client_iv"], ciphertext)

def main():
    print("=== TLS 1.3 Handshake Simulation ===\n")
    client = TLSClient()
    server = TLSServer()

    # 1-RTT handshake
    ch = client.client_hello()
    print(f"→ ClientHello: version={ch['version']}, random={ch['random']}...")

    sh = server.server_hello(ch)
    print(f"← ServerHello: cipher={sh['cipher_suite']}, random={sh['random']}...")

    client.process_server_hello(sh)
    print(f"\n✓ Key exchange complete (1-RTT)")
    print(f"  Client key: {client.keys['client_key'].hex()[:32]}...")
    print(f"  Server key: {client.keys['server_key'].hex()[:32]}...")

    # Verify keys match
    assert client.keys['client_key'] == server.keys['client_key']
    assert client.keys['server_key'] == server.keys['server_key']
    print("  ✓ Keys match on both sides")

    # Encrypted communication
    msg = b"GET / HTTP/1.1\r\nHost: example.com\r\n"
    ct = client.encrypt(msg)
    print(f"\n→ Client sends: {msg[:30]}... ({len(ct)} bytes encrypted)")
    pt = server.decrypt(ct)
    assert pt == msg
    print(f"  Server decrypts: {pt[:30]}... ✓")

    resp = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"
    ct2 = server.encrypt(resp)
    pt2 = client.decrypt(ct2)
    assert pt2 == resp
    print(f"← Server responds: {pt2[:30]}... ✓")

if __name__ == "__main__":
    main()
