#!/usr/bin/env python3
"""ThunderCipher - Flip the Script (CBC bit-flipping service).
Run:  FLAG='ThunderCipher{...}' python3 server.py [port]      (default port 1337)
Connect: nc <host> <port>
"""
import os
import socketserver
import sys

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

FLAG = os.environ.get("FLAG", "ThunderCipher{this_is_a_fake_flag}")
KEY = os.urandom(16)
PROFILE = b"role=guest;uid=1003;team=thunder"


def pad(b):
    k = 16 - len(b) % 16
    return b + bytes([k]) * k


def unpad(b):
    k = b[-1]
    if not 1 <= k <= 16 or b[-k:] != bytes([k]) * k:
        raise ValueError("bad padding")
    return b[:-k]


def encrypt(pt):
    iv = os.urandom(16)
    enc = Cipher(algorithms.AES(KEY), modes.CBC(iv)).encryptor()
    return iv + enc.update(pad(pt)) + enc.finalize()


def decrypt(token):
    iv, ct = token[:16], token[16:]
    dec = Cipher(algorithms.AES(KEY), modes.CBC(iv)).decryptor()
    return unpad(dec.update(ct) + dec.finalize())


class Handler(socketserver.StreamRequestHandler):
    timeout = 300

    def say(self, msg):
        self.wfile.write((msg + "\n").encode())

    def handle(self):
        self.say("=== ThunderCipher Vault :: session gateway ===")
        self.say("Your session token (hex, IV || AES-128-CBC ciphertext):")
        self.say(encrypt(PROFILE).hex())
        self.say("Only role=admin may open the vault. Send a token (hex) per line.")
        for _ in range(1000):
            line = self.rfile.readline()
            if not line:
                return
            try:
                pt = decrypt(bytes.fromhex(line.strip().decode()))
                fields = dict(f.split(b"=", 1) for f in pt.split(b";") if b"=" in f)
                role = fields.get(b"role", b"?").decode(errors="replace")
                if role == "admin":
                    self.say("Welcome, admin. " + FLAG)
                    return
                self.say(f"Access denied for role={role}")
            except Exception:
                self.say("Invalid token")


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 1337
    socketserver.ThreadingTCPServer.allow_reuse_address = True
    with socketserver.ThreadingTCPServer(("0.0.0.0", port), Handler) as srv:
        print(f"listening on {port}")
        srv.serve_forever()
