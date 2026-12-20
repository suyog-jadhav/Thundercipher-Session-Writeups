#!/usr/bin/env python3
"""ThunderCipher - Oracle of Delphi (CBC padding oracle service).
Run:  FLAG='ThunderCipher{...}' python3 server.py [port]      (default port 1338)
Connect: nc <host> <port>
"""
import os
import socketserver
import sys

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

FLAG = os.environ.get("FLAG", "ThunderCipher{this_is_a_fake_flag}")
KEY = os.urandom(16)


def pad(b):
    k = 16 - len(b) % 16
    return b + bytes([k]) * k


def padding_ok(b):
    k = b[-1]
    return 1 <= k <= 16 and b[-k:] == bytes([k]) * k


class Handler(socketserver.StreamRequestHandler):
    timeout = 600

    def say(self, msg):
        self.wfile.write((msg + "\n").encode())

    def handle(self):
        iv = os.urandom(16)
        enc = Cipher(algorithms.AES(KEY), modes.CBC(iv)).encryptor()
        secret = iv + enc.update(pad(("The oracle whispers: " + FLAG).encode())) + enc.finalize()
        self.say("=== The Oracle of Delphi ===")
        self.say("Encrypted prophecy (hex, IV || AES-128-CBC ciphertext):")
        self.say(secret.hex())
        self.say("Send any IV||ciphertext (hex), one per line. I will only tell you VALID or INVALID padding.")
        for _ in range(200000):
            line = self.rfile.readline()
            if not line:
                return
            try:
                data = bytes.fromhex(line.strip().decode())
                if len(data) < 32 or len(data) % 16:
                    self.say("ERROR length must be a multiple of 16 and >= 32 bytes")
                    continue
                dec = Cipher(algorithms.AES(KEY), modes.CBC(data[:16])).decryptor()
                pt = dec.update(data[16:]) + dec.finalize()
                self.say("VALID" if padding_ok(pt) else "INVALID")
            except Exception:
                self.say("ERROR bad hex")


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 1338
    socketserver.ThreadingTCPServer.allow_reuse_address = True
    with socketserver.ThreadingTCPServer(("0.0.0.0", port), Handler) as srv:
        print(f"listening on {port}")
        srv.serve_forever()
