#!/usr/bin/env python3
"""
Standalone CBC padding-oracle attack client.

Used both to verify the exploit locally (against a copy of server.py
running on localhost) and as the real solver against the live service.

Usage: python3 padding_oracle_client.py <host> <port>
"""

import socket
import sys


class OracleConnection:
    def __init__(self, host, port):
        self.sock = socket.create_connection((host, port), timeout=10)
        self.file = self.sock.makefile("rwb")

    def readline(self):
        return self.file.readline().decode().strip()

    def ask(self, blob):
        """Send IV||ciphertext (16 + 16 bytes) and return True if padding is VALID."""
        self.file.write((blob.hex() + "\n").encode())
        self.file.flush()
        return self.readline() == "VALID"


def decrypt_block(oracle, prev_block, target_block):
    """
    Recover one 16-byte plaintext block.

    `prev_block` is the real ciphertext block immediately before `target_block`
    (or the real IV, if `target_block` is the very first ciphertext block).
    We never touch `target_block` itself - we only forge a fake 16-byte
    "previous block" and ask the oracle whether PKCS#7 padding looks valid
    after AES-decrypting `target_block` with that forged predecessor.
    """
    intermediate = bytearray(16)   # AES_decrypt(key, target_block), byte by byte
    plaintext = bytearray(16)

    for pad_val in range(1, 17):
        pos = 16 - pad_val
        found_byte = None

        for guess in range(256):
            fake_prev = bytearray(16)
            fake_prev[pos] = guess
            for i in range(pos + 1, 16):
                fake_prev[i] = intermediate[i] ^ pad_val   # force trailing bytes to pad_val

            if not oracle.ask(bytes(fake_prev) + target_block):
                continue

            if pad_val == 1:
                # Could be a genuine 0x01 pad, or an accidental 0x02 0x02 pad.
                # Flip the byte before it; a genuine 0x01 hit stays valid either way.
                check = bytearray(fake_prev)
                check[pos - 1] ^= 0xFF
                if not oracle.ask(bytes(check) + target_block):
                    continue   # false positive - keep searching

            found_byte = guess
            break

        if found_byte is None:
            raise RuntimeError(f"padding oracle gave no valid byte at position {pos}")

        intermediate[pos] = found_byte ^ pad_val
        plaintext[pos] = intermediate[pos] ^ prev_block[pos]

    return bytes(plaintext)


def padding_oracle_attack(oracle, iv, ciphertext):
    blocks = [iv] + [ciphertext[i : i + 16] for i in range(0, len(ciphertext), 16)]
    plaintext = b""
    for i in range(1, len(blocks)):
        plaintext += decrypt_block(oracle, blocks[i - 1], blocks[i])
    pad_len = plaintext[-1]
    return plaintext[:-pad_len]


def main():
    host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 1338

    oracle = OracleConnection(host, port)
    print(oracle.readline())
    print(oracle.readline())
    blob = bytes.fromhex(oracle.readline())
    print(oracle.readline())

    iv, ciphertext = blob[:16], blob[16:]
    plaintext = padding_oracle_attack(oracle, iv, ciphertext)
    print("Decrypted:", plaintext.decode())


if __name__ == "__main__":
    main()
