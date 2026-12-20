import hashlib, os
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

PIN = "????"   # 4-digit PIN - REDACTED
FLAG = b"ThunderCipher{REDACTED}"

key = hashlib.sha256(PIN.encode()).digest()[:16]   # AES-128 key derived from the PIN
iv = os.urandom(16)
padded = FLAG + bytes([16 - len(FLAG) % 16]) * (16 - len(FLAG) % 16)   # PKCS#7
enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
open("vault.bin", "wb").write(iv + enc.update(padded) + enc.finalize())
