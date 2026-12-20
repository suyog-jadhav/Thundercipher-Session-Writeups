import random, time
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

FLAG = b"ThunderCipher{REDACTED}"

random.seed(int(time.time()))                      # seeded with the current time
key = random.getrandbits(128).to_bytes(16, "big")
iv = random.getrandbits(128).to_bytes(16, "big")
padded = FLAG + bytes([16 - len(FLAG) % 16]) * (16 - len(FLAG) % 16)
enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
print((enc.update(padded) + enc.finalize()).hex())
