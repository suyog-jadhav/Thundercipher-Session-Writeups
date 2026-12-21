M = 2**31 - 1          # public
a = ?                  # secret
c = ?                  # secret
seed = ?               # secret


def keystream():
    s = seed
    while True:
        s = (a * s + c) % M
        yield s.to_bytes(4, "big")       # each state gives 4 keystream bytes


def encrypt(plaintext: bytes) -> bytes:
    out, ks = b"", keystream()
    for i in range(0, len(plaintext), 4):
        block = plaintext[i:i + 4]
        out += bytes(p ^ k for p, k in zip(block, next(ks)))
    return out
