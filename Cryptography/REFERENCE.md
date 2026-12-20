# Cryptography — Tools, Glossary & Key Takeaways

[← Back to Cryptography Index](./README.md)

Shared reference guide covering the tools, terminology, and root-cause takeaways across **Labs 1–6**.

---

## Tools That Solve These Labs

| Tool | What it does | Helps with |
| :--- | :--- | :--- |
| [**CyberChef**](https://gchq.github.io/CyberChef/) | No-code browser toolkit: Base64/hex/binary conversion, Caesar/Vigenère/substitution, XOR brute-force, AES, HMAC | Lab 1, Lab 2, Lab 6 |
| [**dcode.fr**](https://www.dcode.fr/) | Online solvers for almost every classical cipher with automatic key detection | Lab 1 (1.3–1.5) |
| [**quipqiup**](https://quipqiup.com/) | Dedicated automatic substitution-cipher solver | Lab 1 (1.5) |
| **hashcat** / **John the Ripper** | GPU-accelerated password/hash and encrypted PEM/PKCS#8 cracking | Lab 4 (4.1–4.3), Lab 5 (5.3) |
| [**CrackStation**](https://crackstation.net/) | Free online lookup against precomputed hash databases | Lab 4 (4.1) |
| **OpenSSL** | `openssl x509`, `openssl verify`, `openssl rsa`, `openssl enc`, `openssl dgst` | Lab 2, Lab 4, Lab 5 |
| [**RsaCtfTool**](https://github.com/RsaCtfTool/RsaCtfTool) | Automates shared-prime detection, Wiener's attack, Håstad's broadcast attack, and more | Lab 3, Lab 5 (5.4), Lab 6 (6.1–6.2) |
| [**SageMath**](https://www.sagemath.org/) | Built-in elliptic-curve arithmetic, `continued_fraction()`, `crt()`, and number theory | Lab 4 (4.5), Lab 6 (6.1–6.2) |
| **pwntools** | Simplifies talking to live TCP services (`remote()`, byte packing helpers) | Lab 6 (6.4–6.5) |
| [**PadBuster**](https://github.com/AonCyberLabs/PadBuster) | Dedicated CBC padding-oracle exploitation tool | Lab 6 (6.5) |
| **Python `cryptography`** | AES, RSA/ECDSA primitives, and X.509 parsing used throughout the solvers | Labs 2–6 |

---

## Glossary

| Term | Meaning |
| :--- | :--- |
| **Encoding** | A reversible, keyless representation of data (Base64, hex) — not security |
| **Encryption** | Transforming data with a *secret key* so it can't be read without that key |
| **Crib** | A known or guessed fragment of plaintext, used to recover a key or keystream |
| **Keystream** | The pseudo-random byte sequence XORed with plaintext in a stream cipher |
| **Nonce / IV** | A number used once per encryption to ensure identical plaintexts don't yield identical ciphertexts |
| **ECB mode** | Encrypts each block independently — leaks repeated-block patterns |
| **CBC mode** | Chains each block's encryption to the previous ciphertext block |
| **PKCS#7 padding** | Fills the last block to a full block size; also doubles as a decryption-validity check |
| **Salt** | Random public data mixed into a password before hashing to defeat precomputed lookup tables |
| **HMAC** | A keyed hash construction resistant to length-extension attacks — strong only if the key is strong |
| **Digital signature** | Cryptographic proof that a message came from a specific private key and is unaltered |
| **Nonce reuse (ECDSA)** | Signing two different messages with the same `k` — leaks the private key via simple algebra |
| **X.509** | Standard format for public-key certificates |
| **Certificate Authority (CA)** | An entity whose signature on a certificate is meant to be trusted |
| **Subject Alternative Name (SAN)** | Certificate field listing extra names (DNS, URI, etc.) the cert is valid for |
| **PKCS#8** | Standard format for storing private keys, optionally passphrase-encrypted |
| **OAEP** | A secure, randomized padding scheme for RSA encryption |
| **Shared prime (RSA)** | Two different RSA keys that accidentally share the same prime factor |
| **Håstad's broadcast attack** | Recovering a message sent with small `e`, no padding, to multiple recipients |
| **Wiener's attack** | Recovering a small RSA private exponent `d` via continued fractions |
| **Mersenne Twister** | Python's default `random` PRNG — fast, but not cryptographically secure |
| **CBC bit-flipping** | Modifying ciphertext/IV bits to predictably alter decrypted plaintext bits |
| **Padding oracle** | A system that leaks whether decrypted padding was valid, enabling full plaintext recovery |
| **Authenticated encryption** | Encryption that also detects tampering (e.g. AES-GCM), unlike plain AES-CBC |

---

## Key Takeaways Across All 6 Labs

| Root Cause | Where It Showed Up |
| :--- | :--- |
| Mistaking encoding for encryption | Lab 1 (1.1, 1.2) |
| Key space small enough to brute force | Lab 1 (1.3), Lab 2 (2.1), Lab 4 (4.3) |
| Secret derived from low-entropy input (PIN, weak password) | Lab 2 (2.4), Lab 4 (4.1, 4.2), Lab 5 (5.3) |
| Reusing a key, nonce, or keystream | Lab 2 (2.5), Lab 4 (4.5) |
| Cipher or mode preserving exploitable structure | Lab 1 (1.5), Lab 2 (2.2) |
| Trusting data or names without verifying signatures | Lab 4 (4.4), Lab 5 (5.2) |
| Weak randomness when generating keys or secrets | Lab 5 (5.4), Lab 6 (6.3) |
| Textbook RSA (no padding, small `e`, or tiny `d`) | Lab 3, Lab 6 (6.1, 6.2) |
| Encryption without an integrity check | Lab 6 (6.4) |
| Leaking even one bit about decryption padding validity | Lab 6 (6.5) |

> **Bottom line:** The math of modern cryptography is extraordinarily strong. Nearly every real break comes from how people implement, configure, or operate it.

---

[← Back to Cryptography Index](./README.md)

