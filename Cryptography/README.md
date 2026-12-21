# Cryptography

[← Back to Repository Home](../README.md)

Beginner-friendly CTF labs, Python solvers, and standalone writeups covering classical ciphers through real-world cryptographic attacks.

---

## Lab Index

| Lab | Title | Key Topics | Writeup | Solver |
| :-: | :--- | :--- | :--- | :--- |
| **1** | **Classical Ciphers** | Base64, layered encodings, Caesar, Vigenère, substitution | [Read Lab 1 →](./Lab1-Classical-Ciphers/README.md) | [solve_lab1.py](./solve_lab1.py) |
| **2** | **Symmetric Encryption** | Single-byte XOR, AES-ECB, repeating-key XOR, weak-PIN AES-CBC, nonce reuse | [Read Lab 2 →](./Lab2-Symmetric-Encryption/README.md) | [solve_lab2.py](./solve_lab2.py) |
| **3** | **Asymmetric Encryption** | RSA 101, small `e`, Fermat factoring, common modulus, Diffie-Hellman + AES | [Read Lab 3 →](./Lab3-Asymmetric-Encryption/README.md) | [solve_lab3.py](./solve_lab3.py) |
| **4** | **Hashing & Signatures** | Hash cracking, salted PINs, HMAC forgery, RSA signatures, ECDSA nonce reuse | [Read Lab 4 →](./Lab4-Hashing-and-Signatures/README.md) | [solve_lab4.py](./solve_lab4.py) |
| **5** | **PKI & Certificates** | X.509 inspection, CA chain of trust, encrypted PKCS#8 keys, shared RSA primes | [Read Lab 5 →](./Lab5-PKI-and-Certificates/README.md) | [solve_lab5.py](./solve_lab5.py) |
| **6** | **Crypto Attacks** | Håstad broadcast, Wiener's attack, time-seeded PRNG, CBC bit-flip, padding oracle | [Read Lab 6 →](./Lab6-Crypto-Attacks/README.md) | [solve_lab6.py](./solve_lab6.py) |
| **7** | **Final Challenge** | Stacked encodings, multi-prime RSA, LCG stream cipher, Vigenère + RSA + AES chain | [Read Lab 7 →](./Lab7-Final-Challenge/README.md) | [solve_lab7.py](./solve_lab7.py) |

---

## Additional Resources

- **[Tools, Glossary & Key Takeaways](./REFERENCE.md)** — Shared tool reference, term definitions, and root-cause summary across Labs 1–7.

---

## Setup & Running Solvers

```bash
pip install -r requirements.txt
```

Run any lab's solver from this `Cryptography/` directory:

```bash
python3 solve_lab1.py Lab1-Classical-Ciphers
python3 solve_lab2.py Lab2-Symmetric-Encryption
python3 solve_lab3.py Lab3-Asymmetric-Encryption
python3 solve_lab4.py Lab4-Hashing-and-Signatures
python3 solve_lab5.py Lab5-PKI-and-Certificates
python3 solve_lab6.py Lab6-Crypto-Attacks
python3 solve_lab7.py Lab7-Final-Challenge
```

> OpenSSL CLI (`openssl x509`, `openssl verify`, `openssl rsa`) is also used in **Lab 5**.

---

## Folder Layout

```text
Cryptography/
├── README.md                          <- main index (you are here)
├── REFERENCE.md                       <- tools, glossary & key takeaways
├── requirements.txt
├── Lab1-Classical-Ciphers/README.md   <- Lab 1 writeup + challenge files
├── Lab2-Symmetric-Encryption/README.md<- Lab 2 writeup + challenge files
├── Lab3-Asymmetric-Encryption/README.md<- Lab 3 writeup + challenge files
├── Lab4-Hashing-and-Signatures/README.md<- Lab 4 writeup + challenge files
├── Lab5-PKI-and-Certificates/README.md<- Lab 5 writeup + challenge files
├── Lab6-Crypto-Attacks/README.md      <- Lab 6 writeup + challenge files
├── Lab7-Final-Challenge/README.md     <- Lab 7 writeup + challenge files
└── solve_lab1.py ... solve_lab7.py
```

All flags follow the format `ThunderCipher{...}`.
