#!/usr/bin/env python3
"""
Lab 5 - PKI and Certificates : complete solver
================================================

Usage:
    python3 solve_lab5.py [path/to/Lab5-PKI-and-Certificates]

Needs:
    pip install cryptography
And the 'openssl' command-line tool on your PATH (used for Question 2).
"""

import re
import subprocess
import sys
from math import gcd
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.serialization import load_pem_private_key


# --------------------------------------------------------------------------
# Question 1 - The flag is split across three different parts of one cert:
#              the subject/issuer name, a Subject Alternative Name URI, and
#              a custom (vendor-specific) X.509 extension.
# --------------------------------------------------------------------------

def solve_q1(folder):
    pem_path = folder / "question-1" / "server.pem"

    # openssl's -text output shows every field, including custom OIDs
    text = subprocess.run(
        ["openssl", "x509", "-in", str(pem_path), "-text", "-noout"],
        capture_output=True, text=True, check=True,
    ).stdout

    part1 = re.search(r"part1=(\S+)", text).group(1)      # in the Subject/Issuer CN or OU
    part2 = re.search(r"part2:(\S+?)(?:$|\s)", text).group(1).rstrip(",")  # SAN URI
    part3 = re.search(r"part3=(\S+)", text).group(1)      # custom extension OID

    return part1 + part2 + part3


# --------------------------------------------------------------------------
# Question 2 - Only one of six "server" certificates is genuinely signed by
#              the root CA; the rest have a forged/corrupted signature.
# --------------------------------------------------------------------------

def solve_q2(folder):
    ca_path = folder / "question-2" / "root_ca.pem"
    certs_dir = folder / "question-2" / "certs"

    for cert_path in sorted(certs_dir.glob("server_*.pem")):
        result = subprocess.run(
            ["openssl", "verify", "-CAfile", str(ca_path), str(cert_path)],
            capture_output=True, text=True,
        )
        if result.returncode == 0 and "OK" in result.stdout:
            cn = subprocess.run(
                ["openssl", "x509", "-in", str(cert_path), "-noout", "-subject"],
                capture_output=True, text=True, check=True,
            ).stdout
            common_name = re.search(r"CN\s*=\s*([^,]+)", cn).group(1).strip()
            return cert_path.name, common_name
    raise ValueError("no certificate verified against the root CA")


# --------------------------------------------------------------------------
# Question 3 - The private key is PKCS#8-encrypted with a weak passphrase.
#              Crack it with a wordlist, then RSA-OAEP decrypt the flag.
# --------------------------------------------------------------------------

COMMON_PASSWORDS = """
password 123456 letmein admin secret thunder vault ThunderCipher thundercipher
dragon sunshine princess qwerty football baseball monkey master shadow trustno1
changeme vault123 secretkey privatekey rsa openssl pki certificate x509 root toor
guest test demo lab5 flag s3cr3t p4ssw0rd iloveyou 111111 123123 abc123 qazwsx
1qaz2wsx welcome login passw0rd P@ssw0rd Password1 letmein123 whatever freedom
starwars superman batman ninja access flower hunter buster soccer harley hockey
jennifer jordan michael charlie thomas daniel andrew joshua matthew nicole
chelsea amanda ashley summer love biteme yankees 123456789 12345678 1234567890
dallas austin taylor mustang pepper zxcvbn aaaaaa ginger joseph diamond captain
hammer sniper phoenix liverpool florida rockyou adobe123 photoshop sharon smokey
""".split()


def crack_private_key_password(pem_bytes, wordlist=COMMON_PASSWORDS):
    for word in wordlist:
        try:
            key = load_pem_private_key(pem_bytes, password=word.encode())
            return key, word
        except Exception:
            continue
    return None, None


def solve_q3(folder):
    pem_bytes = (folder / "question-3" / "private_key.pem").read_bytes()
    private_key, password = crack_private_key_password(pem_bytes)
    if private_key is None:
        raise ValueError("password not found in the built-in wordlist")

    ciphertext = (folder / "question-3" / "flag.enc").read_bytes()
    plaintext = private_key.decrypt(
        ciphertext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return password, plaintext.decode()


# --------------------------------------------------------------------------
# Question 4 - Shared-prime RSA: two certificates (alpha, gamma) were
#              generated with the SAME prime factor by accident. gcd() of
#              their moduli instantly reveals that shared prime.
# --------------------------------------------------------------------------

def get_modulus(pem_path):
    cert = x509.load_pem_x509_certificate(pem_path.read_bytes(), default_backend())
    return cert.public_key().public_numbers().n


def find_shared_prime_pair(moduli):
    names = list(moduli)
    for i in range(len(names)):
        for j in range(i + 1, len(names)):
            shared = gcd(moduli[names[i]], moduli[names[j]])
            if shared > 1:
                return names[i], names[j], shared
    return None


def solve_q4(folder):
    q4 = folder / "question-4"
    moduli = {name: get_modulus(q4 / f"{name}.pem") for name in ("alpha", "beta", "gamma")}

    pair = find_shared_prime_pair(moduli)
    if pair is None:
        raise ValueError("no two certificates share a prime factor")
    name_a, name_b, p = pair

    # we specifically need gamma's private key
    other = name_a if name_b == "gamma" else name_b
    n_gamma = moduli["gamma"]
    q_gamma = n_gamma // p
    assert p * q_gamma == n_gamma

    e = 65537
    phi = (p - 1) * (q_gamma - 1)
    d = pow(e, -1, phi)

    params = {}
    for line in (q4 / "message_for_gamma.txt").read_text().splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            params[k.strip()] = v.strip()
    c = int(params["c"])

    m = pow(c, d, n_gamma)
    plaintext = m.to_bytes((m.bit_length() + 7) // 8, "big").decode()
    return other, plaintext


# --------------------------------------------------------------------------

def main():
    folder = Path(sys.argv[1] if len(sys.argv) > 1 else "Lab5-PKI-and-Certificates")

    print("Q1  Flag split across the certificate ->", solve_q1(folder))

    cert_name, cn = solve_q2(folder)
    print(f"Q2  Only {cert_name} verifies against root_ca.pem -> CN = {cn}")

    password, flag = solve_q3(folder)
    print(f"Q3  Private key password = {password!r:12} -> {flag}")

    other_cert, flag = solve_q4(folder)
    print(f"Q4  gamma shares a prime with {other_cert} -> {flag}")


if __name__ == "__main__":
    main()
