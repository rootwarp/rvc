#!/usr/bin/env python3
"""Re-encrypt the testbed keystores of rvc with one password.

rvc-signer reads one password for all of its keystores. The keystores of
02-keys.sh have one password each. The AES code is for these test keys only: the
standard library has no AES, and openssl takes a raw key only in its argv.
"""

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path


def derive(kdf: dict, password: str) -> bytes:
    params, salt = kdf["params"], bytes.fromhex(kdf["params"]["salt"])
    secret = password.encode()
    if kdf["function"] == "scrypt":
        n, r, p = params["n"], params["r"], params["p"]
        return hashlib.scrypt(
            secret, salt=salt, n=n, r=r, p=p, dklen=32, maxmem=256 * n * r * p
        )
    if kdf["function"] == "pbkdf2":
        return hashlib.pbkdf2_hmac("sha256", secret, salt, params["c"], 32)
    raise ValueError(f"unknown kdf {kdf['function']!r}")


def xtime(byte: int) -> int:
    return (byte << 1 ^ (0x11B if byte & 0x80 else 0)) & 0xFF


def make_sbox() -> bytes:
    box, p, q = bytearray(256), 1, 1
    box[0] = 0x63
    while True:
        p ^= xtime(p)  # p * 3, and q is its inverse
        q ^= q << 1
        q ^= q << 2
        q = (q ^ q << 4) & 0xFF
        q ^= 0x09 if q & 0x80 else 0
        rotations = q ^ q << 1 ^ q << 2 ^ q << 3 ^ q << 4
        box[p] = (rotations ^ rotations >> 8) & 0xFF ^ 0x63
        if p == 1:
            return bytes(box)


SBOX = make_sbox()


def xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def aes128(key: bytes, block: bytes) -> bytes:
    words, rcon = [key[i : i + 4] for i in range(0, 16, 4)], 1
    for i in range(4, 44):
        word = words[-1]
        if i % 4 == 0:
            word = bytes(SBOX[b] for b in word[1:] + word[:1])
            word, rcon = bytes([word[0] ^ rcon]) + word[1:], xtime(rcon)
        words.append(xor(words[i - 4], word))
    state = xor(block, b"".join(words[:4]))
    for i in range(4, 44, 4):
        state = bytes(SBOX[state[5 * j % 16]] for j in range(16))
        if i < 40:
            columns = [state[j : j + 4] for j in range(0, 16, 4)]
            state = bytes(
                c[j] ^ c[0] ^ c[1] ^ c[2] ^ c[3] ^ xtime(c[j] ^ c[(j + 1) % 4])
                for c in columns
                for j in range(4)
            )
        state = xor(state, b"".join(words[i : i + 4]))
    return state


def aes_ctr(key: bytes, iv: str, data: bytes) -> bytes:
    counter, out = int(iv, 16), b""
    for i in range(0, len(data), 16):
        block = ((counter + i // 16) % 2**128).to_bytes(16, "big")
        out += xor(data[i : i + 16], aes128(key, block))
    return out


def checksum(key: bytes, message: bytes) -> str:
    return hashlib.sha256(key[16:32] + message).hexdigest()


def reencrypt(keystore: dict, old: str, new: str) -> dict:
    crypto = keystore["crypto"]
    iv = crypto["cipher"]["params"]["iv"]
    message = bytes.fromhex(crypto["cipher"]["message"])
    old_key, new_key = derive(crypto["kdf"], old), derive(crypto["kdf"], new)
    if checksum(old_key, message) != crypto["checksum"]["message"]:
        raise ValueError(f"wrong password for {keystore['pubkey']}")
    message = aes_ctr(new_key[:16], iv, aes_ctr(old_key[:16], iv, message))
    crypto["cipher"]["message"] = message.hex()
    crypto["checksum"]["message"] = checksum(new_key, message)
    return keystore


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--keys-dir", required=True, type=Path)
    parser.add_argument("--password-file", required=True, type=Path)
    parser.add_argument("--out-dir", required=True, type=Path)
    args = parser.parse_args()
    new = args.password_file.read_text().strip()
    lines = (args.keys_dir / "passwords.txt").read_text().splitlines()
    for pubkey, old in (line.split("=", 1) for line in lines if line):
        name = f"keystore-{pubkey}.json"
        keystore = json.loads((args.keys_dir / name).read_text())
        out = json.dumps(reencrypt(keystore, old, new))
        fd = os.open(args.out_dir / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as file:
            file.write(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
