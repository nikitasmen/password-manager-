#!/usr/bin/env python3
"""Writes tests/protocol_vectors_v2.json from docs/PROTOCOL.md alone, with the `cryptography` package and none of
the app's code, so the C++ and Kotlin clients are checked against an independent reading of the spec.

  nix-shell -p 'python3.withPackages(p: [p.cryptography])' --run 'python3 tests/make_vectors_v2.py'

The output is a fixed reference: rerunning this must reproduce it byte for byte (the nonce is fixed). Never edit
either to make a client pass; a mismatch means a client or this reading of the spec is wrong.
"""
import base64
import hashlib
import hmac
import json
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

PASSWORD = "correct horse battery staple"
VAULT_KEY = bytes(range(0x20, 0x40))
NONCE = bytes(range(0x64, 0x70))
SALT = bytes(range(16))
VAULT_ID = "00112233445566778899aabbccddeeff"
UPDATED = 1759075200000
ITER = 1000
CIPHERS = {"aes-256-gcm": AESGCM, "chacha20-poly1305": ChaCha20Poly1305}


def b64(b):
    return base64.b64encode(b).decode()


def seal(alg, key, plain, aad):  # §2: base64(nonce || ciphertext || tag)
    return b64(NONCE + CIPHERS[alg](key).encrypt(NONCE, plain, aad.encode()))


def entry_id(platform):  # §4: ASCII-only lowercasing
    lower = bytes(c + 32 if 65 <= c <= 90 else c for c in platform.encode())
    return hmac.new(VAULT_KEY, lower, hashlib.sha256).digest()[:16].hex()


def entry_aad(id_, updated, deleted):  # §2
    return f"pwvault/v2/entry/{id_}/{updated}/{1 if deleted else 0}"


MAC_KEY = hashlib.sha256(VAULT_KEY + b"pwvault/v2/meta-mac").digest()  # §3


def mac_message(m):
    fields = [m["vault_id"], m["v"], m["rev"], m["kdf"], m["iter"], m["salt"], m["alg"], m["key"],
              m.get("entry_alg", "")]
    return "pwvault/v2/meta\n" + "\n".join(str(f) for f in fields)


def signed(m):
    return dict(m, meta_mac=hmac.new(MAC_KEY, mac_message(m).encode(), hashlib.sha256).hexdigest())


def main():
    kek = hashlib.pbkdf2_hmac("sha256", PASSWORD.encode(), SALT, ITER, 32)
    gid = entry_id("GitHub")
    plain = json.dumps({"platform": "GitHub", "username": "nik", "password": "s3cret"},
                       separators=(",", ":"), ensure_ascii=False).encode()
    out = {
        "password": PASSWORD, "vault_key_hex": VAULT_KEY.hex(), "nonce_hex": NONCE.hex(), "updated": UPDATED,
        "mac_key_hex": MAC_KEY.hex(), "entry_id_github": gid,
        # A tombstone is always AES-256-GCM over the empty plaintext (§4)
        "tombstone": {"id": gid, "updated": UPDATED + 1, "deleted": True, "alg": "aes-256-gcm",
                      "data": seal("aes-256-gcm", VAULT_KEY, b"", entry_aad(gid, UPDATED + 1, True))},
    }
    for alg in CIPHERS:
        meta = {"v": 2, "vault_id": VAULT_ID, "rev": 1, "kdf": "pbkdf2-sha256", "iter": ITER, "salt": b64(SALT),
                "alg": alg, "key": seal(alg, kek, VAULT_KEY, "pwvault/v1/key")}
        out[alg] = {
            "kek_hex": kek.hex(),
            "meta": signed(meta),
            "meta_mac_message": mac_message(meta),
            # entry_alg set and a later rev: both are covered by the mac
            "meta_entry_alg": signed(dict(meta, rev=3, entry_alg="chacha20-poly1305")),
            "entry": {"id": gid, "updated": UPDATED, "deleted": False, "alg": alg,
                      "data": seal(alg, VAULT_KEY, plain, entry_aad(gid, UPDATED, False))},
        }
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "protocol_vectors_v2.json")
    with open(path, "w") as f:
        json.dump(out, f, indent=2)
        f.write("\n")
    print("wrote", path)


if __name__ == "__main__":
    main()
