"""Check the pinned cross-implementation digest against the C reference alone.

interop/check.py in its default mode compares the C reference with the Rust
shared library on one machine, which needs both toolchains. This script runs the
other half on a host that has only a C compiler and OpenSSL: it compiles the
pinned NIST submission, runs the same 122 cases through the reference and checks
that its responses hash to the digest `check.py --pinned` holds the Rust library
to. Together the two runs are the default mode split across two hosts, and the
pinned digest stops being a value that has to be trusted.

    python3 reference_only.py [--archive /path/to/UOV-R3.zip]
"""

import argparse
import ctypes as c
import hashlib
import json
from pathlib import Path
import tempfile
import urllib.request

import check


def reference_responses(ref):
    buffer, size = c.c_char_p, c.c_size_t
    ref.reference_keypair.argtypes = [buffer, buffer, buffer]
    ref.reference_sign.argtypes = [buffer, buffer, size, buffer, buffer]
    ref.reference_verify.argtypes = [buffer, size, buffer, buffer, size]
    responses = hashlib.sha256()
    negatives = 0
    inputs = list(check.cases())
    check.check("setup", "case count", len(inputs), 122)
    for i, (seed, salt, message) in enumerate(inputs):
        key, secret, signature = map(c.create_string_buffer, (check.PK, check.SK, check.SIG))
        check.check(i, "C keypair", ref.reference_keypair(key, secret, seed), 0)
        check.check(i, "C sign",
                    ref.reference_sign(signature, message, len(message), secret, salt), 0)
        public_key, proof = key.raw, signature.raw
        responses.update(public_key)
        responses.update(secret.raw)
        responses.update(proof)
        if i == 0:
            startup = {"publicKeySha256": hashlib.sha256(public_key).hexdigest(),
                       "signature": proof.hex()}

        oil = int.from_bytes(proof[48:80], "little")
        j = next(k for k in range(64) if (oil >> (4 * k)) & 15)
        diagonal = 16 + (j * (129 - j) // 2) * 32
        for label, msg, public, bad in (
            ("message", check.flip(message, 0) if message else b"\x00", public_key, proof),
            ("vinegar", message, public_key, check.flip(proof, 0)),
            ("oil", message, public_key, check.flip(proof, 48)),
            ("salt", message, public_key, check.flip(proof, 95)),
            ("public seed", message, check.flip(public_key, 0), proof),
            ("P3", message, check.flip(public_key, diagonal), proof),
            ("short signature", message, public_key, proof[:-1]),
        ):
            check.check(i, f"C rejects {label}",
                        ref.reference_verify(msg, len(msg), public, bad, len(bad)), -1)
            negatives += 1
    check.check("finish", "negative case count", negatives, 854)
    check.check("finish", "round 3 response transcript", responses.hexdigest(), check.RESPONSES)
    return {"cases": len(inputs), "negativeCases": negatives,
            "responsesSha256": check.RESPONSES, "startup": startup}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, help="local NIST UOV-R3.zip")
    args = parser.parse_args()
    if args.archive:
        raw = args.archive.read_bytes()
    else:
        with urllib.request.urlopen(check.URL, timeout=60) as response:
            raw = response.read(8 * 1024 * 1024)
    with tempfile.TemporaryDirectory() as temp:
        result = reference_responses(check.compile_reference(raw, Path(temp)))
    result["archiveSha256"] = check.ARCHIVE_HASH
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
