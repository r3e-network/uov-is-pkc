"""Compare a built Rust ABI with the C implementation from UOV round 3."""

import argparse
import ctypes as c
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import urllib.request
import zipfile

URL = "https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/UOV-R3.zip"
ARCHIVE_HASH = "13a1c0e9b3c17022c79e611f27e1210471d7ee0a65b4df6cccb872e8b115c7b9"
SOURCE = "UOV-R3/Reference_Implementation/Is_pkc/"
RESPONSES = "f9b6726688a859972514c789237c59b5a7306ca5d78d4317438625a5e4e62da4"
PK, SK, SIG = 66576, 348704, 96


def compile_reference(raw, directory):
    if hashlib.sha256(raw).hexdigest() != ARCHIVE_HASH:
        raise ValueError("unrecognized UOV-R3.zip digest")
    with zipfile.ZipFile(io.BytesIO(raw)) as submission:
        for entry in submission.namelist():
            if entry.startswith(SOURCE) and entry.endswith((".c", ".h")):
                (directory / Path(entry).name).write_bytes(submission.read(entry))
    # Supply deterministic entropy in the test adapter only.
    sources = sorted(f.name for f in directory.glob("*.c") if f.name != "utils_randombytes.c")
    adapter = Path(__file__).with_name("reference.c").resolve()
    library = directory / "reference.so"
    subprocess.run(["cc", "-O2", "-std=c11", "-fno-strict-aliasing", "-fPIC",
                    "-shared", "-Wl,-z,defs", "-I.", *sources, str(adapter),
                    "-lcrypto", "-o", str(library)], cwd=directory, check=True)
    return c.CDLL(str(library))


def cases():
    yield bytes(32), bytes(16), hashlib.sha256(b"NeoSmartAccount/StartupSelfCheck").digest()
    for length in (0, 1, 15, 16, 17, 31, 32, 33, 86, 87, 88, 119, 120, 121,
                   135, 136, 137, 271, 272, 273, 65536):
        yield bytes(range(32)), bytes(range(16)), bytes(i % 256 for i in range(length))
    for counter in range(100):
        stream = hashlib.shake_256(b"UOV-Is-pkc/interop/v1" + bytes([counter]))
        data = stream.digest(48 + 33 * (counter + 1))
        yield data[:32], data[32:48], data[48:]


RANDOM_DOMAIN = b"UOV-Is-pkc/interop/random/v1"


def random_inputs(count):
    for counter in range(count):
        header = hashlib.shake_256(
            RANDOM_DOMAIN + counter.to_bytes(4, "big")
        ).digest(50)
        seed, salt = header[:32], header[32:48]
        length = int.from_bytes(header[48:50], "big") % 2049
        if counter % 50 == 0:
            length = 65536
        message = (
            hashlib.shake_256(
                RANDOM_DOMAIN + b"/m" + counter.to_bytes(4, "big")
            ).digest(length)
            if length
            else b""
        )
        yield seed, salt, message


def flip(data, offset):
    return data[:offset] + bytes([data[offset] ^ 1]) + data[offset + 1:]


def p3_offset(signature):
    """A P3 diagonal coefficient whose multiplier in this signature is nonzero."""
    oil = int.from_bytes(signature[48:80], "little")
    j = next(k for k in range(64) if (oil >> (4 * k)) & 15)
    return 16 + (j * (129 - j) // 2) * 32


def check(case, label, actual, expected):
    if actual != expected:
        raise ValueError(f"case {case} failed at {label}")


def compare(lib, ref=None, random_cases=0):
    # All byte buffers are binary. Explicit lengths are authoritative, even at NUL.
    buffer, size = c.c_char_p, c.c_size_t
    pair = [buffer, size]
    lib.uov_is_pkc_keypair.argtypes = pair * 3
    lib.uov_is_pkc_sign.argtypes = pair * 4
    lib.uov_is_pkc_verify.argtypes = pair * 3
    if ref:
        ref.reference_keypair.argtypes = [buffer, buffer, buffer]
        ref.reference_sign.argtypes = [buffer, buffer, size, buffer, buffer]
        ref.reference_verify.argtypes = [buffer, size, buffer, buffer, size]
    responses = hashlib.sha256()
    negatives = 0
    inputs = list(cases())
    check("setup", "case count", len(inputs), 122)
    for i, (seed, salt, message) in enumerate(inputs):
        pk, sk, signature = map(c.create_string_buffer, (PK, SK, SIG))
        check(i, "Rust keypair", lib.uov_is_pkc_keypair(pk, PK, sk, SK, seed, 32), 0)
        check(i, "Rust sign", lib.uov_is_pkc_sign(signature, SIG, message, len(message),
                                                sk, SK, salt, 16), 0)
        key, sig = pk.raw, signature.raw
        if ref:
            c_pk, c_sk, c_sig = map(c.create_string_buffer, (PK, SK, SIG))
            check(i, "C keypair", ref.reference_keypair(c_pk, c_sk, seed), 0)
            check(i, "public key", key, c_pk.raw)
            check(i, "secret key", sk.raw, c_sk.raw)
            check(i, "C sign", ref.reference_sign(c_sig, message, len(message), c_sk, salt), 0)
            check(i, "signature", sig, c_sig.raw)
            check(i, "C verifies Rust", ref.reference_verify(message, len(message), c_pk,
                                                             signature, SIG), 0)
            key, sig = c_pk.raw, c_sig.raw
        check(i, "Rust verify", lib.uov_is_pkc_verify(message, len(message), pk, PK, sig, SIG), 0)
        responses.update(key)
        responses.update(sk.raw)
        responses.update(sig)
        if i == 0:
            startup = {"publicKeySha256": hashlib.sha256(key).hexdigest(),
                       "signature": sig.hex()}

        # The diagonal oil-square coefficient has a nonzero multiplier exactly
        # when its corresponding signature nibble is nonzero.
        diagonal = p3_offset(sig)
        for label, msg, public, proof in (
            ("message", flip(message, 0) if message else b"\x00", key, sig),
            ("vinegar", message, key, flip(sig, 0)),
            ("oil", message, key, flip(sig, 48)),
            ("salt", message, key, flip(sig, 95)),
            ("public seed", message, flip(key, 0), sig),
            ("P3", message, flip(key, diagonal), sig),
            ("short signature", message, key, sig[:-1]),
        ):
            if ref:
                check(i, f"C rejects {label}",
                      ref.reference_verify(msg, len(msg), public, proof, len(proof)), -1)
            check(i, f"Rust rejects {label}",
                  lib.uov_is_pkc_verify(msg, len(msg), public, PK, proof, len(proof)),
                  -1 if len(proof) == SIG else -2)
            negatives += 1
    check("finish", "negative case count", negatives, 854)
    check("finish", "round 3 response transcript", responses.hexdigest(), RESPONSES)
    result = {"cases": len(inputs), "negativeCasesPerVerifier": negatives,
              "responsesSha256": RESPONSES, "startup": startup}
    if random_cases:
        if ref is None:
            raise ValueError("random differential cases need the C reference")
        random_responses = hashlib.sha256()
        random_negatives = 0
        for i, (seed, salt, message) in enumerate(random_inputs(random_cases)):
            pk, sk, signature = map(c.create_string_buffer, (PK, SK, SIG))
            c_pk, c_sk, c_sig = map(c.create_string_buffer, (PK, SK, SIG))
            check(f"random {i}", "Rust keypair",
                  lib.uov_is_pkc_keypair(pk, PK, sk, SK, seed, 32), 0)
            check(f"random {i}", "C keypair",
                  ref.reference_keypair(c_pk, c_sk, seed), 0)
            check(f"random {i}", "public key", pk.raw, c_pk.raw)
            check(f"random {i}", "secret key", sk.raw, c_sk.raw)
            check(f"random {i}", "Rust sign",
                  lib.uov_is_pkc_sign(signature, SIG, message, len(message),
                                      sk, SK, salt, 16), 0)
            check(f"random {i}", "C sign",
                  ref.reference_sign(c_sig, message, len(message), c_sk, salt), 0)
            check(f"random {i}", "signature", signature.raw, c_sig.raw)
            check(f"random {i}", "C verifies Rust",
                  ref.reference_verify(message, len(message), c_pk,
                                       signature, SIG), 0)
            check(f"random {i}", "Rust verifies C",
                  lib.uov_is_pkc_verify(message, len(message), pk, PK,
                                       c_sig, SIG), 0)
            random_responses.update(c_pk.raw)
            random_responses.update(c_sk.raw)
            random_responses.update(c_sig.raw)

            flipped_message = (flip(message, i % len(message))
                               if message else b"\x00")
            diagonal = p3_offset(c_sig.raw)
            for label, msg, public, proof in (
                ("message", flipped_message, c_pk.raw, c_sig.raw),
                ("signature", message, c_pk.raw,
                 flip(c_sig.raw, i % SIG)),
                ("public key", message, flip(c_pk.raw, diagonal), c_sig.raw),
            ):
                check(f"random {i}", f"C rejects {label}",
                      ref.reference_verify(msg, len(msg), public, proof, SIG), -1)
                check(f"random {i}", f"Rust rejects {label}",
                      lib.uov_is_pkc_verify(msg, len(msg), public, PK, proof, SIG), -1)
                random_negatives += 1
        result["randomCases"] = random_cases
        result["randomNegativeCasesPerVerifier"] = random_negatives
        result["randomResponsesSha256"] = random_responses.hexdigest()
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--archive", type=Path, help="local NIST UOV-R3.zip")
    source.add_argument("--pinned", action="store_true", help="check the fixed digest offline")
    parser.add_argument("--library", required=True, type=Path)
    parser.add_argument("--random", type=int, default=0, metavar="COUNT",
                        help="also compare COUNT deterministic random cases against the C reference")
    args = parser.parse_args()
    if args.random < 0:
        parser.error("--random must not be negative")
    if args.pinned and args.random:
        parser.error("--random needs the C reference and cannot be combined with --pinned")
    path = args.library.resolve(strict=True)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    lib = c.CDLL(str(path))
    if args.pinned:
        result = compare(lib)
    else:
        if args.archive:
            raw = args.archive.read_bytes()
        else:
            with urllib.request.urlopen(URL, timeout=60) as response:
                raw = response.read(8 * 1024 * 1024)
        with tempfile.TemporaryDirectory() as temp:
            result = compare(lib, compile_reference(raw, Path(temp)), args.random)
        result["archiveSha256"] = ARCHIVE_HASH
    check("finish", "Rust binary stability", hashlib.sha256(path.read_bytes()).hexdigest(), digest)
    print(json.dumps(dict(result, librarySha256=digest), indent=2))


if __name__ == "__main__":
    main()
