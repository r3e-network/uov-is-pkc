"""Run formal/check.py's steps across two hosts.

The crate's proof script (formal/check.py) needs `cargo` and `coqc` on the same
machine. This driver reuses that script unchanged and runs its two halves where
each tool exists, passing the 304-byte Rust arithmetic table between them.

    observe: build the Release library (default and --features portable) in an
             isolated target directory, compile formal/witness.rs against it and
             emit the observed table. Refuses if the two builds disagree.
    prove:   run the Coq proofs, the assumption audit and coqchk on a table.
"""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "formal"))
import check  # noqa: E402  (the crate's own script)


def observe(out):
    before = check.snapshot()
    with tempfile.TemporaryDirectory(prefix="uov-observe-") as tmp:
        work = Path(tmp)
        data = check.observe(work, ())
        if check.observe(work, ("--features", "portable")) != data:
            raise ValueError("The default and portable builds disagree")
    if before != check.snapshot():
        raise ValueError("Inputs changed during checking")
    out.write_bytes(data)
    print(json.dumps({"rustc": subprocess.run(
        ["rustc", "-V"], check=True, stdout=subprocess.PIPE
    ).stdout.decode().strip(), "bytes": len(data)}))


def prove(source):
    data = source.read_bytes()
    if len(data) != 16 * (16 + 3) or max(data) > 15:
        raise ValueError("Unexpected Rust arithmetic table")
    with tempfile.TemporaryDirectory(prefix="uov-proof-") as tmp:
        claims = check.prove(Path(tmp), data)
    print(json.dumps({
        "coq": subprocess.run(["coqc", "--version"], check=True,
                              stdout=subprocess.PIPE).stdout.decode().splitlines()[0],
        "checked": claims,
        "arithmeticSha256": check.sha256(data).hexdigest(),
        "wholeImplementationProved": False,
    }, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("observe", "prove"))
    parser.add_argument("file", type=Path)
    args = parser.parse_args()
    (observe if args.mode == "observe" else prove)(args.file)


if __name__ == "__main__":
    main()
