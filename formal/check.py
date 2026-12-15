"""Check the UOV algebra and compare the field to both Release configurations."""

from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent


def run(*args, cwd=ROOT):
    return subprocess.run(args, cwd=cwd, check=True, stdout=subprocess.PIPE).stdout


def snapshot():
    files = [ROOT / "Cargo.toml", ROOT / "Cargo.lock", *sorted((ROOT / "src").rglob("*.rs"))]
    files += [HERE / name for name in ("Uov.v", "Checks.v", "witness.rs", "check.py")]
    return {p.relative_to(ROOT).as_posix(): sha256(p.read_bytes()).hexdigest() for p in files}


def observe(work, features):
    target = work / "target"
    run("cargo", "build", "--locked", "--release", "--lib", "--target-dir", target, *features)
    lib = target / "release"
    probe = work / "probe"
    # Cargo keeps dependency rlibs in `release/deps`; newer versions keep each in
    # `release/build/<name>/<hash>/out`. A proc-macro crate is a dylib, not an rlib.
    # Pass every directory that holds a library of either kind.
    kinds = (".rlib", ".rmeta", ".dll", ".so", ".dylib")
    libraries = [p for p in target.rglob("*") if p.suffix in kinds]
    search = [arg for path in sorted({p.parent for p in libraries})
              for arg in ("-L", f"dependency={path}")]
    run("rustc", "--edition=2021", "-Dwarnings", "-O", HERE / "witness.rs",
        "--extern", f"uov_is_pkc={lib / 'libuov_is_pkc.rlib'}",
        *search, "-o", probe)
    data = run(probe)
    if len(data) != 16 * (16 + 3) or max(data) > 15:
        raise ValueError("Unexpected Rust arithmetic table")
    return data


def prove(work, data):
    # Generate the Coq literal only from a fixed-size sequence of nibbles.
    numbers = "; ".join(map(str, data))
    bridge = f"""From Coq Require Import List.
Require Import Uov Checks.
Import ListNotations.

Definition observed := [{numbers}].
Example rust_agrees : arithmetic = observed.
Proof. vm_compute. reflexivity. Qed.

(* Row 1, column 1 of the product table must be one. *)
Example reject_changed_coefficient : arithmetic <> firstn 23 observed ++ 0 :: skipn 24 observed.
Proof. discriminate. Qed.
"""
    claims = []
    for name in ("Uov", "Checks", "Compiled"):
        file = work / f"{name}.v"
        source = bridge if name == "Compiled" else (HERE / file.name).read_text(encoding="utf8")
        file.write_text(source, encoding="utf8")
        run("coqc", "-q", file.name, cwd=work)
        claims.extend(re.findall(r"^(?:Lemma|Theorem|Example) (\w+)", source, re.M))

    required = {"field_ring", "normalize_nonzero", "upper_quadratic", "public_factors",
                "solved_equation_verifies", "streaming_matches_expanded",
                "triangle_index", "triangle_in_bounds",
                "normalize_preserves_solution", "add_row_preserves_solution", "parameter_width",
                "back_substitute_solves", "back_substitute_normalized_solves", "rust_agrees", "reject_changed_coefficient",
                "wrong_transform_order_changes_target"}
    if not required.issubset(claims):
        raise ValueError(f"Missing statements: {sorted(required.difference(claims))}")
    audit = "Require Import Uov Checks Compiled.\n"
    audit += "".join(f"Print Assumptions {name}.\n" for name in claims)
    (work / "Audit.v").write_text(audit, encoding="utf8")
    lines = run("coqc", "-q", "Audit.v", cwd=work).splitlines()
    if lines.count(b"Closed under the global context") != len(claims):
        raise ValueError("Some claims depend on unchecked assumptions")
    run("coqchk", "-silent", "Uov", "Checks", "Compiled", cwd=work)
    return claims


def main():
    before = snapshot()
    with tempfile.TemporaryDirectory(prefix="uov-proof-") as tmp:
        work = Path(tmp)
        data = observe(work, ())
        if observe(work, ("--features", "portable")) != data:
            raise ValueError("The default and portable builds disagree")
        claims = prove(work, data)
    if before != snapshot():
        raise ValueError("Inputs changed during checking")
    print(json.dumps({
        "schema": "uov-is-pkc-algebra/v1",
        "rustc": run("rustc", "-V").decode().strip(),
        "coq": run("coqc", "--version").decode().splitlines()[0],
        "checked": claims,
        "rustBuilds": ["release", "release --features portable"],
        "arithmeticSha256": sha256(data).hexdigest(),
        "sourceSha256": before,
        "wholeImplementationProved": False,
    }, indent=2))


if __name__ == "__main__":
    main()
