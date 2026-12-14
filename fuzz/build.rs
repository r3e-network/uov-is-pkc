//! Scopes the MSVC `/include:main` linker argument to the fuzz binaries.
//!
//! `cargo fuzz` adds `-Clink-arg=/include:main` globally on MSVC so the linker pulls LibFuzzer's
//! `main` out of its archive. That flag is applied to *every* link in the build, including the
//! `cdylib` and `staticlib` that `uov-is-pkc` declares for its C ABI, and a shared library has no
//! entry point, so those links fail with `LNK2001: unresolved external symbol main`.
//!
//! Passing `--no-include-main-msvc` to `cargo fuzz` removes the global flag and this script puts it
//! back where it belongs: `rustc-link-arg-bins` applies only to this package's binary targets.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg-bins=/include:main");
    }
}
