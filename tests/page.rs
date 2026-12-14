//! The committed recovery page (web/recover.html) is up to date: it is the
//! template with an engine filled in, and, when this is the Rust compiler
//! that built it, that engine is what web/build.sh builds from the code now.

use std::path::Path;
use std::process::Command;

const ROOT: &str = env!("CARGO_MANIFEST_DIR");
const REBUILD: &str = "rebuild it with web/build.sh and commit it";

/// The compiler version and the base64 engine filled into the template, or
/// `None` if the page isn't the template with those two filled in.
fn filled_in(page: &str, template: &str) -> Option<(String, String)> {
    let (a, rest) = template.split_once("__RUSTC_VERSION__")?;
    let (b, c) = rest.split_once("__WASM_BASE64__")?;
    let page = page.strip_prefix(a)?.strip_suffix(c)?;
    let (rustc, wasm) = page.split_once(b)?;
    let base64 = |s: &str| {
        s.bytes()
            .all(|x| x.is_ascii_alphanumeric() || b"+/=".contains(&x))
    };
    (!rustc.contains('\n') && base64(wasm)).then(|| (rustc.to_string(), wasm.to_string()))
}

#[test]
fn recovery_page_is_up_to_date() {
    let read = |p: &str| std::fs::read_to_string(Path::new(ROOT).join(p)).unwrap();
    let page = read("web/recover.html");
    let template = read("web/recover.template.html");
    let Some((built_with, _)) = filled_in(&page, &template) else {
        panic!("web/recover.html doesn't match web/recover.template.html: {REBUILD}");
    };
    // The engine is reproducible only with the same compiler.
    let rustc = Command::new("rustc").arg("--version").output().unwrap();
    let rustc = String::from_utf8_lossy(&rustc.stdout).trim().to_string();
    if rustc != built_with {
        eprintln!(
            "not rebuilding the engine: the page was built with {built_with}, this is {rustc}"
        );
        return;
    }
    let dir = Path::new(ROOT).join("target/page-check");
    let out = dir.join("recover.html");
    let o = Command::new("sh")
        .arg(Path::new(ROOT).join("web/build.sh"))
        .arg(&out)
        .env("CARGO_TARGET_DIR", &dir)
        .output()
        .unwrap();
    assert!(
        o.status.success(),
        "web/build.sh failed (rustup target add wasm32-unknown-unknown?):\n{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let fresh = std::fs::read_to_string(&out).unwrap();
    assert!(
        fresh == page,
        "the engine in web/recover.html is out of date with the code: {REBUILD}"
    );
}
