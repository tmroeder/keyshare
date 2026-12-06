//! The one-page format description is enough to recover a file: an
//! independent decoder written only from it (tests/spec_decoder.py) must
//! decrypt files made by this program, including damaged ones.

mod common;
use common::*;
use std::process::Command;

/// How python3 is run, for both the check and the decoder. `-E` ignores
/// PYTHON* variables but keeps the user's site-packages, where `pip3
/// install` puts packages for the system Python.
const PYTHON_FLAGS: &[&str] = &["-E"];

fn python_ready() -> bool {
    Command::new("python3")
        .args(PYTHON_FLAGS)
        .args(["-c", "import cryptography"])
        .output()
        .is_ok_and(|o| o.status.success())
}

fn decode_with_spec(out: &str, ct: &str, shares: &[String]) -> (bool, String) {
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/spec_decoder.py");
    let o = Command::new("python3")
        .args(PYTHON_FLAGS)
        .arg(script)
        .arg(out)
        .arg(ct)
        .args(shares)
        .output()
        .unwrap();
    (
        o.status.success(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

#[test]
fn spec_decoder_recovers_files() {
    if !python_ready() {
        // Skipping silently once hid that this test never ran in CI, so a
        // skip has to be asked for.
        if std::env::var_os("KEYSHARE_SKIP_SPEC_DECODER").is_some() {
            eprintln!("skipping: KEYSHARE_SKIP_SPEC_DECODER is set");
            return;
        }
        panic!(
            "python3 with the cryptography package is needed to check that SPEC.txt \
             is enough to decode (pip install cryptography), or set \
             KEYSHARE_SKIP_SPEC_DECODER=1 to skip this test"
        );
    }
    for (size, args) in [
        (0usize, vec!["--shares", "3"]),
        (100, vec!["--shares", "5", "--threshold", "3"]),
        (
            9000,
            vec!["--shares", "4", "--threshold", "2", "--parity", "10"],
        ), // several blocks
    ] {
        let t = TempDir::new();
        let pt: Vec<u8> = (0..size).map(|i| (i * 7 + 3) as u8).collect();
        std::fs::write(t.path("in"), &pt).unwrap();
        let mut a = vec!["encrypt"];
        a.extend(&args);
        let (input, prefix) = (t.path("in"), t.path("f"));
        a.push(&input);
        a.push(&prefix);
        assert_eq!(run(&a, "").0, 0);

        // Damage: drop two lines of the ciphertext and mistype one character
        // in the first share.
        let ct = read(&t.path("f.ciphertext.txt"));
        let ct = edit_lines(&ct, &[0, 3], |_| String::new());
        std::fs::write(t.path("ct"), ct).unwrap();
        let s1 = read(&t.path("f.share1.txt"));
        let s1 = edit_lines(&s1, &[0], |l| {
            l.replacen(|c: char| c.is_ascii_uppercase(), "9", 1)
        });
        std::fs::write(t.path("s1"), s1).unwrap();

        let n: usize = args[1].parse().unwrap();
        let need = if args.len() > 2 {
            args[3].parse().unwrap()
        } else {
            n
        };
        let mut shares = vec![t.path("s1")];
        shares.extend((n - need + 2..=n).map(|i| t.path(&format!("f.share{i}.txt"))));
        let (ok, err) = decode_with_spec(&t.path("out"), &t.path("ct"), &shares);
        assert!(ok, "size {size}: {err}");
        assert_eq!(std::fs::read(t.path("out")).unwrap(), pt, "size {size}");

        // A wrong share is caught by the MAC check from the page.
        let other = if need > 1 {
            shares[1..].to_vec()
        } else {
            shares.clone()
        };
        if need > 1 {
            let (ok, _) = decode_with_spec(&t.path("out2"), &t.path("ct"), &other);
            assert!(!ok, "size {size}: decoded with too few shares");
        }
    }
}

#[test]
fn spec_txt_is_current() {
    let file = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/SPEC.txt")).unwrap();
    assert_eq!(
        file,
        keyshare::spec::TEXT,
        "regenerate SPEC.txt with `keyshare spec > SPEC.txt`"
    );
}
