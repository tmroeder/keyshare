//! Files written by the Go keyshare (fixtures generated with the Go code).

mod common;
use common::*;
use keyshare::sharing::{self, Share};
use keyshare::{Error, gocompat};

const FIX: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

fn b64(path: &str) -> Vec<u8> {
    keyshare::base64::decode(&read(path)).unwrap()
}

fn shares(dir: &str, which: &[usize]) -> Vec<Share> {
    which
        .iter()
        .map(|i| Share::from_bytes(b64(&format!("{FIX}/{dir}/share{i}"))).unwrap())
        .collect()
}

fn plaintext(dir: &str) -> Vec<u8> {
    std::fs::read(format!("{FIX}/{dir}/plaintext")).unwrap()
}

fn open(dir: &str, which: &[usize], t: Option<usize>, legacy: bool) -> keyshare::Result<Vec<u8>> {
    let key = sharing::combine(&shares(dir, which), t)?;
    gocompat::open(
        &b64(&format!("{FIX}/{dir}/ciphertext")),
        &key.secret,
        legacy,
    )
    .map(|p| p.to_vec())
}

#[test]
fn go_v1_xor() {
    assert_eq!(
        open("go-v1-xor3", &[0, 1, 2], None, false).unwrap(),
        plaintext("go-v1-xor3")
    );
    assert!(matches!(
        open("go-v1-xor3", &[0, 1], None, false),
        Err(Error::Invalid(_)) | Err(Error::Authentication)
    ));
}

#[test]
fn go_v1_shamir_every_subset_of_three() {
    let pt = plaintext("go-v1-shamir3of5");
    for a in 0..5 {
        for b in a + 1..5 {
            for c in b + 1..5 {
                assert_eq!(
                    open("go-v1-shamir3of5", &[c, a, b], Some(3), false).unwrap(),
                    pt
                );
                // Without knowing the threshold, the shares are interpolated
                // together, which works for exactly t shares.
                assert_eq!(
                    open("go-v1-shamir3of5", &[a, b, c], None, false).unwrap(),
                    pt
                );
            }
        }
    }
    assert!(open("go-v1-shamir3of5", &[0, 1], Some(3), false).is_err());
    assert_eq!(
        open("go-v1-shamir3of5", &[0, 1, 2, 3, 4], None, false).unwrap(),
        pt
    );
}

#[test]
fn go_v1_corrupted_share_is_corrected_with_threshold() {
    let mut s = shares("go-v1-shamir3of5", &[0, 1, 2, 3, 4]);
    s[3].bytes[20] ^= 0x40;
    let key = sharing::combine(&s, Some(3)).unwrap();
    assert_eq!(key.bad_shares, vec![4]);
    let pt = gocompat::open(
        &b64(&format!("{FIX}/go-v1-shamir3of5/ciphertext")),
        &key.secret,
        false,
    )
    .unwrap();
    assert_eq!(&*pt, &plaintext("go-v1-shamir3of5"));
}

#[test]
fn go_v1_empty_plaintext() {
    assert!(
        open("go-v1-empty", &[0, 1, 2], Some(3), false)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn go_v0_needs_legacy() {
    assert!(matches!(
        open("go-v0-shamir3of5", &[0, 1, 2], Some(3), false),
        Err(Error::LegacyFormat)
    ));
    assert_eq!(
        open("go-v0-shamir3of5", &[4, 2, 0], Some(3), true).unwrap(),
        plaintext("go-v0-shamir3of5")
    );
    // Legacy mode still checks the key's HMAC half.
    let mut s = shares("go-v0-shamir3of5", &[0, 1, 2]);
    s[0].bytes[60] ^= 1; // a byte in the HMAC half of the key
    let key = sharing::combine(&s, Some(3)).unwrap();
    assert!(matches!(
        gocompat::open(
            &b64(&format!("{FIX}/go-v0-shamir3of5/ciphertext")),
            &key.secret,
            true
        ),
        Err(Error::Authentication)
    ));
}

#[test]
fn go_v1_tampering_detected() {
    let blob = b64(&format!("{FIX}/go-v1-xor3/ciphertext"));
    let key = sharing::combine(&shares("go-v1-xor3", &[0, 1, 2]), None).unwrap();
    for i in 0..blob.len() {
        let mut b = blob.clone();
        b[i] ^= 0x01;
        if let Ok(p) = gocompat::open(&b, &key.secret, false) {
            // Only gob type metadata may change without effect.
            assert_eq!(&*p, &plaintext("go-v1-xor3"), "byte {i}");
        }
    }
}

#[test]
fn go_files_through_the_cli() {
    let t = TempDir::new();
    let d = format!("{FIX}/go-v1-shamir3of5");
    let out = t.path("out");
    let (code, _, err) = run(
        &[
            "decrypt",
            "--out",
            &out,
            &format!("{d}/ciphertext"),
            &format!("{d}/share4"),
            &format!("{d}/share1"),
            &format!("{d}/share2"),
        ],
        "",
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(std::fs::read(&out).unwrap(), plaintext("go-v1-shamir3of5"));

    let d0 = format!("{FIX}/go-v0-shamir3of5");
    let args = |legacy: bool, out: &str| {
        let mut v = vec!["decrypt".to_string(), "--out".into(), out.to_string()];
        if legacy {
            v.push("--legacy".into());
        }
        v.push(format!("{d0}/ciphertext"));
        for i in 0..3 {
            v.push(format!("{d0}/share{i}"));
        }
        v
    };
    let a: Vec<String> = args(false, &t.path("o0"));
    let (code, _, err) = run(&a.iter().map(String::as_str).collect::<Vec<_>>(), "");
    assert_eq!(code, 1);
    assert!(err.contains("--legacy"), "{err}");
    assert!(!exists(&t.path("o0")));
    let a: Vec<String> = args(true, &t.path("o1"));
    let (code, _, err) = run(&a.iter().map(String::as_str).collect::<Vec<_>>(), "");
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("warning"));
    assert_eq!(
        std::fs::read(t.path("o1")).unwrap(),
        plaintext("go-v0-shamir3of5")
    );
}
