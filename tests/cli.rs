//! End-to-end tests of the command line, including simulated damage to
//! printed copies and scripted typing sessions.

mod common;
use common::*;

struct Setup {
    dir: TempDir,
    plaintext: Vec<u8>,
}

impl Setup {
    fn new(size: usize, extra: &[&str]) -> Setup {
        let dir = TempDir::new();
        let plaintext: Vec<u8> = (0..size).map(|i| (i * 131 % 251) as u8).collect();
        std::fs::write(dir.path("secret"), &plaintext).unwrap();
        let mut args = vec!["encrypt"];
        args.extend_from_slice(extra);
        let (input, prefix) = (dir.path("secret"), dir.path("f"));
        args.push(&input);
        args.push(&prefix);
        let (code, out, err) = run(&args, "");
        assert_eq!(code, 0, "{out}{err}");
        Setup { dir, plaintext }
    }

    fn ct(&self) -> String {
        self.dir.path("f.ciphertext.txt")
    }

    fn share(&self, i: usize) -> String {
        self.dir.path(&format!("f.share{i}.txt"))
    }

    /// Decrypts with the given files; returns (code, stderr).
    fn decrypt(&self, ct: &str, shares: &[String], extra: &[&str]) -> (i32, String) {
        let out = self.dir.path(&format!(
            "out{}",
            Lcg(shares.len() as u64 + ct.len() as u64).next()
        ));
        let _ = std::fs::remove_file(&out);
        let mut args = vec!["decrypt", "--out", &out];
        args.extend_from_slice(extra);
        args.push(ct);
        args.extend(shares.iter().map(String::as_str));
        let (code, _, err) = run(&args, "");
        if code == 0 {
            assert_eq!(std::fs::read(&out).unwrap(), self.plaintext, "{err}");
        } else {
            assert!(!exists(&out), "output written despite failure");
        }
        (code, err)
    }
}

#[test]
fn threshold_round_trip_every_subset() {
    let s = Setup::new(1000, &["--shares", "5", "--threshold", "3"]);
    for mask in 1u32..32 {
        let sh: Vec<String> = (1..=5)
            .filter(|i| mask & (1 << (i - 1)) != 0)
            .map(|i| s.share(i))
            .collect();
        let (code, err) = s.decrypt(&s.ct(), &sh, &[]);
        assert_eq!(code == 0, sh.len() >= 3, "mask {mask:b}: {err}");
    }
}

#[test]
fn xor_needs_all_shares() {
    let s = Setup::new(10, &["--shares", "3"]);
    let all: Vec<String> = (1..=3).map(|i| s.share(i)).collect();
    assert_eq!(s.decrypt(&s.ct(), &all, &[]).0, 0);
    assert_ne!(s.decrypt(&s.ct(), &all[..2], &[]).0, 0);
}

#[test]
fn empty_and_large_files() {
    for size in [0usize, 1, 100_000] {
        let s = Setup::new(size, &["--shares", "2", "--threshold", "2"]);
        assert_eq!(s.decrypt(&s.ct(), &[s.share(1), s.share(2)], &[]).0, 0);
    }
}

#[test]
fn files_are_private_and_not_overwritten() {
    use std::os::unix::fs::PermissionsExt;
    let s = Setup::new(10, &["--shares", "2"]);
    for p in [s.ct(), s.share(1), s.share(2)] {
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let before = read(&s.share(1));
    let (code, _, err) = run(
        &[
            "encrypt",
            "--shares",
            "2",
            &s.dir.path("secret"),
            &s.dir.path("f"),
        ],
        "",
    );
    assert_eq!(code, 2);
    assert!(err.contains("already exists"), "{err}");
    assert_eq!(read(&s.share(1)), before);
    let (code, _, _) = run(
        &[
            "encrypt",
            "--force",
            "--shares",
            "2",
            &s.dir.path("secret"),
            &s.dir.path("f"),
        ],
        "",
    );
    assert_eq!(code, 0);
    assert_ne!(read(&s.share(1)), before);
}

/// `--force` writes a new private file in place of an existing one: it neither
/// keeps the old file's wider mode nor writes through a symlink.
#[test]
fn force_replaces_files_and_links_privately() {
    use std::os::unix::fs::PermissionsExt;
    let s = Setup::new(10, &["--shares", "2"]);
    let shares = [s.share(1), s.share(2)];
    let mode = |p: &str| std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o777;

    let open = s.dir.path("open");
    std::fs::write(&open, b"old").unwrap();
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o644)).unwrap();
    let (code, _, err) = run(
        &[
            "decrypt",
            "--force",
            "--out",
            &open,
            &s.ct(),
            &shares[0],
            &shares[1],
        ],
        "",
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(std::fs::read(&open).unwrap(), s.plaintext);
    assert_eq!(mode(&open), 0o600);

    let elsewhere = s.dir.path("elsewhere");
    std::fs::write(&elsewhere, b"untouched").unwrap();
    let link = s.dir.path("link");
    std::os::unix::fs::symlink(&elsewhere, &link).unwrap();
    let (code, _, err) = run(
        &["decrypt", "--out", &link, &s.ct(), &shares[0], &shares[1]],
        "",
    );
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("already exists"), "{err}");
    let (code, _, err) = run(
        &[
            "decrypt",
            "--force",
            "--out",
            &link,
            &s.ct(),
            &shares[0],
            &shares[1],
        ],
        "",
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(std::fs::read(&elsewhere).unwrap(), b"untouched");
    assert!(
        !std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(std::fs::read(&link).unwrap(), s.plaintext);
    assert_eq!(mode(&link), 0o600);
    let leftovers: Vec<_> = std::fs::read_dir(s.dir.path("."))
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

/// Lines lost to fading or tearing are rebuilt from the parity lines.
#[test]
fn random_line_loss_up_to_the_parity_is_repaired() {
    let s = Setup::new(3000, &["--shares", "3", "--threshold", "2"]);
    let ct = read(&s.ct());
    let lines = numbered(&ct).len();
    let header_line = ct.lines().find(|l| l.starts_with("KEYSHARE-3")).unwrap();
    let parity: usize = header_line
        .split("LINES=")
        .nth(1)
        .unwrap()
        .split(['+', ' '])
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let mut rng = Lcg(42);
    for trial in 0..20 {
        let mut lost = Vec::new();
        while lost.len() < parity {
            let l = rng.below(lines);
            if !lost.contains(&l) {
                lost.push(l);
            }
        }
        let damaged = edit_lines(&ct, &lost, |l| {
            // Fade: some characters become unreadable.
            l.chars()
                .enumerate()
                .map(|(i, c)| if i % 3 == 0 && c != ' ' { '?' } else { c })
                .collect()
        });
        let p = s.dir.path(&format!("ct{trial}"));
        std::fs::write(&p, damaged).unwrap();
        let (code, err) = s.decrypt(&p, &[s.share(1), s.share(3)], &[]);
        assert_eq!(code, 0, "{err}");
        assert!(err.contains("rebuilt unreadable line"), "{err}");
    }
}

#[test]
fn too_much_damage_is_reported() {
    let s = Setup::new(200, &["--shares", "2", "--threshold", "2", "--parity", "0"]);
    let share = read(&s.share(1));
    // Every block has at least 3 parity lines, so lose 4.
    let damaged = edit_lines(&share, &[0, 1, 2, 3], |_| String::new());
    let p = s.dir.path("bad");
    std::fs::write(&p, damaged).unwrap();
    let (code, out, _) = run(&["check", &p], "");
    assert_eq!(code, 1);
    assert!(out.contains("NOT recoverable"), "{out}");
    let (code, err) = s.decrypt(&s.ct(), &[p.clone(), s.share(2)], &[]);
    assert_eq!(code, 1, "{err}");
}

/// A few typos in a line are corrected by its spare characters; a line with
/// too many is caught by its check and treated as missing.
#[test]
fn typos_are_caught_and_repaired() {
    let s = Setup::new(500, &["--shares", "3", "--threshold", "2"]);
    let share = read(&s.share(2));
    // Line 1: one transposition, which the line's spares correct. Line 2:
    // wrong characters all through it, too many for its spares.
    let damaged = edit_lines(&share, &[0], |l| {
        let mut c: Vec<char> = l.chars().collect();
        let i = c.iter().rposition(|&x| x != ' ').unwrap() - 8;
        c.swap(i, i + 1); // transposition
        if c[i] == c[i + 1] {
            c[i] = if c[i] == 'A' { 'B' } else { 'A' };
        }
        c.into_iter().collect()
    });
    let damaged = edit_lines(&damaged, &[1], |l| {
        let start = l.find(char::is_whitespace).unwrap();
        let (num, rest) = l.split_at(start);
        let rest: String = rest
            .chars()
            .enumerate()
            .map(|(i, c)| {
                if i % 6 == 2 && c.is_ascii_alphanumeric() {
                    if c == 'Z' { 'Y' } else { 'Z' }
                } else {
                    c
                }
            })
            .collect();
        format!("{num}{rest}")
    });
    let p = s.dir.path("typo");
    std::fs::write(&p, &damaged).unwrap();
    let (code, out, _) = run(&["check", &p], "");
    assert_eq!(code, 0);
    assert!(out.contains("rebuilt unreadable line(s) 2"), "{out}");
    assert!(!out.contains("line(s) 1,"), "{out}");
    let (code, err) = s.decrypt(&s.ct(), &[s.share(1), p.clone()], &[]);
    assert_eq!(code, 0, "{err}");
    // repair writes a clean copy identical to the original.
    let fixed = s.dir.path("fixed");
    let (code, _, _) = run(&["repair", &p, &fixed], "");
    assert_eq!(code, 0);
    assert_eq!(read(&fixed), read(&s.share(2)));
}

/// A whole share that is wrong (but well-formed) is found and ignored when
/// there are spare shares.
#[test]
fn corrupted_share_is_identified() {
    let s = Setup::new(64, &["--shares", "5", "--threshold", "2"]);
    // Make share 4 contain different (but internally consistent) data by
    // re-armoring a modified payload.
    let text = read(&s.share(4));
    let d = keyshare::armor::decode(&text).unwrap();
    let mut payload = d.payload.to_vec();
    payload[10] ^= 0x33;
    let p = s.dir.path("evil4");
    std::fs::write(&p, keyshare::armor::encode(&d.header, &payload)).unwrap();
    let shares = vec![s.share(1), s.share(2), p.clone(), s.share(5)];
    let (code, err) = s.decrypt(&s.ct(), &shares, &[]);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("share(s) 4 are corrupted"), "{err}");
    // With only two shares, the bad one can't be identified; the MAC rejects.
    let (code, err) = s.decrypt(&s.ct(), &[s.share(1), p], &[]);
    assert_eq!(code, 1);
    assert!(err.contains("authentication failed"), "{err}");
}

#[test]
fn tampered_ciphertext_is_rejected() {
    let s = Setup::new(64, &["--shares", "2"]);
    let d = keyshare::armor::decode(&read(&s.ct())).unwrap();
    for i in [0usize, 7, 30, d.payload.len() - 1] {
        let mut payload = d.payload.to_vec();
        payload[i] ^= 1;
        let p = s.dir.path(&format!("t{i}"));
        std::fs::write(&p, keyshare::armor::encode(&d.header, &payload)).unwrap();
        let (code, err) = s.decrypt(&p, &[s.share(1), s.share(2)], &[]);
        assert_eq!(code, 1);
        assert!(
            err.contains("authentication failed")
                || err.contains("not a keyshare version-2 container"),
            "{err}"
        );
    }
}

#[test]
fn shares_from_another_file_are_named() {
    let a = Setup::new(10, &["--shares", "2", "--threshold", "2"]);
    let b = Setup::new(10, &["--shares", "2", "--threshold", "2"]);
    let (code, err) = a.decrypt(&a.ct(), &[a.share(1), b.share(2)], &[]);
    assert_eq!(code, 2);
    assert!(err.contains("belongs to file"), "{err}");
}

#[test]
fn bad_arguments() {
    let t = TempDir::new();
    std::fs::write(t.path("in"), b"x").unwrap();
    let input = t.path("in");
    let prefix = t.path("p");
    for args in [
        vec![],
        vec!["frobnicate"],
        vec!["encrypt", &input],
        vec!["encrypt", "--shares", "0", &input, &prefix],
        vec![
            "encrypt",
            "--shares",
            "256",
            "--threshold",
            "2",
            &input,
            &prefix,
        ],
        vec![
            "encrypt",
            "--shares",
            "3",
            "--threshold",
            "4",
            &input,
            &prefix,
        ],
        vec!["encrypt", "--parity", "500", &input, &prefix],
        vec!["encrypt", "--shares", "x", &input, &prefix],
        vec!["encrypt", "--nope", &input, &prefix],
        vec!["decrypt", &input],
        vec!["decrypt", "--out", "o", &input],
        vec!["type"],
        vec!["check"],
    ] {
        let (code, _, _) = run(&args, "");
        assert_ne!(code, 0, "{args:?}");
    }
    assert!(!exists(&format!("{prefix}.ciphertext.txt")));
    let (code, out, _) = run(&["help"], "");
    assert_eq!(code, 0);
    assert!(out.contains("USAGE"));
}

fn body_lines(text: &str) -> Vec<String> {
    let idx = numbered(text);
    let all: Vec<&str> = text.lines().collect();
    idx.iter().map(|&i| all[i].to_string()).collect()
}

fn header_line(text: &str) -> String {
    text.lines()
        .find(|l| l.starts_with("KEYSHARE-3"))
        .unwrap()
        .to_string()
}

/// A scripted typing session: a bad header attempt, a typo fixed by typing
/// spare characters, typos that are too many for the spares typed, a line
/// retyped without spaces in lower case, and an unreadable line that is
/// skipped. The session stops as soon as it has enough lines.
#[test]
fn type_in_a_share() {
    let s = Setup::new(
        32,
        &["--shares", "3", "--threshold", "2", "--parity", "100"],
    );
    let text = read(&s.share(2));
    let lines = body_lines(&text);
    let header = header_line(&text);
    // Share payload is 34 bytes: 2 data lines + 3 parity lines (the minimum).
    assert_eq!(lines.len(), 5);
    // Line 1 up to the |, with a typo; then its first group of spares.
    let (before, spares) = lines[0].split_once(" | ").unwrap();
    let typo = |l: &str, pos: usize| -> String {
        let mut l = l.to_string();
        let ch = if &l[pos..pos + 1] == "Z" { "Y" } else { "Z" };
        l.replace_range(pos..pos + 1, ch);
        l
    };
    let wrong = typo(before, before.len() - 3);
    let first_spares = spares.split(' ').next().unwrap().to_string();
    // Line 3 with typos in 3 symbols and only one group of spares: it
    // doesn't check out, and is retyped.
    let (before3, _) = lines[2].split_once(" | ").unwrap();
    let wrong3 = typo(&typo(&typo(before3, 4), 12), 20);
    let compact = |l: &str| -> String {
        let l = l.trim_start();
        let n = l.chars().take_while(|c| c.is_ascii_digit()).count();
        l[n..].split_whitespace().collect::<String>().to_lowercase()
    };
    let script = [
        header.replacen("KEYSHARE-3 SHARE", "KEYSHARE-3 SHARE X", 1), // garbled header
        header.to_lowercase(),
        wrong,              // line 1 with a typo
        first_spares,       // its first spares fix it
        String::new(),      // line 2 unreadable: skip
        wrong3,             // line 3 with three typos
        "0000".into(),      // not enough to fix them (and wrong)
        compact(&lines[2]), // line 3 retyped: compactly, no number
    ]
    .join("\n")
        + "\n";
    let out = s.dir.path("typed");
    let (code, stdout, stderr) = run(&["type", &out], &script);
    assert_eq!(code, 0, "{stdout}{stderr}");
    assert!(stdout.contains("doesn't check out yet"), "{stdout}");
    assert_eq!(
        stdout.matches("doesn't check out yet").count(),
        3,
        "{stdout}"
    );
    assert!(stdout.contains("skipped"), "{stdout}");
    assert!(
        !stdout.contains("line 4>"),
        "asked for an unneeded line:\n{stdout}"
    );
    assert_eq!(read(&out), text, "the clean copy must equal the original");
    assert_eq!(s.decrypt(&s.ct(), &[out, s.share(3)], &[]).0, 0);
}

#[test]
fn type_in_stops_when_impossible_or_input_ends() {
    let s = Setup::new(32, &["--shares", "2", "--threshold", "2"]);
    let text = read(&s.share(1));
    let script = format!("{}\n\n\n\n\n", header_line(&text));
    let (code, stdout, stderr) = run(&["type", &s.dir.path("t1")], &script);
    assert_eq!(code, 1, "{stdout}");
    assert!(stderr.contains("readable lines"), "{stderr}");
    let (code, _, stderr) = run(
        &["type", &s.dir.path("t2")],
        &format!("{}\n", header_line(&text)),
    );
    assert_eq!(code, 2);
    assert!(stderr.contains("input ended"), "{stderr}");
    assert!(!exists(&s.dir.path("t1")) && !exists(&s.dir.path("t2")));
}

/// Typing the lines of a ciphertext out of order still works: each typed line
/// carries its number.
#[test]
fn type_in_out_of_order() {
    let s = Setup::new(100, &["--shares", "2"]);
    let text = read(&s.ct());
    let lines = body_lines(&text);
    let mut script = vec![header_line(&text)];
    // At the prompt for line 1, type line 2 first; it is saved as line 2.
    script.push(lines[1].clone());
    script.extend(lines.iter().cloned());
    let out = s.dir.path("typed-ct");
    let (code, stdout, stderr) = run(&["type", &out], &(script.join("\n") + "\n"));
    assert_eq!(code, 0, "{stdout}{stderr}");
    assert!(stdout.contains("that was line 2"), "{stdout}");
    assert_eq!(read(&out), text);
}

#[test]
fn check_reports() {
    let s = Setup::new(50, &["--shares", "2"]);
    let (code, out, _) = run(&["check", &s.ct(), &s.share(1)], "");
    assert_eq!(code, 0);
    assert_eq!(out.matches(": OK").count(), 2, "{out}");
}

/// The numbered lines of a printed file, without their numbers.
fn line_bodies(text: &str) -> Vec<String> {
    text.lines()
        .filter(|l| l.trim_start().starts_with(|c: char| c.is_ascii_digit()))
        .map(|l| l.trim_start().split_once(' ').unwrap().1.trim().to_string())
        .collect()
}

#[test]
fn recover_wizard_typed_and_loaded() {
    let s = Setup::new(300, &["--shares", "5", "--threshold", "3"]);
    let share3 = std::fs::read_to_string(s.share(3)).unwrap();
    let lines = line_bodies(&share3);
    let mut typo = lines[1].clone();
    typo.replace_range(0..1, if typo.starts_with('Z') { "Y" } else { "Z" });
    let out = s.dir.path("recovered");
    let input = [
        String::new(),
        header_line(&share3),
        String::new(),                            // skip line 1
        typo,                                     // rejected
        lines[1].to_lowercase().replace(' ', ""), // line 2, lowercase, no spaces
        lines[2].clone(),
        String::new(),               // "press Enter"
        format!("'{}'", s.share(5)), // a dragged-in file
        String::new(),
        s.ct(), // a ciphertext where a share is wanted
        s.share(1),
        s.ct(),
    ]
    .join("\n")
        + "\n";
    let (code, stdout, err) = run(&["recover", "--plain", &out], &input);
    assert_eq!(code, 0, "{stdout}{err}");
    assert!(stdout.contains("doesn't check out"), "{stdout}");
    assert!(
        stdout.contains("That is the ciphertext, not a share"),
        "{stdout}"
    );
    assert_eq!(std::fs::read(&out).unwrap(), s.plaintext);
}

#[test]
fn recover_wizard_finds_a_bad_share() {
    let s = Setup::new(300, &["--shares", "5", "--threshold", "3"]);
    // Alter share 2's bytes and print it again, with valid checksums: the
    // damage is invisible until the shares are combined.
    let text = std::fs::read_to_string(s.share(2)).unwrap();
    let mut d = keyshare::armor::decode(&text).unwrap();
    d.payload[7] ^= 0x5a;
    let bad = s.dir.path("bad2.txt");
    std::fs::write(&bad, keyshare::armor::encode(&d.header, &d.payload)).unwrap();
    let out = s.dir.path("recovered");
    let input = [
        String::new(),
        bad,
        String::new(),
        s.share(1),
        String::new(),
        s.share(3),
        s.ct(),
        "yes".into(),
        s.share(4),
        "yes".into(),
        s.share(5),
    ]
    .join("\n")
        + "\n";
    let (code, stdout, err) = run(&["recover", "--plain", &out], &input);
    assert_eq!(code, 0, "{stdout}{err}");
    assert!(stdout.contains("don't fit together"), "{stdout}");
    assert!(stdout.contains("Share(s) 2 had errors"), "{stdout}");
    assert_eq!(std::fs::read(&out).unwrap(), s.plaintext);
}

/// A share page whose header names a different share from the one inside it
/// is refused by name, rather than failing later as a duplicate share.
#[test]
fn share_whose_header_names_another_share_is_refused() {
    use keyshare::armor;
    let s = Setup::new(100, &["--shares", "3", "--threshold", "2"]);
    let one = armor::decode(&read(&s.share(1))).unwrap();
    let two = armor::decode(&read(&s.share(2))).unwrap();
    // Share 1's payload under share 2's header.
    let forged = s.dir.path("forged.txt");
    std::fs::write(&forged, armor::encode(&two.header, &one.payload)).unwrap();
    let (code, err) = s.decrypt(&s.ct(), &[s.share(1), forged.clone()], &[]);
    assert_ne!(code, 0, "{err}");
    assert!(
        err.contains("says it is share 2, but the share inside it is share 1"),
        "{err}"
    );

    // The guided recovery says so too, and lets the user go on.
    let out = s.dir.path("recovered");
    let input = [
        String::new(),
        s.share(1),
        String::new(),
        forged,
        s.share(3),
        s.ct(),
    ]
    .join("\n")
        + "\n";
    let (code, stdout, err) = run(&["recover", "--plain", &out], &input);
    assert!(
        stdout.contains("says it is share 2, but the share inside it is share 1"),
        "{stdout}{err}"
    );
    assert_eq!(code, 0, "{stdout}{err}");
    assert_eq!(std::fs::read(&out).unwrap(), s.plaintext);
}

#[test]
fn recover_wizard_rejects_wrong_pages() {
    let s = Setup::new(100, &["--shares", "3", "--threshold", "2"]);
    let other = Setup::new(100, &["--shares", "3", "--threshold", "2"]);
    let out = s.dir.path("recovered");
    let input = [
        String::new(),
        "KEYSHARE-3 SHARE this is not right".into(),
        s.share(1),
        String::new(),
        s.share(1),     // the same share again
        other.share(2), // another set
        s.share(3),
        s.ct(),
    ]
    .join("\n")
        + "\n";
    let (code, stdout, err) = run(&["recover", "--plain", &out], &input);
    assert_eq!(code, 0, "{stdout}{err}");
    assert!(stdout.contains("doesn't match the top line"), "{stdout}");
    assert!(stdout.contains("already entered share 1"), "{stdout}");
    assert!(stdout.contains("different set"), "{stdout}");
    assert_eq!(std::fs::read(&out).unwrap(), s.plaintext);
}

#[test]
fn recover_wizard_quit_writes_nothing() {
    let s = Setup::new(100, &["--shares", "3", "--threshold", "2"]);
    let out = s.dir.path("recovered");
    let (code, stdout, err) = run(&["recover", "--plain", &out], "\nquit\n");
    assert_ne!(code, 0, "{stdout}{err}");
    assert!(!std::path::Path::new(&out).exists());
}
