//! The `keyshare` command line.

use crate::armor::{self, Collector, Header, Kind, LineResult, Next, Report};
use crate::container;
use crate::error::{Error, Result};
use crate::gocompat;
use crate::rng::{OsRandom, Random};
use crate::sharing::{self, Share};
use std::collections::HashMap;
use std::io::{BufRead, Write};
use std::path::Path;
use zeroize::Zeroizing;

const USAGE: &str = "\
keyshare: encrypt a file and split its key into printable shares.

USAGE:
  keyshare encrypt [--shares N] [--threshold T] [--parity PCT] [--print] [--force] INPUT PREFIX
      Encrypts INPUT. Writes PREFIX.ciphertext.txt and PREFIX.share1.txt ...
      PREFIX.shareN.txt. With --threshold T (1 <= T <= N <= 255) any T shares
      decrypt; without it, all N are needed. --parity sets the extra
      error-correction lines (default 25%, at least 3 per block). --print also
      writes PREFIX.print.html (see print).

  keyshare decrypt --out OUTPUT [--threshold T] [--legacy] [--force] CIPHERTEXT SHARE...
      Repairs damaged lines, finds corrupted shares when there are spare
      ones, checks authenticity, and writes OUTPUT. Also reads the base64
      files of the Go version of keyshare (--threshold is optional for those;
      --legacy is needed for files from before its HMAC fix).

  keyshare recover [--plain] [OUTPUT]
      A guided, step-by-step recovery for anyone: type in (or load from
      files) the shares and the ciphertext, with every line checked as it is
      entered, then save the recovered file. Start here if you are not sure
      what to do.

  keyshare recovery-page [--force] PAGE.html
      Writes the recovery page: one HTML file that does what `keyshare
      recover` does in any web browser, offline, without this program. Keep
      a copy with the ciphertext (on a USB stick, say).

  keyshare type [--force] OUTPUT
      Type in a printed share or ciphertext line by line. Each line is checked
      as you enter it; press Enter on an unreadable line to skip it. Stops
      as soon as it has enough lines, and writes a clean copy to OUTPUT.

  keyshare check FILE...
      Reports damaged lines and whether each file is recoverable.

  keyshare repair [--force] INPUT OUTPUT
      Writes a clean, fully repaired copy of a damaged file.

  keyshare print --out PAGES.html [--force] FILE...
      Writes one print-ready HTML file in which every share and the
      ciphertext start on a new sheet, each followed by a one-page
      description of the format. Print it from a browser and hand the sheets
      out; it holds every share you give it, so delete it after printing.

  keyshare spec
      Prints the one-page description of the format, for recovering a file
      without this program.

Output files are created with mode 0600, and existing files are only
overwritten with --force.
";

/// Standard streams, so tests can drive the CLI.
pub struct Io<'a> {
    pub stdin: &'a mut dyn BufRead,
    pub stdout: &'a mut dyn Write,
    pub stderr: &'a mut dyn Write,
}

struct Args {
    flags: HashMap<String, String>,
    positional: Vec<String>,
}

fn parse_args(args: &[String], valued: &[&str], boolean: &[&str]) -> Result<Args> {
    let mut flags = HashMap::new();
    let mut positional = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--" {
            positional.extend(it.by_ref().cloned());
            break;
        }
        let Some(name) = a
            .strip_prefix("--")
            .or_else(|| a.strip_prefix('-'))
            .filter(|n| !n.is_empty())
        else {
            positional.push(a.clone());
            continue;
        };
        let (name, inline) = match name.split_once('=') {
            Some((n, v)) => (n, Some(v.to_string())),
            None => (name, None),
        };
        let name = if name == "count" { "shares" } else { name }; // the Go flag name
        let name = if name == "o" { "out" } else { name };
        if valued.contains(&name) {
            let v = match inline {
                Some(v) => v,
                None => it
                    .next()
                    .cloned()
                    .ok_or_else(|| Error::Invalid(format!("--{name} needs a value")))?,
            };
            flags.insert(name.to_string(), v);
        } else if boolean.contains(&name) && inline.is_none() {
            flags.insert(name.to_string(), String::new());
        } else {
            return Err(Error::Invalid(format!("unknown option --{name}")));
        }
    }
    Ok(Args { flags, positional })
}

impl Args {
    fn has(&self, f: &str) -> bool {
        self.flags.contains_key(f)
    }

    fn num(&self, f: &str, default: usize) -> Result<usize> {
        match self.flags.get(f) {
            None => Ok(default),
            Some(v) => v
                .parse()
                .map_err(|_| Error::Invalid(format!("--{f}: {v} is not a number"))),
        }
    }
}

/// Writes a file with mode 0600, refusing to overwrite unless `force`.
///
/// The data always goes into a newly created file, so it is never written
/// into an existing file (whose mode might be wider) or through a symlink.
/// Without `force`, that is `path` itself, created exclusively (which also
/// fails on an existing symlink). With `force`, it is a temporary file in the
/// same directory, renamed over `path`: that replaces a symlink rather than
/// following it. If writing fails, the partial file is removed.
pub(crate) fn write_file(path: &str, data: &[u8], force: bool) -> Result<()> {
    let target = Path::new(path);
    if !force {
        let f = create_new_0600(target).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                Error::Invalid(format!("{path} already exists (use --force to overwrite)"))
            } else {
                Error::Invalid(format!("{path}: {e}"))
            }
        })?;
        return fill(f, target, data);
    }
    let dir = match target.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    let name = target
        .file_name()
        .ok_or_else(|| Error::Invalid(format!("{path}: not a file name")))?
        .to_string_lossy();
    let mut attempt = 0u32;
    let (tmp, f) = loop {
        let tmp = dir.join(format!(
            ".{name}.keyshare-{}-{attempt}.tmp",
            std::process::id()
        ));
        match create_new_0600(&tmp) {
            Ok(f) => break (tmp, f),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && attempt < 100 => {
                attempt += 1
            }
            Err(e) => return Err(Error::Invalid(format!("{}: {e}", tmp.display()))),
        }
    };
    fill(f, &tmp, data)?;
    std::fs::rename(&tmp, target).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        Error::Invalid(format!("{path}: {e}"))
    })
}

fn create_new_0600(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

/// Writes and syncs `data` to the new file `f` at `path`; removes the file if
/// that fails, so no partial output is left behind.
fn fill(mut f: std::fs::File, path: &Path, data: &[u8]) -> Result<()> {
    let r = f.write_all(data).and_then(|()| f.sync_all());
    drop(f);
    r.map_err(|e| {
        let _ = std::fs::remove_file(path);
        Error::Invalid(format!("{}: {e}", path.display()))
    })
}

fn read_file(path: &str) -> Result<Zeroizing<Vec<u8>>> {
    std::fs::read(path)
        .map(Zeroizing::new)
        .map_err(|e| Error::Invalid(format!("{path}: {e}")))
}

/// A file as loaded from disk.
pub(crate) enum Loaded {
    /// A KEYSHARE-3 file, repaired.
    Armored(armor::Decoded),
    /// A base64 file from the Go version.
    Go(Zeroizing<Vec<u8>>),
}

pub(crate) fn load(path: &str) -> Result<Loaded> {
    let raw = read_file(path)?;
    let text =
        std::str::from_utf8(&raw).map_err(|_| Error::Format(format!("{path}: not a text file")))?;
    if armor::is_armored(text) {
        return armor::decode(text)
            .map(Loaded::Armored)
            .map_err(|e| match e {
                Error::Format(m) => Error::Format(format!("{path}: {m}")),
                Error::Unrecoverable(m) => Error::Unrecoverable(format!("{path}: {m}")),
                e => e,
            });
    }
    crate::base64::decode(text)
        .map(|b| Loaded::Go(Zeroizing::new(b)))
        .ok_or_else(|| {
            Error::Format(format!(
                "{path}: neither a KEYSHARE-3 file nor a base64 file"
            ))
        })
}

fn list(v: &[usize]) -> String {
    v.iter()
        .map(|n| n.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

pub(crate) fn describe_report(path: &str, r: &Report) -> Option<String> {
    let mut parts = Vec::new();
    if !r.missing.is_empty() {
        parts.push(format!("rebuilt unreadable line(s) {}", list(&r.missing)));
    }
    if !r.corrected.is_empty() {
        parts.push(format!("corrected wrong line(s) {}", list(&r.corrected)));
    }
    (!parts.is_empty()).then(|| format!("{path}: {}", parts.join("; ")))
}

/// Runs the command line. Returns the process exit code.
pub fn run(args: &[String], io: &mut Io) -> i32 {
    let Some((cmd, rest)) = args.split_first() else {
        let _ = write!(io.stderr, "{USAGE}");
        return 2;
    };
    let result = match cmd.as_str() {
        "encrypt" => encrypt(rest, io, &mut OsRandom),
        "decrypt" => decrypt(rest, io),
        "type" => type_in(rest, io),
        "recover" => crate::recover::recover(rest, io),
        "recovery-page" => recovery_page(rest, io),
        "check" => check(rest, io),
        "repair" => repair(rest, io),
        "print" => print_pages(rest, io),
        "spec" => {
            let _ = write!(io.stdout, "{}", crate::spec::TEXT);
            return 0;
        }
        "help" | "--help" | "-h" | "-help" => {
            let _ = write!(io.stdout, "{USAGE}");
            return 0;
        }
        other => Err(Error::Invalid(format!(
            "unknown command {other:?}; see keyshare help"
        ))),
    };
    match result {
        Ok(code) => code,
        Err(e) => {
            let _ = writeln!(io.stderr, "keyshare: {e}");
            if matches!(e, Error::Invalid(_)) { 2 } else { 1 }
        }
    }
}

/// `encrypt`, with the random source injectable for tests.
pub fn encrypt(args: &[String], io: &mut Io, rng: &mut dyn Random) -> Result<i32> {
    let a = parse_args(
        args,
        &["shares", "threshold", "parity"],
        &["force", "print"],
    )?;
    let [input, prefix] = a.positional.as_slice() else {
        return Err(Error::Invalid(
            "usage: keyshare encrypt [options] INPUT PREFIX".into(),
        ));
    };
    let n = a.num("shares", 4)?;
    let t = a.num("threshold", 0)?;
    let pct = u32::try_from(a.num("parity", armor::DEFAULT_PARITY_PERCENT as usize)?)
        .map_err(|_| Error::Invalid("--parity is too large".into()))?;
    if pct > armor::MAX_PARITY_PERCENT {
        return Err(Error::Invalid(format!(
            "--parity can be at most {}",
            armor::MAX_PARITY_PERCENT
        )));
    }
    if n == 0 || n > sharing::MAX_SHARES {
        return Err(Error::Invalid(format!(
            "--shares must be between 1 and {}",
            sharing::MAX_SHARES
        )));
    }
    if t > n {
        return Err(Error::Invalid("--threshold can't exceed --shares".into()));
    }
    let ct_path = format!("{prefix}.ciphertext.txt");
    let print_path = format!("{prefix}.print.html");
    let share_paths: Vec<String> = (1..=n).map(|i| format!("{prefix}.share{i}.txt")).collect();
    if !a.has("force") {
        let print = a.has("print").then_some(&print_path);
        for p in std::iter::once(&ct_path).chain(&share_paths).chain(print) {
            if Path::new(p).exists() {
                return Err(Error::Invalid(format!(
                    "{p} already exists (use --force to overwrite)"
                )));
            }
        }
    }

    let plaintext = read_file(input)?;
    let (sealed, material, id) = container::seal(&plaintext, rng)?;
    let shares = if t == 0 {
        sharing::split_xor(&material, n, rng)?
    } else {
        sharing::split_shamir(&material, t, n, rng)?
    };
    let effective_t = if t == 0 { n } else { t };

    let ct_header = Header::new(Kind::Ciphertext, id, sealed.len(), pct)?;
    write_file(
        &ct_path,
        armor::encode(&ct_header, &sealed).as_bytes(),
        a.has("force"),
    )?;
    let mut share_lines = 0;
    let mut share_headers = Vec::new();
    for (i, (share, path)) in shares.iter().zip(&share_paths).enumerate() {
        let kind = Kind::Share {
            x: (i + 1) as u8,
            n: n as u8,
            t: effective_t as u8,
        };
        let h = Header::new(kind, id, share.bytes.len(), pct)?;
        share_lines = h.total_lines();
        let text = Zeroizing::new(armor::encode(&h, &share.bytes));
        write_file(path, text.as_bytes(), a.has("force"))?;
        share_headers.push(h);
    }
    if a.has("print") {
        let mut items: Vec<(&Header, &[u8])> = vec![(&ct_header, &sealed)];
        items.extend(
            share_headers
                .iter()
                .zip(&shares)
                .map(|(h, s)| (h, &s.bytes[..])),
        );
        let doc = Zeroizing::new(crate::print::html(&items));
        write_file(&print_path, doc.as_bytes(), a.has("force"))?;
        writeln!(
            io.stdout,
            "Wrote {print_path}: it holds every share, so delete it after printing."
        )?;
    }
    writeln!(
        io.stdout,
        "Wrote {ct_path} ({} lines) and {n} shares of {share_lines} lines each ({}).\nFile id {}.",
        ct_header.total_lines(),
        if t == 0 {
            format!("all {n} needed")
        } else {
            format!("any {t} decrypt")
        },
        armor::format_id(&id)
    )?;
    Ok(0)
}

fn decrypt(args: &[String], io: &mut Io) -> Result<i32> {
    let a = parse_args(args, &["out", "threshold"], &["legacy", "force"])?;
    let Some(out) = a.flags.get("out") else {
        return Err(Error::Invalid("decrypt needs --out OUTPUT".into()));
    };
    let Some((ct_path, share_paths)) = a.positional.split_first() else {
        return Err(Error::Invalid(
            "usage: keyshare decrypt --out OUTPUT CIPHERTEXT SHARE...".into(),
        ));
    };
    if share_paths.is_empty() {
        return Err(Error::Invalid("no share files given".into()));
    }

    let ciphertext = load(ct_path)?;
    let ct_id = match &ciphertext {
        Loaded::Armored(d) => {
            if d.header.kind != Kind::Ciphertext {
                return Err(Error::Invalid(format!(
                    "{ct_path} is a share, not a ciphertext"
                )));
            }
            if let Some(m) = describe_report(ct_path, &d.report) {
                writeln!(io.stderr, "{m}")?;
            }
            Some(d.header.id)
        }
        Loaded::Go(_) => None,
    };

    let mut shares = Vec::new();
    let mut header_t: Option<usize> = None;
    for p in share_paths {
        match load(p)? {
            Loaded::Armored(d) => {
                let Kind::Share { x, t, .. } = d.header.kind else {
                    return Err(Error::Invalid(format!("{p} is a ciphertext, not a share")));
                };
                if let Some(m) = sharing::number_mismatch(x, &d.payload) {
                    return Err(Error::Invalid(format!("{p}: {m}")));
                }
                if let Some(id) = ct_id
                    && d.header.id != id
                {
                    return Err(Error::Invalid(format!(
                        "{p} belongs to file {}, but the ciphertext is file {}",
                        armor::format_id(&d.header.id),
                        armor::format_id(&id)
                    )));
                }
                if header_t.is_some_and(|h| h != t as usize) {
                    return Err(Error::Invalid(format!(
                        "{p} has a different threshold from the other shares"
                    )));
                }
                header_t = Some(t as usize);
                if let Some(m) = describe_report(p, &d.report) {
                    writeln!(io.stderr, "{m}")?;
                }
                shares.push(Share::from_bytes(d.payload.to_vec())?);
            }
            Loaded::Go(b) => shares.push(Share::from_bytes(b.to_vec())?),
        }
    }
    let threshold = match a.flags.get("threshold") {
        Some(_) => Some(a.num("threshold", 0)?).filter(|&t| t > 0),
        None => header_t,
    };
    let combined = sharing::combine(&shares, threshold)?;
    if !combined.bad_shares.is_empty() {
        writeln!(
            io.stderr,
            "share(s) {} are corrupted; recovered the key from the others",
            combined
                .bad_shares
                .iter()
                .map(|x| x.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        )?;
    }

    let plaintext = match &ciphertext {
        Loaded::Armored(d) => container::open(&d.payload, &combined.secret)?,
        Loaded::Go(blob) => {
            if a.has("legacy") {
                writeln!(
                    io.stderr,
                    "warning: --legacy accepts old Go files whose integrity can't be verified"
                )?;
            }
            gocompat::open(blob, &combined.secret, a.has("legacy"))?
        }
    };
    write_file(out, &plaintext, a.has("force"))?;
    writeln!(
        io.stdout,
        "Decrypted {ct_path} to {out} ({} bytes).",
        plaintext.len()
    )?;
    Ok(0)
}

pub(crate) fn read_line(io: &mut Io, prompt: &str) -> Result<String> {
    write!(io.stdout, "{prompt}")?;
    io.stdout.flush()?;
    let mut s = String::new();
    if io.stdin.read_line(&mut s)? == 0 {
        return Err(Error::Invalid(
            "input ended before the file was complete".into(),
        ));
    }
    Ok(s)
}

/// Interactively collects a printed file. Returns its header and payload.
pub fn transcribe(io: &mut Io) -> Result<(Header, Zeroizing<Vec<u8>>, Report)> {
    writeln!(
        io.stdout,
        "Type the line that starts with KEYSHARE-3 (at the top or the bottom of the page)."
    )?;
    let header = loop {
        let line = read_line(io, "header> ")?;
        if line.trim().is_empty() {
            continue;
        }
        match Header::parse(&line) {
            Ok(h) => break h,
            Err(e) => writeln!(
                io.stdout,
                "  {e}. Retype it, or try the copy at the other end of the page."
            )?,
        }
    };
    writeln!(
        io.stdout,
        "  OK: {}. {} lines in blocks of {} data + {} parity lines.\n  \
         Type each line as asked, up to the |; press Enter to skip a line you can't read.",
        header.description(),
        header.total_lines(),
        header.block_data,
        header.block_parity
    )?;
    let mut c = Collector::new(header.clone());
    // A line that didn't check out, to be continued with spare characters.
    let mut pending: Option<(usize, String)> = None;
    loop {
        match c.next() {
            Next::Done => break,
            Next::Impossible { block, have, need } => {
                let (start, k) = header.block(block);
                return Err(Error::Unrecoverable(format!(
                    "lines {}-{} have only {have} readable lines; {need} are needed",
                    start + 1,
                    start + k + header.block_parity
                )));
            }
            Next::Line(i) => {
                let line = read_line(io, &format!("line {}> ", i + 1))?;
                let t = line.trim();
                if t.is_empty() || t == "?" {
                    c.skip(i);
                    pending = None;
                    writeln!(io.stdout, "  skipped")?;
                    continue;
                }
                let prev = pending.take().filter(|(j, _)| *j == i).map(|(_, p)| p);
                let text = armor::continue_line(prev.as_deref(), t);
                let result = c.offer(i, &text);
                let found = match result {
                    LineResult::ChecksumMismatch => c.locate(&text),
                    _ => None,
                };
                match result {
                    LineResult::Accepted(j) if j == i => writeln!(io.stdout, "  ok")?,
                    LineResult::Accepted(j) => {
                        writeln!(io.stdout, "  that was line {}; saved it", j + 1)?
                    }
                    LineResult::Malformed => {
                        pending = prev.map(|p| (i, p));
                        writeln!(
                            io.stdout,
                            "  expected 32 data characters and 6 check characters (then, if asked, the characters after the |). Retype it, or press Enter to skip."
                        )?
                    }
                    LineResult::ChecksumMismatch if found.is_some_and(|j| c.has(j)) => writeln!(
                        io.stdout,
                        "  that is line {}, already typed; this one is line {}",
                        found.unwrap_or(i) + 1,
                        i + 1
                    )?,
                    LineResult::ChecksumMismatch if found.is_some() => {
                        let j = found.unwrap_or(i);
                        let yes = read_line(
                            io,
                            &format!(
                                "  not line {}, but it matches line {}. Save it as line {}? [Y/n] ",
                                i + 1,
                                j + 1,
                                j + 1
                            ),
                        )?;
                        let yes = yes.trim();
                        if yes.is_empty()
                            || yes.eq_ignore_ascii_case("y")
                            || yes.eq_ignore_ascii_case("yes")
                        {
                            c.offer(j, &text);
                            writeln!(io.stdout, "  saved as line {}", j + 1)?
                        } else {
                            writeln!(io.stdout, "  not saved")?
                        }
                    }
                    LineResult::ChecksumMismatch => {
                        if armor::typed_chars(&text) < armor::LINE_CHARS + armor::SPARE_CHARS {
                            pending = Some((i, text));
                            writeln!(
                                io.stdout,
                                "  doesn't check out yet (probably a typo). Type the characters after the | on that line, a group at a time, until it does; or retype it, or press Enter to skip."
                            )?
                        } else {
                            writeln!(
                                io.stdout,
                                "  doesn't check out, even with all the characters after the |. Retype it, or press Enter to skip."
                            )?
                        }
                    }
                }
            }
        }
    }
    let (payload, report) = c.finish()?;
    Ok((header, payload, report))
}

fn type_in(args: &[String], io: &mut Io) -> Result<i32> {
    let a = parse_args(args, &[], &["force"])?;
    let [out] = a.positional.as_slice() else {
        return Err(Error::Invalid(
            "usage: keyshare type [--force] OUTPUT".into(),
        ));
    };
    if !a.has("force") && Path::new(out).exists() {
        return Err(Error::Invalid(format!(
            "{out} already exists (use --force to overwrite)"
        )));
    }
    let (header, payload, report) = transcribe(io)?;
    let text = Zeroizing::new(armor::encode(&header, &payload));
    write_file(out, text.as_bytes(), a.has("force"))?;
    if let Some(m) = describe_report(out, &report) {
        writeln!(io.stdout, "{m}")?;
    }
    writeln!(io.stdout, "Wrote a clean copy to {out}.")?;
    Ok(0)
}

/// The offline recovery page (`web/recover.html`, built by `web/build.sh`).
const RECOVERY_PAGE: &str = include_str!("../web/recover.html");

fn recovery_page(args: &[String], io: &mut Io) -> Result<i32> {
    let a = parse_args(args, &[], &["force"])?;
    let [out] = a.positional.as_slice() else {
        return Err(Error::Invalid(
            "usage: keyshare recovery-page [--force] PAGE.html".into(),
        ));
    };
    write_file(out, RECOVERY_PAGE.as_bytes(), a.has("force"))?;
    writeln!(
        io.stdout,
        "Wrote {out}. Open it in any web browser to recover a file; it works offline.\n\
         Keep a copy with the ciphertext."
    )?;
    Ok(0)
}

fn check(args: &[String], io: &mut Io) -> Result<i32> {
    let a = parse_args(args, &[], &[])?;
    if a.positional.is_empty() {
        return Err(Error::Invalid("usage: keyshare check FILE...".into()));
    }
    let mut code = 0;
    for p in &a.positional {
        match load(p) {
            Ok(Loaded::Armored(d)) => {
                let what = d.header.description();
                match describe_report(p, &d.report) {
                    None => writeln!(
                        io.stdout,
                        "{p}: OK ({what}, {} lines)",
                        d.header.total_lines()
                    )?,
                    Some(m) => writeln!(io.stdout, "{m} -- recoverable ({what})")?,
                }
            }
            Ok(Loaded::Go(b)) => writeln!(
                io.stdout,
                "{p}: base64 file from the Go version ({} bytes; no error correction)",
                b.len()
            )?,
            Err(e) => {
                writeln!(io.stdout, "{p}: NOT recoverable: {e}")?;
                code = 1;
            }
        }
    }
    Ok(code)
}

fn print_pages(args: &[String], io: &mut Io) -> Result<i32> {
    let a = parse_args(args, &["out"], &["force"])?;
    let Some(out) = a.flags.get("out") else {
        return Err(Error::Invalid("print needs --out PAGES.html".into()));
    };
    if a.positional.is_empty() {
        return Err(Error::Invalid(
            "usage: keyshare print --out PAGES.html FILE...".into(),
        ));
    }
    let mut decoded = Vec::new();
    for p in &a.positional {
        match load(p)? {
            Loaded::Armored(d) => {
                if let Some(m) = describe_report(p, &d.report) {
                    writeln!(io.stderr, "{m}")?;
                }
                decoded.push(d);
            }
            Loaded::Go(_) => {
                return Err(Error::Invalid(format!(
                    "{p} is a Go-version file; decrypt and re-encrypt it first"
                )));
            }
        }
    }
    if let Some(d) = decoded.iter().find(|d| d.header.id != decoded[0].header.id) {
        writeln!(
            io.stderr,
            "warning: these files belong to different encryptions ({} and {})",
            armor::format_id(&decoded[0].header.id),
            armor::format_id(&d.header.id)
        )?;
    }
    let items: Vec<(&Header, &[u8])> = decoded
        .iter()
        .map(|d| (&d.header, &d.payload[..]))
        .collect();
    let doc = Zeroizing::new(crate::print::html(&items));
    write_file(out, doc.as_bytes(), a.has("force"))?;
    let shares = decoded
        .iter()
        .filter(|d| matches!(d.header.kind, Kind::Share { .. }))
        .count();
    writeln!(
        io.stdout,
        "Wrote {out} ({} item(s), each followed by the format page).",
        items.len()
    )?;
    if shares > 1 {
        writeln!(
            io.stdout,
            "It holds {shares} shares; delete it after printing."
        )?;
    }
    Ok(0)
}

fn repair(args: &[String], io: &mut Io) -> Result<i32> {
    let a = parse_args(args, &[], &["force"])?;
    let [input, out] = a.positional.as_slice() else {
        return Err(Error::Invalid(
            "usage: keyshare repair [--force] INPUT OUTPUT".into(),
        ));
    };
    let Loaded::Armored(d) = load(input)? else {
        return Err(Error::Invalid(format!(
            "{input} is a Go-version base64 file, which has no error correction"
        )));
    };
    let text = Zeroizing::new(armor::encode(&d.header, &d.payload));
    write_file(out, text.as_bytes(), a.has("force"))?;
    match describe_report(input, &d.report) {
        Some(m) => writeln!(io.stdout, "{m}\nWrote a clean copy to {out}.")?,
        None => writeln!(io.stdout, "{input} had no damage; wrote a copy to {out}.")?,
    }
    Ok(0)
}
