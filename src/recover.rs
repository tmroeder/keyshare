//! `keyshare recover`: a guided recovery for someone who has never used
//! keyshare, for example a family member working from printed pages.
//!
//! It asks for the shares first (they say how many are needed), then the
//! ciphertext, then where to save the result. Each page can be typed in line
//! by line, with every line checked as it is entered, or loaded from a file.
//! Nothing is written until the file has been recovered and authenticated.

use crate::armor::{self, Collector, Header, Kind, LineResult, Next, Report};
use crate::cli::{Io, Loaded, describe_report, load, read_line, write_file};
use crate::container::{self, Id};
use crate::error::{Error, Result};
use crate::sharing::{self, Share};
use std::io::IsTerminal;
use std::path::Path;
use zeroize::Zeroizing;

/// Colors and screen clearing, only on a terminal.
#[derive(Clone, Copy)]
struct Style {
    color: bool,
}

impl Style {
    fn paint(&self, code: &str, s: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }
    fn good(&self, s: &str) -> String {
        self.paint("1;32", s)
    }
    fn bad(&self, s: &str) -> String {
        self.paint("1;31", s)
    }
    fn bold(&self, s: &str) -> String {
        self.paint("1", s)
    }
    fn dim(&self, s: &str) -> String {
        self.paint("2", s)
    }
    fn tick(&self) -> String {
        self.good("✓")
    }
    fn cross(&self) -> String {
        self.bad("✗")
    }
    fn clear(&self, io: &mut Io) -> Result<()> {
        if self.color {
            write!(io.stdout, "\x1b[2J\x1b[H")?;
        } else {
            writeln!(io.stdout)?;
        }
        Ok(())
    }
}

/// What the person has said so far.
struct Session {
    style: Style,
    id: Option<Id>,
    /// Shares needed (the T of the shares).
    need: Option<usize>,
    /// Shares in all (the N of the shares).
    total: Option<usize>,
    /// The shares collected, with their numbers.
    shares: Vec<(u8, Share)>,
}

/// Reads a line; `quit` (or end of input) stops the recovery.
fn ask(io: &mut Io, prompt: &str) -> Result<String> {
    let line = read_line(io, prompt)?;
    let t = line.trim();
    if t.eq_ignore_ascii_case("quit") || t.eq_ignore_ascii_case("exit") {
        return Err(Error::Invalid(
            "recovery stopped; nothing was written".into(),
        ));
    }
    Ok(t.to_string())
}

/// A file path, if the input names an existing file. Handles the quoting and
/// escaping that terminals add when a file is dragged onto the window.
fn as_path(input: &str) -> Option<String> {
    let mut s = input.trim().to_string();
    for q in ['\'', '"'] {
        if s.len() >= 2 && s.starts_with(q) && s.ends_with(q) {
            s = s[1..s.len() - 1].to_string();
        }
    }
    let s = s.replace("\\ ", " ");
    let s = match (s.strip_prefix("~/"), std::env::var("HOME")) {
        (Some(rest), Ok(home)) => format!("{home}/{rest}"),
        _ => s,
    };
    Path::new(&s).is_file().then_some(s)
}

/// Which kind of page is wanted.
#[derive(Clone, Copy, PartialEq)]
enum Want {
    Share,
    Ciphertext,
}

impl Session {
    /// Why a header can't be used here, if it can't.
    fn reject(&self, want: Want, h: &Header) -> Option<String> {
        match (want, h.kind) {
            (Want::Share, Kind::Ciphertext) => {
                return Some(
                    "That is the ciphertext, not a share. We need the shares first; \
                     the ciphertext comes next."
                        .into(),
                );
            }
            (Want::Ciphertext, Kind::Share { x, .. }) => {
                return Some(format!(
                    "That is share {x}, not the ciphertext. The ciphertext's top line \
                     says KEYSHARE-3 CIPHERTEXT."
                ));
            }
            _ => {}
        }
        if let Some(id) = self.id
            && h.id != id
        {
            return Some(format!(
                "That page belongs to a different set (file id {}), but the pages so far \
                 have file id {}. Look for pages marked {}.",
                armor::format_id(&h.id),
                armor::format_id(&id),
                armor::format_id(&id)
            ));
        }
        if let Kind::Share { x, t, .. } = h.kind {
            if self.shares.iter().any(|(y, _)| *y == x) {
                return Some(format!(
                    "You have already entered share {x}. Please use a different share."
                ));
            }
            if self.need.is_some_and(|need| need != t as usize) {
                return Some(
                    "That share says a different number of shares is needed than the others; \
                     it is probably from a different set."
                        .into(),
                );
            }
        }
        None
    }

    fn remember(&mut self, h: &Header) {
        self.id = Some(h.id);
        if let Kind::Share { n, t, .. } = h.kind {
            self.need = Some(t as usize);
            self.total = Some(n as usize);
        }
    }

    /// Gets one page, typed in or loaded from a file.
    fn get_page(&mut self, io: &mut Io, want: Want) -> Result<(Header, Zeroizing<Vec<u8>>)> {
        let st = self.style;
        loop {
            let input = ask(io, &format!("{} ", st.bold(">")))?;
            if input.is_empty() {
                continue;
            }
            if let Some(path) = as_path(&input) {
                match load(&path) {
                    Ok(Loaded::Armored(d)) => {
                        if let Some(why) = self.reject(want, &d.header) {
                            writeln!(io.stdout, "  {} {why}", st.cross())?;
                            continue;
                        }
                        if let Some(why) = number_mismatch(&d.header, &d.payload) {
                            writeln!(io.stdout, "  {} {why}", st.cross())?;
                            continue;
                        }
                        if let Some(m) = describe_report(&path, &d.report) {
                            writeln!(io.stdout, "  {}", st.dim(&m))?;
                        }
                        writeln!(
                            io.stdout,
                            "  {} Loaded {}.",
                            st.tick(),
                            d.header.description()
                        )?;
                        self.remember(&d.header);
                        return Ok((d.header, d.payload));
                    }
                    Ok(Loaded::Go(_)) => writeln!(
                        io.stdout,
                        "  {} That file is from the older Go version of keyshare. Use \
                         `keyshare decrypt` for those files instead.",
                        st.cross()
                    )?,
                    Err(e) => writeln!(io.stdout, "  {} Couldn't use that file: {e}", st.cross())?,
                }
                continue;
            }
            match Header::parse(&input) {
                Err(e) => {
                    writeln!(
                        io.stdout,
                        "  {} That doesn't match the top line of a page ({e}).\n    \
                         Type the whole line that starts with KEYSHARE-3, exactly as printed.\n    \
                         If it's hard to read, try the copy of it at the bottom of the page.",
                        st.cross()
                    )?;
                }
                Ok(h) => {
                    if let Some(why) = self.reject(want, &h) {
                        writeln!(io.stdout, "  {} {why}", st.cross())?;
                        continue;
                    }
                    // Remember the page's set only once it is complete: a page
                    // given up on must not pin the session to its set.
                    if let Some((payload, _)) = type_lines(io, st, &h)? {
                        if let Some(why) = number_mismatch(&h, &payload) {
                            writeln!(io.stdout, "\n  {} {why}", st.cross())?;
                        } else {
                            self.remember(&h);
                            return Ok((h, payload));
                        }
                    }
                    writeln!(
                        io.stdout,
                        "\nType the top line of another page, or the path of a file:"
                    )?;
                }
            }
        }
    }
}

/// Why a share page can't be used because the share inside it is not the one
/// its header names, if so.
fn number_mismatch(h: &Header, payload: &[u8]) -> Option<String> {
    let Kind::Share { x, .. } = h.kind else {
        return None;
    };
    let m = sharing::number_mismatch(x, payload)?;
    Some(format!(
        "That page can't be used: {m}. Please use a different share."
    ))
}

/// A row of marks, one per line: read, skipped, or not yet asked.
fn progress(st: Style, c: &Collector) -> String {
    let marks: String = c
        .status()
        .iter()
        .map(|s| match s {
            Some(true) => st.good("■"),
            Some(false) => st.bad("·"),
            None => st.dim("□"),
        })
        .collect();
    if c.status().len() <= 60 {
        marks
    } else {
        let read = c.status().iter().filter(|s| **s == Some(true)).count();
        format!("{read} of {} lines read", c.status().len())
    }
}

/// Types in the lines of the page with header `h`. `None` if the page can't
/// be recovered from what was readable.
fn type_lines(io: &mut Io, st: Style, h: &Header) -> Result<Option<(Zeroizing<Vec<u8>>, Report)>> {
    writeln!(
        io.stdout,
        "  {} This is {}.\n\n\
         Now type the numbered lines, one at a time, up to the | on each line. You\n\
         can leave out the spaces, and upper or lower case both work. If a line\n\
         doesn't check out, you'll be asked for some of the characters after its |,\n\
         which fix typos. If a few characters are smudged, type the line anyway\n\
         with your best guess: those characters fix mistakes too. Press Enter to\n\
         skip a line only if you can't read most of it: the page has spare lines\n\
         to make up for it. You won't always need every line; it stops as soon as\n\
         it has enough.\n",
        st.tick(),
        h.description()
    )?;
    let mut c = Collector::new(h.clone());
    // A line that didn't check out, to be continued with spare characters.
    let mut pending: Option<(usize, String)> = None;
    loop {
        match c.next() {
            Next::Done => break,
            Next::Impossible { block, have, need } => {
                let (start, k) = h.block(block);
                writeln!(
                    io.stdout,
                    "\n  {} Lines {}-{} don't have enough readable lines ({have} of the {need} needed),\n    \
                     so this page can't be recovered. Another share (or another copy of\n    \
                     this page) will be needed.",
                    st.cross(),
                    start + 1,
                    start + k + h.block_parity,
                )?;
                return Ok(None);
            }
            Next::Line(i) => {
                let left = c.still_needed();
                writeln!(
                    io.stdout,
                    "{}  {}",
                    progress(st, &c),
                    st.dim(&format!(
                        "{left} more good line{} needed",
                        if left == 1 { "" } else { "s" }
                    ))
                )?;
                let t = ask(io, &format!("line {}> ", i + 1))?;
                if t.is_empty() || t == "?" {
                    c.skip(i);
                    pending = None;
                    writeln!(io.stdout, "  skipped line {}", i + 1)?;
                    continue;
                }
                let prev = pending.take().filter(|(j, _)| *j == i).map(|(_, p)| p);
                let text = armor::continue_line(prev.as_deref(), &t);
                let result = c.offer(i, &text);
                let found = match result {
                    LineResult::ChecksumMismatch => c.locate(&text),
                    _ => None,
                };
                match result {
                    LineResult::Accepted(j) if j == i => writeln!(io.stdout, "  {}", st.tick())?,
                    LineResult::Accepted(j) => writeln!(
                        io.stdout,
                        "  {} That was line {}, not line {}; saved it as line {}.",
                        st.tick(),
                        j + 1,
                        i + 1,
                        j + 1
                    )?,
                    LineResult::Malformed => {
                        pending = prev.map(|p| (i, p));
                        writeln!(
                            io.stdout,
                            "  {} That isn't a whole line: each line has 8 groups of 4 characters,\n    \
                             then a group of 6, before the |. Retype it, or press Enter to skip it.",
                            st.cross()
                        )?
                    }
                    LineResult::ChecksumMismatch if found.is_some_and(|j| c.has(j)) => {
                        let j = found.unwrap_or(i);
                        writeln!(
                            io.stdout,
                            "  {} That is line {}, which you have already typed. This one is line {}.",
                            st.cross(),
                            j + 1,
                            i + 1
                        )?
                    }
                    LineResult::ChecksumMismatch if found.is_some() => {
                        let j = found.unwrap_or(i);
                        let yes = ask(
                            io,
                            &format!(
                                "  That isn't line {}, but it matches line {}. Did you mean line {}? [Y/n] ",
                                i + 1,
                                j + 1,
                                j + 1
                            ),
                        )?;
                        if yes.is_empty()
                            || yes.eq_ignore_ascii_case("y")
                            || yes.eq_ignore_ascii_case("yes")
                        {
                            c.offer(j, &text);
                            writeln!(io.stdout, "  {} Saved it as line {}.", st.tick(), j + 1)?
                        } else {
                            writeln!(
                                io.stdout,
                                "  Not saved. Type line {} again, or press Enter to skip it.",
                                i + 1
                            )?
                        }
                    }
                    LineResult::ChecksumMismatch => {
                        if armor::typed_chars(&text) < armor::LINE_CHARS + armor::SPARE_CHARS {
                            pending = Some((i, text));
                            writeln!(
                                io.stdout,
                                "  {} That line doesn't check out yet, so something was mistyped.\n    \
                                 Type the characters after the | on that line, a group at a time:\n    \
                                 they fix typos, and it stops as soon as the line checks out.\n    \
                                 (Or retype the whole line, or press Enter to skip it.)",
                                st.cross()
                            )?
                        } else {
                            writeln!(
                                io.stdout,
                                "  {} That line doesn't check out, even with all the characters\n    \
                                 after the |. Look again closely and retype it, or press Enter\n    \
                                 to skip it.",
                                st.cross()
                            )?
                        }
                    }
                }
            }
        }
    }
    let (payload, report) = c.finish()?;
    writeln!(io.stdout, "{}", progress(st, &c))?;
    if !report.missing.is_empty() {
        writeln!(
            io.stdout,
            "  {} Rebuilt the lines that were skipped.",
            st.tick()
        )?;
    }
    Ok(Some((payload, report)))
}

fn share_list(s: &Session) -> String {
    let mut xs: Vec<u8> = s.shares.iter().map(|(x, _)| *x).collect();
    xs.sort_unstable();
    xs.iter()
        .map(|x| x.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Asks for one more share.
fn add_share(io: &mut Io, s: &mut Session) -> Result<()> {
    let st = s.style;
    st.clear(io)?;
    writeln!(io.stdout, "{}\n", st.bold("Step 1 of 3: the shares"))?;
    match (s.need, s.total) {
        (Some(need), Some(total)) => writeln!(
            io.stdout,
            "Shares entered so far: {} ({} of the {need} needed; {total} were made).\n",
            if s.shares.is_empty() {
                "none".into()
            } else {
                share_list(s)
            },
            s.shares.len().min(need)
        )?,
        _ => writeln!(
            io.stdout,
            "Each share is a page (or a few pages) whose top line starts with\n\
             KEYSHARE-3 SHARE. Start with any one of them.\n"
        )?,
    }
    writeln!(
        io.stdout,
        "Type the top line of the share (it starts with KEYSHARE-3 SHARE),\n\
         or, if you have the share as a file, type its name or drag it here:"
    )?;
    let (h, payload) = s.get_page(io, Want::Share)?;
    let Kind::Share { x, .. } = h.kind else {
        unreachable!("get_page returns a share");
    };
    s.shares.push((x, Share::from_bytes(payload.to_vec())?));
    writeln!(io.stdout, "\n{} Share {x} is complete.", st.tick())?;
    if s.shares.len() < s.need.unwrap_or(0) {
        ask(io, &st.dim("Press Enter to go on to the next share."))?;
    }
    Ok(())
}

/// The whole guided recovery.
pub fn recover(args: &[String], io: &mut Io) -> Result<i32> {
    let mut out_arg = None;
    let mut plain = std::env::var_os("NO_COLOR").is_some() || !std::io::stdout().is_terminal();
    for a in args {
        match a.as_str() {
            "--plain" => plain = true,
            a if a.starts_with('-') => {
                return Err(Error::Invalid(format!(
                    "unknown option {a}; usage: keyshare recover [--plain] [OUTPUT]"
                )));
            }
            a if out_arg.is_none() => out_arg = Some(a.to_string()),
            _ => {
                return Err(Error::Invalid(
                    "usage: keyshare recover [--plain] [OUTPUT]".into(),
                ));
            }
        }
    }
    let st = Style { color: !plain };
    let mut s = Session {
        style: st,
        id: None,
        need: None,
        total: None,
        shares: Vec::new(),
    };

    st.clear(io)?;
    writeln!(
        io.stdout,
        "{}\n\n\
         This will recover a file that was encrypted with keyshare. You need:\n\n  \
         • the ciphertext: pages whose top line starts with KEYSHARE-3 CIPHERTEXT\n  \
         • some of the shares: pages whose top line starts with KEYSHARE-3 SHARE\n    \
         (each share says how many are needed)\n\n\
         You can type the pages in, or load them if you have them as files.\n\
         Every line is checked as you type it, so mistakes are caught right away.\n\
         Nothing is saved until the very end, and only if everything checks out.\n\
         Type quit at any time to stop.\n",
        st.bold("keyshare: recover a file")
    )?;
    ask(io, &st.dim("Press Enter to begin."))?;

    // Step 1: shares.
    loop {
        add_share(io, &mut s)?;
        if s.shares.len() >= s.need.unwrap_or(usize::MAX) {
            break;
        }
    }

    // Step 2: the ciphertext.
    st.clear(io)?;
    writeln!(
        io.stdout,
        "{}\n\n{} Shares {} are in: that's enough.\n\n\
         Now the ciphertext: the pages whose top line starts with\n\
         KEYSHARE-3 CIPHERTEXT. It can be long. If you have it as a file\n\
         (on a USB stick, say), type the file's name or drag it here.\n\
         Otherwise, type its top line to start typing it in:",
        st.bold("Step 2 of 3: the ciphertext"),
        st.tick(),
        share_list(&s)
    )?;
    let (_, sealed) = s.get_page(io, Want::Ciphertext)?;

    // Decrypt, adding shares if the ones given don't fit.
    let plaintext = loop {
        let shares: Vec<Share> = s.shares.iter().map(|(_, sh)| sh.clone()).collect();
        let opened = sharing::combine(&shares, s.need)
            .and_then(|c| container::open(&sealed, &c.secret).map(|p| (p, c.bad_shares)));
        match opened {
            Ok((p, bad)) => {
                if !bad.is_empty() {
                    let bad: Vec<String> = bad.iter().map(|x| x.to_string()).collect();
                    writeln!(
                        io.stdout,
                        "\n  {} Share(s) {} had errors; the other shares made up for them.",
                        st.tick(),
                        bad.join(", ")
                    )?;
                }
                break p;
            }
            Err(e) => {
                writeln!(
                    io.stdout,
                    "\n  {} The shares and the ciphertext don't fit together ({e}).\n    \
                     Most likely one share was copied with an error that slipped past its\n    \
                     checks, or comes from a different set. With one or two more shares,\n    \
                     keyshare can find and set aside a bad share.",
                    st.cross()
                )?;
                let more = s.total.is_some_and(|n| s.shares.len() < n);
                if !more {
                    return Err(Error::Invalid(
                        "could not recover the file; nothing was written".into(),
                    ));
                }
                let yn = ask(io, "Add another share? (yes/no) ")?;
                if !yn.to_ascii_lowercase().starts_with('y') {
                    return Err(Error::Invalid(
                        "could not recover the file; nothing was written".into(),
                    ));
                }
                add_share(io, &mut s)?;
            }
        }
    };

    // Step 3: save.
    st.clear(io)?;
    writeln!(
        io.stdout,
        "{}\n\n{} The file was recovered and its authenticity verified ({} bytes).\n",
        st.bold("Step 3 of 3: save the file"),
        st.tick(),
        plaintext.len()
    )?;
    let default = format!(
        "recovered-{}",
        armor::format_id(&s.id.expect("pages were read"))
    );
    let mut name = out_arg;
    loop {
        let path = match name.take() {
            Some(p) => p,
            None => {
                let p = ask(io, &format!("Save it as [{default}]: "))?;
                if p.is_empty() { default.clone() } else { p }
            }
        };
        match write_file(&path, &plaintext, false) {
            Ok(()) => {
                writeln!(
                    io.stdout,
                    "\n{} Saved to {}.\n\n\
                     Keep it somewhere safe, and remember that anyone who has it can read it.",
                    st.tick(),
                    st.bold(&path)
                )?;
                return Ok(0);
            }
            Err(e) => writeln!(io.stdout, "  {} {e}. Choose another name.", st.cross())?,
        }
    }
}
