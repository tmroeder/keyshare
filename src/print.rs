//! Print-ready HTML: every share and the ciphertext start on a new sheet, and
//! each is followed by the one-page format description, so every holder has
//! everything needed to recover the file. Plain HTML and CSS, no scripts;
//! any browser can print it.

use crate::armor::{self, Header, Kind};
use crate::spec;

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

const STYLE: &str = "
@page { margin: 16mm 15mm; }
body { font-family: Georgia, 'Times New Roman', serif; font-size: 10.5pt; line-height: 1.32; color: #000; }
.sheet { break-after: page; page-break-after: always; }
.sheet:last-child { break-after: auto; page-break-after: auto; }
h1 { font-size: 22pt; margin: 0 0 2pt; }
.sub { font-size: 12pt; margin: 0 0 10pt; }
.held { font-size: 12pt; margin: 14pt 0 16pt; display: flex; gap: 14pt; align-items: baseline; }
.held .blank { flex: 1; border-bottom: 1px solid #000; min-width: 0; }
.held .blank.date { flex: 0 0 30%; }
pre.lines { font-family: 'DejaVu Sans Mono', Menlo, Consolas, monospace; font-size: 9.8pt; line-height: 1.6;
            border-top: 1px solid #000; border-bottom: 1px solid #000; padding: 8pt 0; margin: 0 0 12pt; }
pre.lines .spare { color: #555; }
pre.lines .cols { color: #555; font-style: italic; }
.how { font-size: 10.5pt; }
.how code, .spec code { font-family: 'DejaVu Sans Mono', Menlo, Consolas, monospace; font-size: 9.5pt; }
.spec { font-size: 9.6pt; line-height: 1.24; }
.spec h2 { font-size: 14pt; margin: 0 0 6pt; }
.spec ol { padding-left: 16pt; margin: 4pt 0; }
.spec li { margin-bottom: 4pt; }
.spec .d { margin: 3pt 0 3pt 14pt; }
.spec p { margin: 4pt 0; }
.spec table.f { border-collapse: collapse; margin: 3pt 0 3pt 14pt; }
.spec table.f td { vertical-align: top; padding: 0 8pt 1pt 0; }
.spec table.f td:first-child { white-space: nowrap; }
";

/// The lines of a page as HTML: the spares after each `|` in gray, and a
/// row naming the columns above the first numbered line.
fn lines_html(lines: &[&str]) -> String {
    let mut out: Vec<String> = Vec::new();
    for l in lines {
        match l.split_once(" |") {
            Some((line, spares)) => {
                if !out.iter().any(|o| o.contains("class=\"cols\"")) {
                    // Columns: data from the first group, the check after it.
                    // The number (after any padding), then two spaces.
                    let pad = line.len() - line.trim_start().len();
                    let digits = line[pad..]
                        .chars()
                        .take_while(|c| c.is_ascii_digit())
                        .count();
                    let data = pad + digits + 2;
                    let check = line.rfind("  ").unwrap_or(0) + 2;
                    let mut cols = " ".repeat(data);
                    cols.push_str(&format!("{:<w$}", "data: 32 characters", w = check - data));
                    cols.push_str(&format!("{:<w$}", "check", w = line.len() - check + 3));
                    cols.push_str("spares: only to fix typos");
                    out.push(format!("<span class=\"cols\">{}</span>", esc(&cols)));
                }
                out.push(format!(
                    "{} <span class=\"spare\">|{}</span>",
                    esc(line),
                    esc(spares)
                ));
            }
            None => out.push(esc(l)),
        }
    }
    out.join("\n")
}

/// One printable item: its header and the clean text of its lines.
fn section(header: &Header, payload: &[u8]) -> String {
    let text = armor::encode(header, payload);
    let lines: Vec<&str> = text
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .collect();
    let id = armor::format_id(&header.id);
    let (title, sub) = match header.kind {
        Kind::Ciphertext => (
            "Ciphertext".to_string(),
            format!("Encrypted file &middot; file id {id}"),
        ),
        Kind::Share { x, n, t } if t == n => (
            format!("Share {x} of {n}"),
            format!("All {n} shares are needed &middot; file id {id}"),
        ),
        Kind::Share { x, n, t } => (
            format!("Share {x} of {n}"),
            format!("Any {t} of the {n} shares decrypt the file &middot; file id {id}"),
        ),
    };
    format!(
        "<section class=\"sheet\">\n<h1>keyshare &mdash; {title}</h1>\n<p class=\"sub\">{sub}</p>\n\
         <div class=\"held\"><span>Held by:</span><span class=\"blank\"></span><span>Date:</span><span class=\"blank date\"></span></div>\n\
         <pre class=\"lines\">{}</pre>\n<div class=\"how\">\n<p>{}</p>\n\
         <p>With the program ({}):<br><code>keyshare recover</code> &mdash; step by step: type in the pages (or load them from files), then save the file. Every line is checked as it is typed; press Enter to skip an unreadable line.<br>\
         <code>keyshare decrypt --out FILE CIPHERTEXT SHARE...</code> &mdash; when all the files are at hand.<br>\
         Without installing anything: download <code>recover.html</code> from the program's site, and open the downloaded file in a web browser. It does the same, step by step, and works offline.</p>\n\
         <p>{}<br>Type each line up to its <b>|</b>: 38 characters (190 bits: 160 of data and a 30-bit check). \
         The 24 characters after the <b>|</b> (120 more bits) are spares that fix typos: type them only when a line doesn&rsquo;t check out, \
         and only until it does (about 4 per typo). The extra lines at the end of each block let damaged or unreadable lines be rebuilt. \
         The next page describes the format, for recovering the file without the program.</p>\n</div>\n</section>\n\
         <section class=\"sheet spec\">\n{}</section>\n",
        lines_html(&lines),
        esc(&header.requirement()),
        esc(spec::PROJECT_URL),
        esc(armor::CHARACTERS),
        spec::HTML
    )
}

/// Builds the print document for the given decoded files, in order.
pub fn html(items: &[(&Header, &[u8])]) -> String {
    let mut s = String::from(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>keyshare pages</title>\n<style>",
    );
    s.push_str(STYLE);
    s.push_str("</style>\n</head>\n<body>\n");
    for (h, p) in items {
        s.push_str(&section(h, p));
    }
    s.push_str("</body>\n</html>\n");
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_sheet_per_item_plus_spec() {
        let h1 = Header::new(Kind::Share { x: 1, n: 3, t: 2 }, [1; 5], 34, 14).unwrap();
        let h2 = Header::new(Kind::Share { x: 2, n: 3, t: 2 }, [1; 5], 34, 14).unwrap();
        let p = [7u8; 34];
        let doc = html(&[(&h1, &p), (&h2, &p)]);
        assert_eq!(doc.matches("<section class=\"sheet\">").count(), 2);
        assert_eq!(doc.matches("<section class=\"sheet spec\">").count(), 2);
        assert!(doc.contains("Share 2 of 3") && doc.contains("Any 2 of the 3 shares"));
        // The blanks are boxes sized by the page, not runs of underscores
        // that wrap at some font sizes.
        assert!(!doc.contains("___"));
        assert_eq!(doc.matches("class=\"blank").count(), 4);
        // The lines on the page decode to the same payload.
        let pre = doc
            .split("<pre class=\"lines\">")
            .nth(1)
            .unwrap()
            .split("</pre>")
            .next()
            .unwrap();
        let mut plain = String::new();
        let mut in_tag = false;
        for ch in pre.chars() {
            match ch {
                '<' => in_tag = true,
                '>' => in_tag = false,
                c if !in_tag => plain.push(c),
                _ => {}
            }
        }
        assert_eq!(&*armor::decode(&plain).unwrap().payload, &p);
        // The column names line up with the first numbered line.
        let rows: Vec<&str> = plain.lines().collect();
        let cols = rows.iter().position(|r| r.contains("data: 32")).unwrap();
        let first = rows[cols + 1];
        let number_end =
            first.len() - first.trim_start().len() + first.trim_start().find(' ').unwrap();
        let data = number_end + first[number_end..].find(|c: char| c != ' ').unwrap();
        assert_eq!(rows[cols].find("data"), Some(data));
        assert_eq!(rows[cols].find("check"), first.rfind("  ").map(|i| i + 2));
        assert_eq!(rows[cols].find("spares"), first.find('|').map(|i| i + 2));
    }
}
