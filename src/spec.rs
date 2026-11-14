//! A one-page description of the format, printed with every share so the
//! file can be recovered even if this program is gone. It assumes only that
//! the reader has AES-256, SHA-512 and HMAC-SHA-512.
//!
//! `tests/spec_decoder.py` is an independent decoder written from this text
//! alone; the tests check that it recovers files made by this program.

/// The URL printed on every page.
pub const PROJECT_URL: &str = "https://github.com/tmroeder/keyshare";

/// Plain-text version (`keyshare spec`).
pub const TEXT: &str = "\
KEYSHARE-2: HOW TO RECOVER THE FILE WITHOUT THE PROGRAM

Notation. Bytes are numbered from 0; a||b is concatenation; \"...\" is ASCII text and \\0
is a zero byte. u32(n) is n as 4 bytes, big-endian. H = SHA-512. HMAC(k, m) = HMAC-SHA-512
with key k. \"The first 20 bits\" of a hash are read most significant bit first.

1. Characters. Each character is 5 bits, its position in 0123456789ABCDEFGHJKMNPQRSTVWXYZ
   (read O as 0, and I and L as 1; ignore case, spaces and hyphens). Bits are packed into
   bytes most significant bit first: 32 characters are 20 bytes, 8 characters are 5 bytes.

2. Lines. A page has a header line (printed at the top and the bottom) and numbered lines.
   ID= is 8 characters: 5 bytes, called id. Numbered line i (i = 1, 2, ...) has 32
   characters of data d (20 bytes) and 4 check characters (20 bits). Use a line only if the
   check equals the first 20 bits of H(\"keyshare v2 line\\0\" || id || g || u32(i-1) || d),
   where g is \"C\"||\\0 on ciphertext pages and \"S\"||x on share X=x.

3. Field. GF(2^8): a byte is a polynomial over GF(2) (bit 7 is x^7), modulo
   x^8+x^4+x^3+x^2+1. Addition and subtraction are XOR. A polynomial f of degree < k is
   determined by its values at k distinct points x_j:
     f(x) = SUM_j f(x_j) * PRODUCT_{m != j} (x - x_m) / (x_j - x_m).

4. Error correction. Let BYTES=B and LINES=K+P. There are D = ceil(B/20) data lines. The
   numbered lines form blocks: block b (from 0) has k = min(K, D - b*K) data lines followed
   by P parity lines. Number the lines of a block p = 0, 1, ..., k+P-1. For each byte
   position c (0..19) there is a polynomial f_c of degree < k such that byte c of line p is
   f_c(p), taking p as a byte. So any k good lines of a block give every f_c, and the data
   lines are f_c(0), ..., f_c(k-1). The page's payload is the data lines in order, cut to B
   bytes.

5. Key. A share's payload is 0||s (where all N shares are needed) or 1||x||s (where any T
   shares are enough); s is 32 bytes. The 32-byte key material M is
     all needed:  M = s_1 XOR s_2 XOR ... XOR s_N,
     any T:       M[i] = SUM_j s_j[i] * PRODUCT_{m != j} x_m / (x_j - x_m)
   over T shares with distinct numbers x_j (this is f(0) from section 3, per byte i).

6. Decryption. The ciphertext payload is \"KSC2\" || id || V || C || t, where V is 16 bytes
   and t is the last 64 bytes. Let
     E = the first 32 bytes of HMAC(M, \"keyshare v2: AES-256-CTR key\"),
     A = HMAC(M, \"keyshare v2: HMAC-SHA512 key\").
   The file is authentic only if t = HMAC(A, \"keyshare v2: container\\0\" || everything before
   t); otherwise a share or a line is wrong (try other shares or lines). Then plaintext
   block j (16 bytes, j = 0, 1, ...) is C_j XOR AES-256-Encrypt(E, V + j mod 2^128), with V
   and V + j as big-endian numbers; the last block may be short.

The header's CHECK= is the first 20 bits of H(\"keyshare v2 header\\0\" || the header text
before \" CHECK=\", in capitals with single spaces, as printed).
Program and source code: https://github.com/tmroeder/keyshare
";

/// HTML version, for the printed pages. Same content as [`TEXT`].
pub const HTML: &str = r#"<h2>KEYSHARE-2: how to recover the file without the program</h2>
<p><b>Notation.</b> Bytes are numbered from 0; <i>a</i>&#8214;<i>b</i> is concatenation; <code>"&hellip;"</code> is ASCII text and <code>\0</code> is a zero byte.
u32(<i>n</i>) is <i>n</i> as 4 bytes, big-endian. H = SHA-512. HMAC(<i>k</i>, <i>m</i>) = HMAC-SHA-512 with key <i>k</i>.
&ldquo;The first 20 bits&rdquo; of a hash are read most significant bit first.</p>
<ol>
<li><b>Characters.</b> Each character is 5 bits, its position in <code>0123456789ABCDEFGHJKMNPQRSTVWXYZ</code>
(read O as 0, and I and L as 1; ignore case, spaces and hyphens). Bits are packed into bytes most significant bit first:
32 characters are 20 bytes, 8 characters are 5 bytes.</li>
<li><b>Lines.</b> A page has a header line (printed at the top and the bottom) and numbered lines.
<code>ID=</code> is 8 characters: 5 bytes, called <i>id</i>. Numbered line <i>i</i> (<i>i</i> = 1, 2, &hellip;) has 32 characters of
data <i>d</i> (20 bytes) and 4 check characters (20 bits). Use a line only if the check equals the first 20 bits of
<span class="m">H(<code>"keyshare v2 line\0"</code> &#8214; <i>id</i> &#8214; <i>g</i> &#8214; u32(<i>i</i>&minus;1) &#8214; <i>d</i>)</span>,
where <i>g</i> is <code>"C"</code>&#8214;<code>\0</code> on ciphertext pages and <code>"S"</code>&#8214;<i>x</i> on share <code>X=</code><i>x</i>.</li>
<li><b>Field.</b> GF(2<sup>8</sup>): a byte is a polynomial over GF(2) (bit 7 is <i>x</i><sup>7</sup>), modulo
<i>x</i><sup>8</sup>+<i>x</i><sup>4</sup>+<i>x</i><sup>3</sup>+<i>x</i><sup>2</sup>+1. Addition and subtraction are XOR.
A polynomial <i>f</i> of degree &lt; <i>k</i> is determined by its values at <i>k</i> distinct points <i>x<sub>j</sub></i>:
<div class="d"><i>f</i>(<i>x</i>) = &Sigma;<sub><i>j</i></sub> <i>f</i>(<i>x<sub>j</sub></i>) &middot; &Pi;<sub><i>m</i>&ne;<i>j</i></sub> (<i>x</i> &minus; <i>x<sub>m</sub></i>) / (<i>x<sub>j</sub></i> &minus; <i>x<sub>m</sub></i>).</div></li>
<li><b>Error correction.</b> Let <code>BYTES=</code><i>B</i> and <code>LINES=</code><i>K</i>+<i>P</i>. There are
<i>D</i> = &lceil;<i>B</i>/20&rceil; data lines. The numbered lines form blocks: block <i>b</i> (from 0) has
<i>k</i> = min(<i>K</i>, <i>D</i> &minus; <i>bK</i>) data lines followed by <i>P</i> parity lines. Number the lines of a block
<i>p</i> = 0, 1, &hellip;, <i>k</i>+<i>P</i>&minus;1. For each byte position <i>c</i> (0&ndash;19) there is a polynomial
<i>f<sub>c</sub></i> of degree &lt; <i>k</i> such that byte <i>c</i> of line <i>p</i> is <i>f<sub>c</sub></i>(<i>p</i>), taking <i>p</i> as a byte.
So any <i>k</i> good lines of a block give every <i>f<sub>c</sub></i>, and the data lines are
<i>f<sub>c</sub></i>(0), &hellip;, <i>f<sub>c</sub></i>(<i>k</i>&minus;1). The page&rsquo;s payload is the data lines in order, cut to <i>B</i> bytes.</li>
<li><b>Key.</b> A share&rsquo;s payload is 0&#8214;<i>s</i> (where all <i>N</i> shares are needed) or 1&#8214;<i>x</i>&#8214;<i>s</i>
(where any <i>T</i> shares are enough); <i>s</i> is 32 bytes. The 32-byte key material <i>M</i> is
<div class="d">all needed: <i>M</i> = <i>s</i><sub>1</sub> XOR <i>s</i><sub>2</sub> XOR &hellip; XOR <i>s<sub>N</sub></i>;
&emsp; any <i>T</i>: <i>M</i>[<i>i</i>] = &Sigma;<sub><i>j</i></sub> <i>s<sub>j</sub></i>[<i>i</i>] &middot; &Pi;<sub><i>m</i>&ne;<i>j</i></sub> <i>x<sub>m</sub></i> / (<i>x<sub>j</sub></i> &minus; <i>x<sub>m</sub></i>)</div>
over <i>T</i> shares with distinct numbers <i>x<sub>j</sub></i> (this is <i>f</i>(0) from section 3, per byte <i>i</i>).</li>
<li><b>Decryption.</b> The ciphertext payload is <code>"KSC2"</code> &#8214; <i>id</i> &#8214; <i>V</i> &#8214; <i>C</i> &#8214; <i>t</i>,
where <i>V</i> is 16 bytes and <i>t</i> is the last 64 bytes. Let
<div class="d"><i>E</i> = the first 32 bytes of HMAC(<i>M</i>, <code>"keyshare v2: AES-256-CTR key"</code>),
&emsp; <i>A</i> = HMAC(<i>M</i>, <code>"keyshare v2: HMAC-SHA512 key"</code>).</div>
The file is authentic only if <i>t</i> = HMAC(<i>A</i>, <code>"keyshare v2: container\0"</code> &#8214; everything before <i>t</i>);
otherwise a share or a line is wrong (try other shares or lines). Then plaintext block <i>j</i> (16 bytes, <i>j</i> = 0, 1, &hellip;) is
<div class="d"><i>C<sub>j</sub></i> XOR AES-256-Encrypt(<i>E</i>, <i>V</i> + <i>j</i> mod 2<sup>128</sup>),</div>
with <i>V</i> and <i>V</i> + <i>j</i> as big-endian numbers; the last block may be short.</li>
</ol>
<p>The header&rsquo;s <code>CHECK=</code> is the first 20 bits of H(<code>"keyshare v2 header\0"</code> &#8214; the header text before
<code>" CHECK="</code>, in capitals with single spaces, as printed).<br>
Program and source code: <code>https://github.com/tmroeder/keyshare</code></p>
"#;

#[cfg(test)]
mod tests {
    /// Every constant the spec names is the one the code uses.
    #[test]
    fn spec_constants_match_the_code() {
        let src = [
            include_str!("armor.rs"),
            include_str!("container.rs"),
            include_str!("base32.rs"),
        ]
        .concat();
        for s in [
            "keyshare v2 line\\0",
            "keyshare v2 header\\0",
            "keyshare v2: AES-256-CTR key",
            "keyshare v2: HMAC-SHA512 key",
            "keyshare v2: container\\0",
            "KSC2",
            "0123456789ABCDEFGHJKMNPQRSTVWXYZ",
        ] {
            assert!(src.contains(s), "the code doesn't use {s}");
            assert!(super::TEXT.contains(s), "the spec text lacks {s}");
            assert!(super::HTML.contains(s), "the spec HTML lacks {s}");
        }
    }
}
