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
KEYSHARE-3: HOW TO RECOVER THE FILE WITHOUT THE PROGRAM

Notation. Bytes are numbered from 0. || joins byte strings end to end. \"...\" is ASCII
text and \\0 is a zero byte. u32(n) is the number n as 4 bytes, big-endian. H is SHA-512,
and HMAC(key, msg) is HMAC-SHA-512. \"The first n bits\" of a hash are read most
significant bit first. ceil(y) rounds y up to a whole number.

1. Characters. Each character is 5 bits, its position in 0123456789ABCDEFGHJKMNPQRSTVWXYZ
   (read O as 0, and I and L as 1; ignore case, spaces, hyphens and |). Bits are packed into
   bytes most significant bit first: 32 characters are 20 bytes, 8 characters are 5 bytes.

2. Pages. A page is either the ciphertext or one share. Its header line, printed at the top
   and the bottom, has these fields:
     ID=        8 characters: 5 bytes, called id; the same on every page of one file
     X=, N=, T= on share pages only: this share's number x, the number N of shares made,
                and the number T of shares needed to decrypt
     BYTES=     the number B of bytes the page holds (its payload)
     LINES=     two numbers K+P: the lines form blocks of at most K data lines, each
                followed by P parity lines that allow damaged lines to be rebuilt
     CHECK=     a checksum of the header (see the end of this page)
   Below the header are numbered lines. Line i (i = 1, 2, ...) has 32 characters of data
   d (20 bytes), 6 check characters (30 bits), a |, and 24 spare characters. Let g be
   \"C\"||\\0 on the ciphertext page and \"S\"||x on share x (x as one byte). Use a line only if
   its check equals the first 30 bits of H(\"keyshare v3 line\\0\" || id || g || u32(i-1) || d).
   The spare characters only correct typos. Read each pair of characters as 10 bits (the
   first character high), an element of GF(2^10) modulo z^10+z^3+1. The 31 pairs of a line
   are the values at 0, 1, ..., 30 of the polynomial of degree less than 19 through its
   first 19 pairs (sections 3 and 4 work the same in this field).

3. Field. GF(2^8): a byte is a polynomial in z with coefficients 0 or 1 (bit 7 is the
   coefficient of z^7), taken modulo z^8+z^4+z^3+z^2+1. Addition and subtraction are XOR.
   A polynomial f of degree less than k is determined by its values at any k distinct
   points x_1, ..., x_k:
     f(z) = SUM over j of f(x_j) * PRODUCT over m != j of (z - x_m) / (x_j - x_m).

4. Error correction. The page has D = ceil(B/20) data lines in all. Block b (b = 0, 1, ...)
   is k = min(K, D - b*K) data lines followed by P parity lines. Number the lines of a block
   p = 0, 1, ..., k+P-1. For each byte position c (0 to 19) there is a polynomial f_c of
   degree less than k such that byte c of line p is f_c(p), taking p as a byte. The
   payload is all data lines in order, cut to B bytes.
   To rebuild missing data lines, take any k good lines of the block, at positions
   x_1, ..., x_k. For each c, section 3 with f(x_j) = byte c of line x_j gives f_c, and a
   missing data line p is f_c(p). This is a Reed-Solomon code in its original evaluation
   form (most libraries use the generator-polynomial form and can't decode it). The checks
   mark the bad lines, so this interpolation is all the decoding needed. If a bad line
   passes its check by chance (about 1 in a billion), the file won't be authentic
   (section 6): then interpolate from a different k good lines, or find the bad line with
   Berlekamp-Welch decoding over all the good lines of the block.

5. Key. A share's payload is 0||s when all N shares are needed, or 1||x||s when any T are
   enough, where s is 32 bytes. Number the shares you have j = 1, 2, ..., and call their
   s and x values s_j and x_j. The 32-byte key material M is, for each byte r (0 to 31):
     all needed:  M[r] = s_1[r] XOR s_2[r] XOR ... XOR s_N[r];
     any T:       M[r] = SUM over j of s_j[r] * PRODUCT over m != j of x_m / (x_j - x_m),
   using T shares (this is f(0) from section 3).

6. Decryption. The ciphertext page's payload is \"KSC2\" || id || V || C || tag, where V is
   16 bytes, tag is the last 64 bytes, and C is everything in between. Let
     E = the first 32 bytes of HMAC(M, \"keyshare v2: AES-256-CTR key\"),
     A = HMAC(M, \"keyshare v2: HMAC-SHA512 key\").
   The file is authentic only if tag = HMAC(A, \"keyshare v2: container\\0\" || everything
   before tag); otherwise a share or a line is wrong (try other shares or lines). Split C
   into 16-byte blocks C_0, C_1, ... (the last may be shorter). Plaintext block q is
   C_q XOR AES-256-Encrypt(E, V + q mod 2^128), reading V + q as a 16-byte big-endian
   number and cutting the result to the length of C_q. (The 2 in KSC2 and in these labels
   is the version of the encrypted payload, unchanged since format 2; the 3 in KEYSHARE-3
   is the version of the printed pages.)

Header check. CHECK= is 4 characters (20 bits): the first 20 bits of
H(\"keyshare v3 header\\0\" || the header text before \" CHECK=\", in capitals with single
spaces, as printed).
Program and source code: https://github.com/tmroeder/keyshare
";

/// HTML version, for the printed pages. Same content as [`TEXT`].
pub const HTML: &str = r#"<h2>KEYSHARE-3: how to recover the file without the program</h2>
<p><b>Notation.</b> Bytes are numbered from 0. &#8214; joins byte strings end to end. <code>"&hellip;"</code> is ASCII text and <code>\0</code> is a zero byte.
u32(<i>n</i>) is the number <i>n</i> as 4 bytes, big-endian. H is SHA-512, and HMAC(<i>key</i>, <i>msg</i>) is HMAC-SHA-512.
&ldquo;The first <i>n</i> bits&rdquo; of a hash are read most significant bit first. &lceil;<i>y</i>&rceil; rounds <i>y</i> up to a whole number.</p>
<ol>
<li><b>Characters.</b> Each character is 5 bits, its position in <code>0123456789ABCDEFGHJKMNPQRSTVWXYZ</code>
(read O as 0, and I and L as 1; ignore case, spaces, hyphens and |). Bits are packed into bytes most significant bit first:
32 characters are 20 bytes, 8 characters are 5 bytes.</li>
<li><b>Pages.</b> A page is either the ciphertext or one share. Its header line, printed at the top and the bottom, has these fields:
<table class="f">
<tr><td><code>ID=</code></td><td>8 characters: 5 bytes, called <i>id</i>; the same on every page of one file</td></tr>
<tr><td><code>X=</code>, <code>N=</code>, <code>T=</code></td><td>on share pages only: this share&rsquo;s number <i>x</i>, the number <i>N</i> of shares made, and the number <i>T</i> of shares needed to decrypt</td></tr>
<tr><td><code>BYTES=</code></td><td>the number <i>B</i> of bytes the page holds (its payload)</td></tr>
<tr><td><code>LINES=</code></td><td>two numbers <i>K</i>+<i>P</i>: the lines form blocks of at most <i>K</i> data lines, each followed by <i>P</i> parity lines that allow damaged lines to be rebuilt</td></tr>
<tr><td><code>CHECK=</code></td><td>a checksum of the header (see the end of this page)</td></tr>
</table>
Below the header are numbered lines. Line <i>i</i> (<i>i</i> = 1, 2, &hellip;) has 32 characters of data <i>d</i> (20 bytes), 6 check characters (30 bits), a |, and 24 spare characters.
Let <i>g</i> be <code>"C"</code>&#8214;<code>\0</code> on the ciphertext page and <code>"S"</code>&#8214;<i>x</i> on share <i>x</i> (<i>x</i> as one byte).
Use a line only if its check equals the first 30 bits of
<span class="m">H(<code>"keyshare v3 line\0"</code> &#8214; <i>id</i> &#8214; <i>g</i> &#8214; u32(<i>i</i>&minus;1) &#8214; <i>d</i>)</span>.
The spare characters only correct typos. Read each pair of characters as 10 bits (the first character high), an element of
GF(2<sup>10</sup>) modulo <i>z</i><sup>10</sup>+<i>z</i><sup>3</sup>+1. The 31 pairs of a line are the values at 0, 1, &hellip;, 30 of the polynomial of
degree less than 19 through its first 19 pairs (sections 3 and 4 work the same in this field).</li>
<li><b>Field.</b> GF(2<sup>8</sup>): a byte is a polynomial in <i>z</i> with coefficients 0 or 1 (bit 7 is the coefficient of <i>z</i><sup>7</sup>), taken modulo
<i>z</i><sup>8</sup>+<i>z</i><sup>4</sup>+<i>z</i><sup>3</sup>+<i>z</i><sup>2</sup>+1. Addition and subtraction are XOR.
A polynomial <i>f</i> of degree less than <i>k</i> is determined by its values at any <i>k</i> distinct points <i>x</i><sub>1</sub>, &hellip;, <i>x<sub>k</sub></i>:
<div class="d"><i>f</i>(<i>z</i>) = &Sigma;<sub><i>j</i></sub> <i>f</i>(<i>x<sub>j</sub></i>) &middot; &Pi;<sub><i>m</i>&ne;<i>j</i></sub> (<i>z</i> &minus; <i>x<sub>m</sub></i>) / (<i>x<sub>j</sub></i> &minus; <i>x<sub>m</sub></i>).</div></li>
<li><b>Error correction.</b> The page has <i>D</i> = &lceil;<i>B</i>/20&rceil; data lines in all. Block <i>b</i> (<i>b</i> = 0, 1, &hellip;) is
<i>k</i> = min(<i>K</i>, <i>D</i> &minus; <i>bK</i>) data lines followed by <i>P</i> parity lines. Number the lines of a block
<i>p</i> = 0, 1, &hellip;, <i>k</i>+<i>P</i>&minus;1. For each byte position <i>c</i> (0 to 19) there is a polynomial
<i>f<sub>c</sub></i> of degree less than <i>k</i> such that byte <i>c</i> of line <i>p</i> is <i>f<sub>c</sub></i>(<i>p</i>), taking <i>p</i> as a byte.
The payload is all data lines in order, cut to <i>B</i> bytes.<br>
To rebuild missing data lines, take any <i>k</i> good lines of the block, at positions <i>x</i><sub>1</sub>, &hellip;, <i>x<sub>k</sub></i>.
For each <i>c</i>, section 3 with <i>f</i>(<i>x<sub>j</sub></i>) = byte <i>c</i> of line <i>x<sub>j</sub></i> gives <i>f<sub>c</sub></i>, and a missing data line
<i>p</i> is <i>f<sub>c</sub></i>(<i>p</i>). This is a Reed&ndash;Solomon code in its original evaluation form (most libraries use the
generator-polynomial form and can&rsquo;t decode it). The checks mark the bad lines, so this interpolation is all the decoding needed.
If a bad line passes its check by chance (about 1 in a billion), the file won&rsquo;t be authentic (section 6): then interpolate from a
different <i>k</i> good lines, or find the bad line with Berlekamp&ndash;Welch decoding over all the good lines of the block.</li>
<li><b>Key.</b> A share&rsquo;s payload is 0&#8214;<i>s</i> when all <i>N</i> shares are needed, or 1&#8214;<i>x</i>&#8214;<i>s</i>
when any <i>T</i> are enough, where <i>s</i> is 32 bytes. Number the shares you have <i>j</i> = 1, 2, &hellip;, and call their
<i>s</i> and <i>x</i> values <i>s<sub>j</sub></i> and <i>x<sub>j</sub></i>. The 32-byte key material <i>M</i> is, for each byte <i>r</i> (0 to 31):
<div class="d">all needed: <i>M</i>[<i>r</i>] = <i>s</i><sub>1</sub>[<i>r</i>] XOR <i>s</i><sub>2</sub>[<i>r</i>] XOR &hellip; XOR <i>s<sub>N</sub></i>[<i>r</i>];
&emsp; any <i>T</i>: <i>M</i>[<i>r</i>] = &Sigma;<sub><i>j</i></sub> <i>s<sub>j</sub></i>[<i>r</i>] &middot; &Pi;<sub><i>m</i>&ne;<i>j</i></sub> <i>x<sub>m</sub></i> / (<i>x<sub>j</sub></i> &minus; <i>x<sub>m</sub></i>),</div>
using <i>T</i> shares (this is <i>f</i>(0) from section 3).</li>
<li><b>Decryption.</b> The ciphertext page&rsquo;s payload is <code>"KSC2"</code> &#8214; <i>id</i> &#8214; <i>V</i> &#8214; <i>C</i> &#8214; <i>tag</i>,
where <i>V</i> is 16 bytes, <i>tag</i> is the last 64 bytes, and <i>C</i> is everything in between. Let
<div class="d"><i>E</i> = the first 32 bytes of HMAC(<i>M</i>, <code>"keyshare v2: AES-256-CTR key"</code>),
&emsp; <i>A</i> = HMAC(<i>M</i>, <code>"keyshare v2: HMAC-SHA512 key"</code>).</div>
The file is authentic only if <i>tag</i> = HMAC(<i>A</i>, <code>"keyshare v2: container\0"</code> &#8214; everything before <i>tag</i>);
otherwise a share or a line is wrong (try other shares or lines). Split <i>C</i> into 16-byte blocks <i>C</i><sub>0</sub>, <i>C</i><sub>1</sub>, &hellip;
(the last may be shorter). Plaintext block <i>q</i> is
<div class="d"><i>C<sub>q</sub></i> XOR AES-256-Encrypt(<i>E</i>, <i>V</i> + <i>q</i> mod 2<sup>128</sup>),</div>
reading <i>V</i> + <i>q</i> as a 16-byte big-endian number and cutting the result to the length of <i>C<sub>q</sub></i>.
(The 2 in <code>KSC2</code> and in these labels is the version of the encrypted payload, unchanged since format 2;
the 3 in <code>KEYSHARE-3</code> is the version of the printed pages.)</li>
</ol>
<p><b>Header check.</b> <code>CHECK=</code> is 4 characters (20 bits): the first 20 bits of H(<code>"keyshare v3 header\0"</code> &#8214; the header text before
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
            include_str!("../core/src/container.rs"),
            include_str!("../core/src/text.rs"),
            include_str!("base32.rs"),
        ]
        .concat();
        for s in [
            "keyshare v3 line\\0",
            "keyshare v3 header\\0",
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
