#!/usr/bin/env python3
"""An independent KEYSHARE-3 decoder written only from the one-page format
description (`keyshare spec`, src/spec.rs). It exists to show that the page is
enough to recover a file without the program. It assumes AES-256, SHA-512 and
HMAC-SHA-512, as the page does.

Usage: spec_decoder.py OUTPUT CIPHERTEXT-PAGE SHARE-PAGE...
"""

import hashlib
import hmac
import sys

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


# 1. Characters.
def char_value(c):
    c = c.upper()
    c = {"O": "0", "I": "1", "L": "1"}.get(c, c)
    return ALPHABET.index(c)


def bits_to_int(chars):
    v = 0
    for c in chars:
        v = (v << 5) | char_value(c)
    return v


def chars_to_bytes(chars):
    n = len(chars) * 5 // 8
    return bits_to_int(chars).to_bytes(n, "big")


def first20(h):
    return int.from_bytes(h[:3], "big") >> 4


def first30(h):
    return int.from_bytes(h[:4], "big") >> 2


def u32(n):
    return n.to_bytes(4, "big")


# 3. Field.
def gf_mul(a, b):
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11D
        b >>= 1
    return p


INV = {a: b for a in range(1, 256) for b in range(1, 256) if gf_mul(a, b) == 1}


def weights(xs, x):
    """The factors PRODUCT_{m != j} (x - x_m) / (x_j - x_m) of section 3."""
    w = []
    for j, xj in enumerate(xs):
        num, den = 1, 1
        for m, xm in enumerate(xs):
            if m != j:
                num = gf_mul(num, x ^ xm)
                den = gf_mul(den, xj ^ xm)
        w.append(gf_mul(num, INV[den]))
    return w


def interpolate(points, x):
    """points: list of (x_j, f(x_j)); returns f(x)."""
    total = 0
    for (_, yj), wj in zip(points, weights([p[0] for p in points], x)):
        total ^= gf_mul(yj, wj)
    return total


# 2 (spare characters). GF(2^10) modulo z^10+z^3+1, and Berlekamp-Welch.
def gf10_mul(a, b):
    p = 0
    for _ in range(10):
        if b & 1:
            p ^= a
        a <<= 1
        if a & 0x400:
            a ^= 0x409
        b >>= 1
    return p


def gf10_inv(a):
    r = 1
    for _ in range(1022):
        r = gf10_mul(r, a)
    return r


def solve10(rows):
    """Gaussian elimination on augmented rows; a solution or None."""
    rows = [r[:] for r in rows]
    cols = len(rows[0]) - 1
    piv, r = [], 0
    for c in range(cols):
        pr = next((i for i in range(r, len(rows)) if rows[i][c]), None)
        if pr is None:
            continue
        rows[r], rows[pr] = rows[pr], rows[r]
        iv = gf10_inv(rows[r][c])
        rows[r] = [gf10_mul(v, iv) for v in rows[r]]
        for i in range(len(rows)):
            if i != r and rows[i][c]:
                f = rows[i][c]
                rows[i] = [a ^ gf10_mul(f, b) for a, b in zip(rows[i], rows[r])]
        piv.append(c)
        r += 1
    if any(row[-1] and not any(row[:-1]) for row in rows):
        return None
    sol = [0] * cols
    for i, c in enumerate(piv):
        sol[c] = rows[i][-1]
    return sol


def poly10_eval(f, x):
    v = 0
    for c in reversed(f):
        v = gf10_mul(v, x) ^ c
    return v


def berlekamp_welch10(ys, k):
    """The polynomial of degree < k through all but at most (n-k)/2 of the
    values ys at 0, 1, ..., n-1, or None."""
    n = len(ys)
    for e in range(0, (n - k) // 2 + 1):
        # Q(x) = y E(x) with E monic of degree e: unknowns Q_0..Q_{k+e-1}, E_0..E_{e-1}.
        rows = []
        for x, y in enumerate(ys):
            xp = [1]
            for _ in range(k + e):
                xp.append(gf10_mul(xp[-1], x))
            rows.append(xp[: k + e] + [gf10_mul(y, xp[j]) for j in range(e)] + [gf10_mul(y, xp[e])])
        sol = solve10(rows)
        if sol is None:
            continue
        Q, E = sol[: k + e], sol[k + e :] + [1]
        # f = Q / E by long division.
        q, rem = [0] * k, Q[:]
        for i in range(k - 1, -1, -1):
            c = rem[i + e]
            q[i] = c
            for j in range(e + 1):
                rem[i + j] ^= gf10_mul(c, E[j])
        if any(rem):
            continue
        if sum(poly10_eval(q, x) != y for x, y in enumerate(ys)) <= e:
            return q
    return None


def correct_line(chars):
    """A line's first 38 characters, corrected using its spares."""
    vals = [char_value(c) for c in chars]
    ys = [(vals[i] << 5) | vals[i + 1] for i in range(0, len(vals) - 1, 2)]
    f = berlekamp_welch10(ys, 19)
    if f is None:
        return None
    out = ""
    for x in range(19):
        v = poly10_eval(f, x)
        out += ALPHABET[v >> 5] + ALPHABET[v & 31]
    return out


# 2. Lines, and the header.
def read_page(path):
    header, lines = None, {}
    for raw in open(path, encoding="utf-8"):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.upper().startswith("KEYSHARE-3"):
            text, _, check = line.upper().partition(" CHECK=")
            want = first20(hashlib.sha512(b"keyshare v3 header\0" + text.encode()).digest())
            if want == bits_to_int(check.strip()) and header is None:
                header = text
            continue
        tokens = line.split()
        if not tokens[0].rstrip(":.").isdigit():
            continue
        number = int(tokens[0].rstrip(":."))
        chars = "".join(tokens[1:]).replace("-", "").replace("|", "")
        if len(chars) >= 38:
            lines[number] = chars
    if header is None:
        raise SystemExit(f"{path}: no readable header")
    fields = dict(t.split("=", 1) for t in header.split()[2:])
    kind = header.split()[1]
    ident = chars_to_bytes(fields["ID"].replace("-", ""))
    g = b"C\0" if kind == "CIPHERTEXT" else b"S" + bytes([int(fields["X"])])
    good = {}
    for i, chars in lines.items():
        for attempt in (chars[:38], chars):
            try:
                if len(attempt) > 38:
                    attempt = correct_line(attempt)
                    if attempt is None:
                        continue
                d, check = chars_to_bytes(attempt[:32]), bits_to_int(attempt[32:38])
            except ValueError:
                continue
            h = hashlib.sha512(b"keyshare v3 line\0" + ident + g + u32(i - 1) + d).digest()
            if first30(h) == check:
                good[i] = d
                break
    return kind, fields, payload(fields, good)


# 4. Error correction.
def payload(fields, good):
    B = int(fields["BYTES"])
    K, P = (int(v) for v in fields["LINES"].split("+"))
    D = -(-B // 20)
    out, first, b = b"", 1, 0
    while b * K < D:
        k = min(K, D - b * K)
        have = [(p, good[first + p]) for p in range(k + P) if first + p in good][:k]
        if len(have) < k:
            raise SystemExit(f"block {b}: only {len(have)} good lines, need {k}")
        for p in range(k):
            if first + p in good:  # a good data line is f_c(p) itself
                out += good[first + p]
                continue
            w = weights([x for x, _ in have], p)
            line = []
            for c in range(20):
                v = 0
                for (_, d), wj in zip(have, w):
                    v ^= gf_mul(d[c], wj)
                line.append(v)
            out += bytes(line)
        first += k + P
        b += 1
    return out[:B]


# 5. Key.
def key_material(shares):
    if shares[0][0] == 0:
        m = bytes(32)
        for s in shares:
            m = bytes(a ^ b for a, b in zip(m, s[1:]))
        return m
    xs = [s[1] for s in shares]
    return bytes(interpolate([(x, s[2 + i]) for x, s in zip(xs, shares)], 0) for i in range(32))


# 6. Decryption.
def decrypt(ct, M):
    assert ct[:4] == b"KSC2"
    V, C, t = ct[9:25], ct[25:-64], ct[-64:]
    E = hmac.new(M, b"keyshare v2: AES-256-CTR key", hashlib.sha512).digest()[:32]
    A = hmac.new(M, b"keyshare v2: HMAC-SHA512 key", hashlib.sha512).digest()
    if not hmac.compare_digest(t, hmac.new(A, b"keyshare v2: container\0" + ct[:-64], hashlib.sha512).digest()):
        raise SystemExit("not authentic: a share or a line is wrong")
    aes = Cipher(algorithms.AES(E), modes.ECB()).encryptor()
    v, out = int.from_bytes(V, "big"), b""
    for j in range(0, len(C), 16):
        block = aes.update(((v + j // 16) % 2**128).to_bytes(16, "big"))
        out += bytes(a ^ b for a, b in zip(C[j : j + 16], block))
    return out


def main():
    out, ct_path, share_paths = sys.argv[1], sys.argv[2], sys.argv[3:]
    kind, _, ct = read_page(ct_path)
    assert kind == "CIPHERTEXT"
    shares = [read_page(p)[2] for p in share_paths]
    with open(out, "wb") as f:
        f.write(decrypt(ct, key_material(shares)))


if __name__ == "__main__":
    main()
