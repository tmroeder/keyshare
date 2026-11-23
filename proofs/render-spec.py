#!/usr/bin/env python3
"""Render the reviewed Lean specification as a readable, cross-linked HTML page.

With no arguments it renders aeneas/KeyshareSpec/Defs.lean (the vocabulary)
and aeneas/KeyshareSpec.lean (the theorems) into keyshare-spec.html next to
this script.

The page follows Lamport's advice in "How to Write a 21st Century Proof":
* each theorem is laid out as ASSUME / PROVE: the variables, the named
  assumptions, then the conclusion;
* definitions are numbered by group (2.3 is the third definition of group 2),
  and each one lists where it is used;
* every use of a defined name links to its definition, so a reader can open
  the next level down only when they want to.
Doc comments become prose; the greyed lines only point at the proofs.
"""
import html, os, re, sys

KEYWORDS = set("""theorem def structure where match with fun open namespace end import
noncomputable variable in for do let unless if then else elab instance abbrev lemma
by at show from have section""".split())
TYPES = set("U8 Usize Slice Nat Bool Prop Type List Option Result Finset Fintype ℝ".split())

TOKEN = re.compile(r"""
  (?P<comment>--[^\n]*)
 |(?P<string>"(?:[^"\\]|\\.)*")
 |(?P<namelit>``?[A-Za-z_][A-Za-z0-9_.']*)
 |(?P<ident>[A-Za-z_Ͱ-Ͽἀ-῿][A-Za-z0-9_.'Ͱ-Ͽ₀-₉]*)
 |(?P<num>\d+(\#u8)?)
 |(?P<sym>⦃|⦄|∀|∃|→|←|∧|∨|¬|≤|≥|≠|∈|∉|=>|:=|∑|\|)
 |(?P<other>.|\n)
""", re.X | re.S)

DECL = re.compile(r"^(?:noncomputable\s+)?(theorem|def|structure)\s+([^\s({\[:]+)", re.M)


class Names:
    """The defined names, their anchors and numbers, and where each is used."""

    def __init__(self):
        self.anchor, self.number, self.kind = {}, {}, {}
        self.alias = {}
        self.used_by = {}

    def add(self, name, kind, number):
        self.anchor[name] = "d-" + re.sub(r"[^A-Za-z0-9_]", "_", name)
        self.number[name] = number
        self.kind[name] = kind
        self.used_by.setdefault(name, [])

    def finish(self):
        last = {}
        for n in self.anchor:
            last.setdefault(n.split(".")[-1], []).append(n)
        self.alias = {k: v[0] for k, v in last.items() if len(v) == 1}

    def resolve(self, ident):
        if ident in self.anchor:
            return ident
        tail = ident.split(".")[-1]
        if "." in ident and ident.rsplit(".", 1)[0] in ("KeyshareSpec",):
            return self.resolve(tail)
        if ident.startswith(("KeyshareCode", "keyshare_core")):
            return None
        return self.alias.get(tail) if "." in ident or ident == tail else None

    def refs(self, src):
        out = []
        for m in TOKEN.finditer(src):
            if m.lastgroup == "ident":
                r = self.resolve(m.group())
                if r and r not in out:
                    out.append(r)
        return out


def code_html(src, names, defining=None):
    out, prev_kw = [], None
    for m in TOKEN.finditer(src):
        kind, text = m.lastgroup, m.group()
        t = html.escape(text)
        if kind == "comment":
            out.append(f'<span class="c">{t}</span>')
        elif kind in ("string", "namelit"):
            out.append(f'<span class="s">{t}</span>')
        elif kind == "ident":
            if text in KEYWORDS:
                out.append(f'<span class="k">{t}</span>')
                prev_kw = text
                continue
            r = names.resolve(text)
            if prev_kw in ("theorem", "def", "structure") and text == defining:
                out.append(f'<span class="d">{t}</span>')
            elif r and r != defining:
                out.append(f'<a class="ref" href="#{names.anchor[r]}" title="{names.number[r]} {html.escape(r)}">{t}</a>')
            elif text in TYPES:
                out.append(f'<span class="t">{t}</span>')
            else:
                out.append(t)
        elif kind == "num":
            out.append(f'<span class="n">{t}</span>')
        elif kind == "sym":
            out.append(f'<span class="y">{t}</span>')
        else:
            out.append(t)
        if kind != "other" or not text.isspace():
            prev_kw = None
    return "".join(out)


def inline(s, names):
    s = html.escape(s)
    def code(m):
        inner = m.group(1)
        r = names.resolve(html.unescape(inner)) if re.fullmatch(r"[\w.]+", inner) else None
        if r:
            return f'<a class="ref" href="#{names.anchor[r]}"><code>{inner}</code></a>'
        return f"<code>{inner}</code>"
    s = re.sub(r"`([^`]+)`", code, s)
    s = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", s)
    return s


def prose_html(text, names, heading_prefix=None):
    lines = text.split("\n")
    ind = min((len(l) - len(l.lstrip()) for l in lines if l.strip()), default=0)
    lines = [l[ind:] for l in lines]
    blocks, para, items = [], [], None

    def flush():
        nonlocal para, items
        if para:
            blocks.append(f"<p>{inline(' '.join(para), names)}</p>")
            para = []
        if items is not None:
            blocks.append("<ul>" + "".join(f"<li>{inline(' '.join(i), names)}</li>" for i in items) + "</ul>")
            items = None

    for l in lines:
        s = l.strip()
        if not s:
            flush(); continue
        h = re.match(r"(#+)\s+(.*)", s)
        if h:
            flush()
            lvl = min(len(h.group(1)) + 1, 4)
            title = inline(h.group(2), names)
            if lvl == 3 and heading_prefix is not None:
                title = f'<span class="num">{heading_prefix()}</span> {title}'
            blocks.append(f"<h{lvl}>{title}</h{lvl}>"); continue
        if s.startswith("* "):
            if para:
                blocks.append(f"<p>{inline(' '.join(para), names)}</p>"); para = []
            if items is None:
                items = []
            items.append([s[2:]]); continue
        if items is not None and l.startswith("  "):
            items[-1].append(s); continue
        if items is not None:
            flush()
        para.append(s)
    flush()
    return "\n".join(blocks)


def split_parts(src):
    """Split a Lean file into ('mod'|'doc'|'code', text) parts."""
    parts, i = [], 0
    for m in re.finditer(r"/-(!|-)?(.*?)-/", src, re.S):
        code = src[i:m.start()]
        if code.strip():
            parts.append(("code", code))
        parts.append(({"-": "doc", "!": "mod"}.get(m.group(1), "head"), m.group(2)))
        i = m.end()
    if src[i:].strip():
        parts.append(("code", src[i:]))
    return parts


def binders_and_goal(sig):
    """Split `theorem name binders : goal` into binder groups and the goal."""
    i, groups, depth = 0, [], 0
    m = DECL.match(sig)
    i = m.end()
    while i < len(sig):
        c = sig[i]
        if c in "({[":
            close = {"(": ")", "{": "}", "[": "]"}[c]
            depth, j = 1, i + 1
            while depth:
                if sig[j] in "({[":
                    depth += 1
                elif sig[j] in ")}]":
                    depth -= 1
                j += 1
            groups.append((c, sig[i + 1:j - 1]))
            i = j
        elif c == ":":
            return groups, sig[i + 1:]
        else:
            i += 1
    return groups, ""


def is_assumption(opening, names_part, typ):
    if opening == "{" or typ.strip() == "Type":
        return False
    first = names_part.split()[0]
    return first != "hash" and (first.startswith("h") or first == "H")


def theorem_html(block, names, name, number):
    m = re.search(r":=\s*\n(?!.*:=\s*\n)", block, re.S)
    sig, proof = (block[:m.start()], block[m.end():]) if m else (block, "")
    groups, goal = binders_and_goal(sig)
    fixed, assumed = [], []
    for opening, g in groups:
        if " : " not in g:
            continue
        ns, typ = g.split(" : ", 1)
        typ = " ".join(typ.split())
        (assumed if is_assumption(opening, ns, typ) else fixed).append((ns.strip(), typ))
    lines = [l for l in goal.strip("\n").split("\n")]
    ind = min((len(l) - len(l.lstrip()) for l in lines if l.strip()), default=0)
    goal = "\n".join(l[ind:] for l in lines).strip()
    rows = []
    if fixed:
        rows.append('<div class="row"><div class="lab">For any</div><div class="vals">' +
                    "".join(f'<div><code class="lean">{html.escape(n)} : {code_html(t, names)}</code></div>'
                            for n, t in fixed) + "</div></div>")
    if assumed:
        rows.append('<div class="row"><div class="lab">Assume</div><div class="vals">' +
                    "".join(f'<div><code class="lean"><span class="hyp">{html.escape(n)}</span> : {code_html(t, names)}</code></div>'
                            for n, t in assumed) + "</div></div>")
    rows.append('<div class="row"><div class="lab">Then</div><div class="vals"><pre class="goal">' +
                code_html(goal, names) + "</pre></div></div>")
    proof_line = html.escape(" ".join(proof.split()))
    return (f'<div class="thm" id="{names.anchor[name]}"><div class="thm-name"><span class="num">{number}</span> '
            f'<span class="k">theorem</span> <span class="d">{html.escape(name)}</span></div>'
            + "".join(rows) + f'<div class="pf">proved by {proof_line}</div></div>')


def used_by_html(name, names):
    users = names.used_by.get(name, [])
    if not users:
        return ""
    links = ", ".join(f'<a class="ref" href="#{names.anchor[u]}">{names.number[u]} {html.escape(u)}</a>' for u in users)
    return f'<div class="used">Used by {links}</div>'


def collect(files, names):
    """First pass: number every declaration."""
    for path, role in files:
        src = open(path, encoding="utf-8").read()
        group, item = 0, 0
        for kind, body in split_parts(src):
            if kind == "mod" and re.search(r"^\s*##\s", body, re.M):
                group += 1; item = 0
            if kind == "code":
                for m in DECL.finditer(body):
                    item += 1
                    pref = "D" if role == "defs" else "T"
                    names.add(m.group(2), m.group(1), f"{pref}{group}.{item}")
    names.finish()


def uses(files, names):
    """Second pass: record where each name is used."""
    for path, role in files:
        src = open(path, encoding="utf-8").read()
        decls = list(DECL.finditer(src))
        for k, m in enumerate(decls):
            end = decls[k + 1].start() if k + 1 < len(decls) else len(src)
            body = src[m.end():end]
            body = re.sub(r"/-.*?-/", "", body, flags=re.S)
            # don't count the proof term
            cut = re.search(r":=\s*\n\s*(KeyshareCode|\(KeyshareCode|fun )", body)
            if cut and m.group(1) == "theorem":
                body = body[:cut.start()]
            for r in names.refs(body):
                if r != m.group(2):
                    names.used_by[r].append(m.group(2))


def render(path, role, title, names):
    src = open(path, encoding="utf-8").read()
    group = [0]

    def next_group():
        group[0] += 1
        return f"{'D' if role == 'defs' else 'T'}{group[0]}"

    out = [f'<section class="file" id="{role}"><h1 class="fname">{html.escape(title)}</h1>']
    pending_doc = None
    for kind, body in split_parts(src):
        if kind == "doc":
            pending_doc = body
            continue
        if kind == "head":
            out.append(f'<div class="mod">{prose_html(body, names)}</div>')
            continue
        if kind == "mod":
            numbered = re.search(r"^\s*##\s", body, re.M)
            out.append(f'<div class="mod">{prose_html(body, names, next_group if numbered else None)}</div>')
            continue
        decls = list(DECL.finditer(body))
        if not decls:
            if pending_doc:
                out.append(f'<div class="doc">{prose_html(pending_doc, names)}</div>')
                pending_doc = None
            if body.strip() and not body.strip().startswith(("import", "open", "namespace", "end ", "end\n")) or "elab" in body:
                out.append(f'<pre class="code">{code_html(body.strip(chr(10)), names)}</pre>')
            continue
        pre = body[:decls[0].start()]
        if pre.strip() and not re.fullmatch(r"(\s|open[^\n]*|variable[^\n]*|section[^\n]*|end[^\n]*)*", pre):
            out.append(f'<pre class="code">{code_html(pre.strip(chr(10)), names)}</pre>')
        for k, m in enumerate(decls):
            end = decls[k + 1].start() if k + 1 < len(decls) else len(body)
            block = body[m.start():end]
            tail = ""
            tm = re.search(r"\n(end [^\n]*|section[^\n]*|variable[^\n]*|open[^\n]*)\s*$", block)
            name = m.group(2)
            doc = pending_doc if k == 0 else None
            pending_doc = None
            doc_html = f'<div class="doc">{prose_html(doc, names)}</div>' if doc else ""
            if m.group(1) == "theorem":
                out.append(f'<article class="decl">{doc_html}{theorem_html(block, names, name, names.number[name])}</article>')
            else:
                block = re.sub(r"\n\s*(end [^\n]*|section[^\n]*|variable[^\n]*)\s*$", "", block.rstrip())
                out.append(f'<article class="decl" id="{names.anchor[name]}"><div class="dnum num">{names.number[name]}</div>'
                           f'{doc_html}<pre class="code">{code_html(block.strip(chr(10)), names, name)}</pre>'
                           f'{used_by_html(name, names)}</article>')
    out.append("</section>")
    return "\n".join(out)


CSS = """
:root{--bg:#fbfaf7;--fg:#1d1d1f;--muted:#6b6b70;--code-bg:#f3f1ec;--rule:#e2dfd8;--card:#ffffff;
--k:#8a3ffc;--d:#0b5cad;--t:#0f7b6c;--y:#b3261e;--s:#9a6700;--c:#7a7a80;--n:#9a6700;--accent:#0b5cad;--ref:#1a5e3a;--hyp:#8a4b00}
@media (prefers-color-scheme: dark){:root:not([data-theme="light"]){--bg:#17181b;--fg:#e6e6e6;--muted:#9a9aa2;--card:#1d1f23;
--code-bg:#202227;--rule:#2e3036;--k:#c4a5ff;--d:#79b8ff;--t:#5fd3bc;--y:#ff8a80;--s:#e3b341;--c:#8b8b93;--n:#e3b341;--accent:#79b8ff;--ref:#7ee2a8;--hyp:#ffb86b}}
:root[data-theme="dark"]{--bg:#17181b;--fg:#e6e6e6;--muted:#9a9aa2;--card:#1d1f23;--code-bg:#202227;--rule:#2e3036;
--k:#c4a5ff;--d:#79b8ff;--t:#5fd3bc;--y:#ff8a80;--s:#e3b341;--c:#8b8b93;--n:#e3b341;--accent:#79b8ff;--ref:#7ee2a8;--hyp:#ffb86b}
*{box-sizing:border-box}
html{scroll-padding-top:1rem}
body{margin:0;background:var(--bg);color:var(--fg);font:17px/1.6 Charter,"Iowan Old Style",Georgia,serif}
main{max-width:54rem;margin:0 auto;padding:2rem 16px 6rem}
h1{font-size:1.9rem;line-height:1.25;margin:2.5rem 0 1rem}
h1.fname{font:600 .85rem/1 ui-monospace,Menlo,monospace;color:var(--muted);letter-spacing:.04em;
border-top:1px solid var(--rule);padding-top:2rem;margin-top:3rem}
h2{font-size:1.5rem;margin:2.5rem 0 .6rem}
h3{font-size:1.2rem;margin:2.6rem 0 .5rem;padding-top:.6rem;border-top:1px solid var(--rule)}
p,ul{margin:.6rem 0}
code{font:.86em ui-monospace,Menlo,monospace;background:var(--code-bg);padding:.08em .3em;border-radius:3px}
pre{font:13.5px/1.55 ui-monospace,"SF Mono",Menlo,monospace;overflow-x:auto;margin:0}
pre.code{background:var(--code-bg);padding:.8rem 1rem;border-radius:8px;margin:.5rem 0 .3rem;border:1px solid var(--rule)}
.decl{margin:1.4rem 0 1.8rem;position:relative}
.doc{margin:.3rem 0}.doc p:first-child{margin-top:0}
.num{font:600 .8rem ui-monospace,Menlo,monospace;color:var(--accent);background:var(--code-bg);border:1px solid var(--rule);
border-radius:4px;padding:.05rem .35rem;vertical-align:.1em}
.dnum{margin-bottom:.3rem;display:inline-block}
.used{font:12.5px/1.6 ui-monospace,Menlo,monospace;color:var(--muted);margin:.2rem 0 0 .2rem}
.k{color:var(--k);font-weight:600}.d{color:var(--d);font-weight:700}.t{color:var(--t)}
.y{color:var(--y)}.s{color:var(--s)}.c{color:var(--c);font-style:italic}.n{color:var(--n)}
a.ref{color:var(--ref);text-decoration:none;border-bottom:1px dotted var(--ref)}
a.ref:hover{border-bottom-style:solid}
a.ref code{color:var(--ref)}
:target{outline:2px solid var(--accent);outline-offset:6px;border-radius:6px}
.thm{background:var(--card);border:1px solid var(--rule);border-left:4px solid var(--accent);border-radius:8px;padding:.8rem 1rem;margin:.6rem 0}
.thm-name{font:15px ui-monospace,Menlo,monospace;margin-bottom:.6rem}
.row{display:grid;grid-template-columns:5.2rem 1fr;gap:.6rem;padding:.35rem 0;border-top:1px dashed var(--rule)}
.lab{font:600 .78rem/1.9 system-ui,sans-serif;text-transform:uppercase;letter-spacing:.06em;color:var(--muted)}
.vals{min-width:0}.vals div{margin:.1rem 0}
code.lean{background:none;padding:0;font-size:13.5px}
.hyp{color:var(--hyp);font-weight:600}
pre.goal{background:var(--code-bg);padding:.6rem .8rem;border-radius:6px}
.pf{font:12px ui-monospace,Menlo,monospace;color:var(--muted);opacity:.7;margin-top:.5rem}
nav{background:var(--code-bg);border:1px solid var(--rule);border-radius:8px;padding:.8rem 1.2rem;margin:1.5rem 0}
nav ol{margin:.3rem 0 .8rem;padding-left:0;list-style:none;columns:2;column-gap:2rem;font:13.5px/1.75 ui-monospace,Menlo,monospace}
nav a{color:var(--accent);text-decoration:none}
nav .num{font-size:.72rem;margin-right:.35rem}
.note{color:var(--muted);font-size:.92rem}
@media (max-width:640px){nav ol{columns:1}body{font-size:16px}.row{grid-template-columns:1fr;gap:.1rem}}
"""


def main():
    if len(sys.argv) == 1:
        here = os.path.dirname(os.path.abspath(__file__))
        sys.argv += [os.path.join(here, "aeneas/KeyshareSpec/Defs.lean"),
                     os.path.join(here, "aeneas/KeyshareSpec.lean"),
                     os.path.join(here, "keyshare-spec.html")]
    defs, spec, out_path = sys.argv[1:4]
    files = [(spec, "spec"), (defs, "defs")]
    names = Names()
    collect([(defs, "defs"), (spec, "spec")], names)
    uses(files, names)
    thms = [n for n in names.anchor if names.kind[n] == "theorem"]
    toc = "".join(f'<li><a href="#{names.anchor[n]}"><span class="num">{names.number[n]}</span>{n}</a></li>' for n in thms)
    body = render(spec, "spec", "proofs/aeneas/KeyshareSpec.lean", names) + \
        render(defs, "defs", "proofs/aeneas/KeyshareSpec/Defs.lean", names)
    page = f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Keyshare Lean Spec</title>
<style>{CSS}</style></head><body><main>
<nav><strong>The {len(thms)} theorems</strong><ol>{toc}</ol>
<p class="note">Each theorem reads <em>for any</em> (the variables), <em>assume</em> (the named hypotheses),
<em>then</em> (the conclusion). Green dotted names link to their definitions (numbered D1.1, D1.2, …, in
<a href="#defs">the vocabulary</a>); each definition lists what uses it. The grey line under a theorem only
names its proof, which Lean checks.</p></nav>
{body}
</main></body></html>"""
    open(out_path, "w", encoding="utf-8").write(page)


main()
