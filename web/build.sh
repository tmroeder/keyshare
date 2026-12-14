#!/bin/sh
# Builds web/recover.html: the recovery page with the engine (keyshare-core
# compiled to WebAssembly) embedded, so it is one file that works offline.
#   rustup target add wasm32-unknown-unknown   (once)
#   web/build.sh [OUT]          (OUT defaults to web/recover.html)
# The build is reproducible: the same Rust compiler gives the same page, and
# tests/page.rs checks that the committed page is up to date. Paths of the
# local cargo registry are rewritten so they don't end up in the page.
set -eu
cd "$(dirname "$0")/.."
OUT="${1:-web/recover.html}"
TARGET="${CARGO_TARGET_DIR:-target}"
CARGO_DIR="${CARGO_HOME:-$HOME/.cargo}"
RUSTFLAGS="--remap-path-prefix=$CARGO_DIR=/cargo" \
  cargo build --release -p keyshare-web --target wasm32-unknown-unknown
RUSTC="$(rustc --version)" WASM="$TARGET/wasm32-unknown-unknown/release/keyshare_web.wasm" OUT="$OUT" python3 - <<'PY'
import base64, os
wasm = open(os.environ["WASM"], "rb").read()
page = open("web/recover.template.html").read()
assert page.count("__WASM_BASE64__") == 1 and page.count("__RUSTC_VERSION__") == 1
page = page.replace("__RUSTC_VERSION__", os.environ["RUSTC"])
open(os.environ["OUT"], "w").write(page.replace("__WASM_BASE64__", base64.b64encode(wasm).decode()))
print(f"wrote {os.environ['OUT']} ({len(wasm)} bytes of WebAssembly)")
PY
