#!/bin/sh
# Builds web/recover.html: the recovery page with the engine (keyshare-core
# compiled to WebAssembly) embedded, so it is one file that works offline.
#   rustup target add wasm32-unknown-unknown   (once)
#   web/build.sh
set -eu
cd "$(dirname "$0")/.."
cargo build --release -p keyshare-web --target wasm32-unknown-unknown
python3 - <<'PY'
import base64
wasm = open("target/wasm32-unknown-unknown/release/keyshare_web.wasm", "rb").read()
page = open("web/recover.template.html").read()
assert page.count("__WASM_BASE64__") == 1
open("web/recover.html", "w").write(page.replace("__WASM_BASE64__", base64.b64encode(wasm).decode()))
print(f"wrote web/recover.html ({len(wasm)} bytes of WebAssembly)")
PY
