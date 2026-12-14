// Drives web/recover.html in a simulated browser (jsdom), through whole
// recoveries: typed, pasted and opened pages, typos, skipped lines, wrong
// pages, a damaged ciphertext, and shares that don't fit the ciphertext.
//   cargo build --release && web/build.sh && (cd web/test && npm install && npm test)
const fs = require("fs");
const os = require("os");
const path = require("path");
const { execFileSync } = require("child_process");
const { JSDOM } = require("jsdom");
const root = path.resolve(__dirname, "../..");
const page = path.join(root, "web/recover.html");
const D = fs.mkdtempSync(path.join(os.tmpdir(), "keyshare-page-"));
const K = path.join(root, "target/release/keyshare");
const ks = (...a) => execFileSync(K, a, { cwd: D });
fs.writeFileSync(path.join(D, "secret.txt"), Array.from({ length: 80 }, (_, i) => `line ${i}: the quick brown fox ${i * 7919}`).join("\n") + "\n");
ks("encrypt", "--shares", "5", "--threshold", "3", "secret.txt", "vault");
ks("encrypt", "--shares", "5", "--threshold", "3", "secret.txt", "other");
{ // A damaged ciphertext: lines 3, 4 and 10 gone, a typo in line 20.
  const ls = fs.readFileSync(path.join(D, "vault.ciphertext.txt"), "utf8").split("\n")
    .filter((l) => !/^ *(3|4|10) /.test(l))
    .map((l) => /^ *20 /.test(l) ? l.replace(/^( *20  )(.)/, (_, a, c) => a + (c === "Z" ? "Y" : "Z")) : l);
  fs.writeFileSync(path.join(D, "damaged.txt"), ls.join("\n"));
}
const ID = fs.readFileSync(path.join(D, "vault.share1.txt"), "utf8").match(/ID=(\S+)/)[1];
const SIZE = fs.statSync(path.join(D, "secret.txt")).size;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let fails = 0;
const check = (cond, what) => { console.log((cond ? "ok   " : "FAIL ") + what); if (!cond) fails++; };

async function open(host, url = "file:///recover.html") {
  const dom = new JSDOM(fs.readFileSync(page, "utf8"), {
    url,
    runScripts: "dangerously",
    beforeParse(w) { if (host) w.claude = { use: async (name) => (name === "downloads" ? host : null) };
      w.WebAssembly = WebAssembly; w.TextEncoder = TextEncoder; w.TextDecoder = TextDecoder;
      w.scrollTo = () => {}; w.URL.createObjectURL = () => "blob:x"; w.URL.revokeObjectURL = () => {}; },
  });
  const w = dom.window, doc = w.document;
  for (let i = 0; i < 50 && !doc.querySelector("#go"); i++) await sleep(20);
  const $ = (s) => doc.querySelector(s);
  const text = () => doc.querySelector("#main").textContent.replace(/\s+/g, " ");
  // The page answers each click or key synchronously, but a cold start (the
  // first WebAssembly calls) can take a while, so leave it some time.
  const click = async (s) => { $(s).click(); await sleep(25); };
  const type = async (s, v) => { $(s).value = v; $(s).dispatchEvent(new w.KeyboardEvent("keydown", { key: "Enter" })); await sleep(25); };
  // Types v one character at a time, as a person would; returns how many
  // characters were typed before the line was taken (the input replaced).
  const keys = async (s, v) => {
    const el = $(s);
    for (let i = 0; i < v.length; i++) {
      el.value += v[i];
      el.dispatchEvent(new w.Event("input"));
      if ($(s) !== el) { await sleep(25); return i + 1; }
    }
    await sleep(25);
    return v.length;
  };
  const file = async (want, name) => { const b = fs.readFileSync(D + "/" + name);
    await w.openFile(want, { name, arrayBuffer: async () => b.buffer.slice(b.byteOffset, b.byteOffset + b.length) }); await sleep(25); };
  return { w, doc, $, text, click, type, keys, file };
}

const lines = (f) => fs.readFileSync(D + "/" + f, "utf8").split("\n");
const hdr = (f) => lines(f).find((l) => l.startsWith("KEYSHARE"));
const body = (f, n) => lines(f).find((l) => l.trim().startsWith(n + " ")).trim().replace(/^\d+\s+/, "");

(async () => {
  // A whole recovery: typed, pasted and opened pages.
  let p = await open();
  check(p.text().includes("Recover a file"), "welcome screen");
  await p.click("#go");
  check(p.text().includes("The first share"), "asks for the first share");
  await p.click("#c-type");
  await p.type("#hdr", "KEYSHARE-3 SHARE ID=CSJ4 garbled");
  check(p.$("#msg").className.includes("bad") && p.text().includes("doesn't match"), "garbled header rejected");
  await p.type("#hdr", hdr("vault.share4.txt").toLowerCase());
  check(p.text().includes("Line 1") && p.doc.querySelectorAll(".linemap i").length === 5, "typing screen with 5-line map");
  await p.click("#skip");
  check(p.text().includes("Skipped line 1") && p.text().includes("Line 2"), "skip moves on");
  const l2 = body("vault.share4.txt", 2);
  const typo2 = (l2[0] === "Z" ? "Y" : "Z") + l2.slice(1);
  await p.type("#ln", typo2.split(" | ")[0]);
  check(p.text().includes("doesn't check out yet"), "typo caught; spares asked for");
  await p.type("#ln", "short");
  check(p.text().includes("isn't a whole line"), "short line caught");
  p.$("#ln").value = "";
  const n2 = await p.keys("#ln", typo2.replace(/[ |]/g, ""));
  check(p.text().includes("Line 2 saved") && p.text().includes("Line 3") && n2 === 38 + 4, `a typo fixed by 4 spare characters (took ${n2})`);
  const n3 = await p.keys("#ln", body("vault.share4.txt", 3).replace(/[ |]/g, "").toLowerCase());
  check(n3 === 38, `a clean line is taken at its 38th character (took ${n3})`);
  check(p.text().includes("Share 4 is complete") && p.text().includes("2 more shares needed"), "share 4 complete");
  await p.click("#go");
  await p.click("#c-paste");
  p.$("#txt").value = fs.readFileSync(D + "/vault.ciphertext.txt", "utf8");
  await p.click("#ok");
  check(p.text().includes("That is the ciphertext, not a share"), "ciphertext refused as a share");
  await p.click("#c-paste");
  p.$("#txt").value = fs.readFileSync(D + "/vault.share4.txt", "utf8");
  await p.click("#ok");
  check(p.text().includes("already entered share 4"), "duplicate share refused");
  await p.file("share", "other.share1.txt");
  check(p.text().includes("different set"), "other set refused");
  await p.click("#c-paste");
  p.$("#txt").value = fs.readFileSync(D + "/vault.share1.txt", "utf8");
  await p.click("#ok");
  check(p.text().includes("Share 1 is complete") && p.text().includes("1 more share needed"), "pasted share 1");
  await p.click("#go");
  await p.file("share", "vault.share2.txt");
  check(p.text().includes("That's enough shares"), "opened share 2; enough");
  await p.click("#go");
  check(p.text().includes("The ciphertext"), "asks for the ciphertext");
  await p.file("ciphertext", "damaged.txt");
  check(p.text().includes("Your file is recovered") && p.text().includes(`${SIZE.toLocaleString()} bytes`), "recovered from the damaged ciphertext");
  check(p.$("#name").value === `recovered-${ID}`, "default file name");
  await p.click("#view");
  check(p.$("pre.preview").textContent === fs.readFileSync(D + "/secret.txt", "utf8"), "shown text equals the original");
  let downloaded = null;
  p.w.HTMLAnchorElement.prototype.click = function () { downloaded = this.download; };
  await p.click("#save");
  check(downloaded === `recovered-${ID}`, "save triggers a download");

  // Typing the ciphertext shows the small map; a share with too few
  // readable lines can't be recovered, and another is asked for.
  p = await open();
  await p.click("#go");
  await p.click("#c-type");
  await p.type("#hdr", hdr("vault.share3.txt"));
  for (let i = 0; i < 4; i++) await p.click("#skip");
  check(p.text().includes("can't be recovered") && p.text().includes("different share"), "unreadable share: asks for another");
  for (const f of ["vault.share1.txt", "vault.share2.txt", "vault.share4.txt"]) { await p.file("share", f); await p.click("#go"); }
  await p.click("#c-type");
  await p.type("#hdr", hdr("vault.ciphertext.txt"));
  check(p.doc.querySelectorAll(".linemap i").length > 4, "line map for the ciphertext");
  await p.type("#ln", body("vault.ciphertext.txt", 1));
  check(p.text().includes("Line 1 saved") && / more good lines needed/.test(p.text()), "ciphertext line counts down");

  // When the shares don't fit the ciphertext.
  p = await open();
  await p.click("#go");
  for (const f of ["vault.share1.txt", "vault.share2.txt", "vault.share3.txt"]) { await p.file("share", f); await p.click("#go"); }
  const proto = p.w.eval("Engine.prototype");
  const real = proto.recover;
  let calls = 0;
  proto.recover = function (...a) { return calls++ === 0 ? { error: "the shares and the ciphertext don't fit together" } : real.apply(this, a); };
  await p.file("ciphertext", "vault.ciphertext.txt");
  check(p.text().includes("Not yet") && p.$("#more"), "mismatch explained, more shares offered");
  await p.click("#more");
  await p.file("share", "vault.share5.txt");
  check(p.text().includes("Your file is recovered"), "recovered after adding a share");

  // A page given up on part way doesn't pin the session to its set: start
  // a share from another set, stop, and the right shares are still taken.
  p = await open();
  check(!p.text().includes("being shown by a web site"), "no hosting warning when opened from a file");
  await p.click("#go");
  await p.click("#c-type");
  await p.type("#hdr", hdr("other.share1.txt"));
  check(p.text().includes("Line 1") && p.$("#leave"), "typing screen offers a way out");
  await p.click("#leave");
  check(p.text().includes("Stopped typing"), "stopping a page is explained");
  await p.file("share", "vault.share1.txt");
  check(p.text().includes("Share 1 is complete"), "abandoned page from another set doesn't block the right one");
  await p.click("#go");
  // Skipped lines can be retyped by stopping and starting the page again.
  await p.click("#c-type");
  await p.type("#hdr", hdr("vault.share2.txt"));
  await p.click("#skip");
  await p.click("#leave");
  await p.click("#c-type");
  await p.type("#hdr", hdr("vault.share2.txt"));
  check(p.text().includes("Line 1") && !p.text().includes("Skipped"), "a restarted page asks for its lines again");
  // Another line, typed without its number: offered, not saved until asked.
  const l4 = body("vault.share2.txt", 4).split(" | ")[0].replace(/ /g, "");
  const k4 = await p.keys("#ln", l4);
  check(k4 === 38 && !p.$("#other").hidden && p.text().includes("matches line 4") && p.text().includes("Line 1")
    && !p.doc.querySelectorAll(".linemap i")[3].className.includes("read"), "another line is recognised and offered, not saved");
  await p.click("#otheryes");
  check(p.text().includes("That was line 4") && p.text().includes("Line 1"), "saved as the other line when asked");
  await p.type("#ln", l4);
  check(p.text().includes("already typed") && p.$("#otheryes").hidden, "a line already typed is pointed out");
  await p.type("#ln", body("vault.share2.txt", 1));
  check(p.text().includes("Share 2 is complete"), "restarted page completes");

  // A share can be set aside after a failed attempt.
  p = await open();
  await p.click("#go");
  for (const f of ["vault.share1.txt", "vault.share2.txt", "vault.share3.txt"]) { await p.file("share", f); await p.click("#go"); }
  const proto2 = p.w.eval("Engine.prototype");
  const real2 = proto2.recover;
  let calls2 = 0;
  proto2.recover = function (...a) { return calls2++ === 0 ? { error: "the shares and the ciphertext don't fit together" } : real2.apply(this, a); };
  await p.file("ciphertext", "vault.ciphertext.txt");
  check(p.doc.querySelectorAll("button.remove").length === 3, "each share can be set aside");
  p.doc.querySelector('button.remove[data-x="2"]').click();
  await sleep(25);
  check(p.text().includes("Share 2 was set aside") && p.text().includes("1 more"), "share set aside; one more needed");
  await p.file("share", "vault.share5.txt");
  check(p.text().includes("Your file is recovered"), "recovered after setting a share aside");

  // Served by a web site, the page says what that means.
  p = await open(null, "https://example.com/recover.html");
  check(p.text().includes("being shown by a web site"), "hosting warning when served by a site");

  // Inside the claude.ai viewer, Save goes through the viewer's downloads
  // capability, with an allowed extension; a refusal is explained.
  const saves = [];
  let answer = "saved";
  const host = { save: async (r) => { saves.push(r); if (answer !== "saved") throw { code: answer }; return { status: "saved" }; } };
  p = await open(host);
  check(p.text().includes("being shown by a web site"), "hosting warning inside the viewer");
  await p.click("#go");
  for (const f of ["vault.share1.txt", "vault.share2.txt", "vault.share3.txt"]) { await p.file("share", f); await p.click("#go"); }
  await p.file("ciphertext", "vault.ciphertext.txt");
  let linked = false;
  p.w.HTMLAnchorElement.prototype.click = function () { linked = true; };
  await p.click("#save");
  await sleep(20);
  check(saves.length === 1 && saves[0].filename === `recovered-${ID}.txt` && !linked, "viewer save used, with .txt added");
  check(saves[0].data.size === SIZE && p.text().includes("Saved.") && p.text().includes("rename it"), "viewer save has the whole file, and says so");
  p.$("#name").value = "secret.json";
  await p.click("#save");
  await sleep(20);
  check(saves[1].filename === "secret.json" && !p.text().includes("rename it"), "allowed extension kept");
  answer = "declined";
  await p.click("#save");
  await sleep(20);
  check(p.text().includes("Not saved") && !linked, "declined save explained");
  answer = "unavailable";
  await p.click("#save");
  await sleep(20);
  check(linked, "unavailable viewer save falls back to a download link");

  fs.rmSync(D, { recursive: true, force: true });
  console.log(fails ? `${fails} FAILED` : "all passed");
  process.exit(fails ? 1 : 0);
})();
