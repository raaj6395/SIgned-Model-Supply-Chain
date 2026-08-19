const { useState, useEffect, useRef, createElement: h } = React;

const CHUNK = 1 << 20;
const enc = new TextEncoder();

// ---------- wasm bootstrap ----------
let wasmReady = null;
function loadWasm() {
  if (wasmReady) return wasmReady;
  wasmReady = (async () => {
    const go = new Go();
    const res = await WebAssembly.instantiateStreaming(fetch("/static/modelsig.wasm"), go.importObject);
    go.run(res.instance);
    for (let i = 0; i < 100 && typeof msKeygen === "undefined"; i++) {
      await new Promise(r => setTimeout(r, 30));
    }
    if (typeof msKeygen === "undefined") throw new Error("wasm did not initialise");
  })();
  return wasmReady;
}

// Stream a File through the Go SHA-256 hasher. The file never sits in memory
// whole -- this is the browser equivalent of io.Copy into sha256.New().
async function hashFile(file, onProgress) {
  const { id } = msHashInit();
  let off = 0;
  while (off < file.size) {
    const slice = file.slice(off, Math.min(off + CHUNK, file.size));
    const buf = new Uint8Array(await slice.arrayBuffer());
    const r = msHashUpdate(id, buf);
    if (r.error) throw new Error(r.error);
    off += buf.length;
    if (onProgress) onProgress(off / file.size);
  }
  const fin = msHashFinal(id);
  if (fin.error) throw new Error(fin.error);
  return fin;
}

const readBytes = async f => new Uint8Array(await f.arrayBuffer());
const download = (name, bytes) => {
  const blob = new Blob([bytes], { type: "application/octet-stream" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url; a.download = name; a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
};
const fmtBytes = n =>
  n < 1024 ? n + " B"
  : n < 1048576 ? (n / 1024).toFixed(1) + " KB"
  : n < 1073741824 ? (n / 1048576).toFixed(1) + " MB"
  : (n / 1073741824).toFixed(2) + " GB";

// ---------- shared bits ----------
function Drop({ label, file, onFile, accept }) {
  const ref = useRef();
  const [over, setOver] = useState(false);
  return h("div", {
    className: "drop" + (file ? " set" : "") + (over ? " over" : ""),
    onClick: () => ref.current.click(),
    onDragOver: e => { e.preventDefault(); setOver(true); },
    onDragLeave: () => setOver(false),
    onDrop: e => {
      e.preventDefault(); setOver(false);
      if (e.dataTransfer.files[0]) onFile(e.dataTransfer.files[0]);
    },
  },
    h("input", { type: "file", ref, accept, style: { display: "none" },
      onChange: e => e.target.files[0] && onFile(e.target.files[0]) }),
    file ? h("b", null, file.name) : h("b", null, label),
    file ? fmtBytes(file.size) : "click or drop"
  );
}

const MARK = { pass: "✓", fail: "✗", skipped: "·" };

function Pipeline({ result }) {
  if (!result) return null;
  const checks = JSON.parse(result.checks);
  return h("div", { className: "panel" },
    h("div", { className: "verdict " + (result.ok ? "ok" : "no") },
      result.ok ? "VERIFIED — exit 0" : "REFUSED — exit " + result.exit_code),
    checks.map(c => h("div", { key: c.n, className: "check " + c.status },
      h("div", { className: "mark" }, MARK[c.status]),
      h("div", null,
        h("div", { className: "cname" }, c.name),
        c.detail ? h("div", { className: "cdetail" }, c.detail) : null)))
  );
}

function Provenance({ manifest }) {
  if (!manifest) return null;
  const m = JSON.parse(manifest);
  const row = (k, v) => h("tr", { key: k }, h("td", null, k), h("td", null, String(v)));
  return h("div", { className: "panel" }, h("table", null, h("tbody", null,
    row("artifact", m.artifact_name), row("bytes", m.artifact_bytes),
    row("digest", m.digest), row("hash_alg", m.hash_alg), row("sig_alg", m.sig_alg),
    row("training_source", m.training_source), row("version", m.version),
    row("created_at", m.created_at))));
}

function Err({ msg }) {
  if (!msg) return null;
  return h("div", { className: "panel" },
    h("div", { className: "verdict no" }, "ERROR"),
    h("div", { className: "cdetail" }, msg));
}

// ---------- publisher ----------
function Publisher() {
  const [keys, setKeys] = useState(null);
  const [model, setModel] = useState(null);
  const [src, setSrc] = useState("imagenet-1k subset A, commit 9f2c1ab");
  const [ver, setVer] = useState("v1.0.0");
  const [prog, setProg] = useState(0);
  const [busy, setBusy] = useState("");
  const [out, setOut] = useState(null);
  const [err, setErr] = useState("");

  const genKeys = async () => {
    setErr(""); setBusy("keys");
    try {
      await loadWasm();
      const k = msKeygen();
      if (k.error) throw new Error(k.error);
      setKeys(k);
    } catch (e) { setErr(e.message); } finally { setBusy(""); }
  };

  const doSign = async () => {
    setErr(""); setOut(null); setBusy("sign"); setProg(0);
    try {
      await loadWasm();
      const fin = await hashFile(model, setProg);
      const mm = msBuildManifest(model.name, fin.bytes, fin.digest, src, ver);
      if (mm.error) throw new Error(mm.error);
      const manB = enc.encode(mm.manifest);
      const s = msSign(keys.key, manB);
      if (s.error) throw new Error(s.error);
      setOut({ manifest: mm.manifest, manB, sig: s.sig, sigBytes: s.sig_bytes,
               elapsed: s.elapsed, digest: fin.digest, bytes: fin.bytes });
    } catch (e) { setErr(e.message); } finally { setBusy(""); }
  };

  return h("div", null,
    h("div", { className: "panel ok-note" },
      h("b", null, "Your private key never leaves this browser."),
      " Keys are generated here, the model is hashed here, and the signature is",
      " computed here. The server is never sent the private key and never sees",
      " the model file. Verified: a signature made in this page is accepted by",
      " the command-line tool."),

    h("div", { className: "panel" },
      h("h2", null, h("span", { className: "n" }, "1"), "Generate a publisher keypair"),
      h("button", { className: "go", onClick: genKeys, disabled: busy === "keys" },
        busy === "keys" ? "Generating…" : "Generate ML-DSA-65 keypair"),
      keys && h("div", null,
        h("table", { style: { marginTop: 14 } }, h("tbody", null,
          h("tr", null, h("td", null, "algorithm"), h("td", null, keys.algorithm)),
          h("tr", null, h("td", null, "public key"), h("td", null, keys.pub_bytes + " bytes")),
          h("tr", null, h("td", null, "private key"), h("td", null, keys.key_bytes + " bytes")))),
        h("div", { style: { marginTop: 14 } },
          h("button", { className: "go ghost", onClick: () => download("publisher.pub", keys.pub) },
            "Download publisher.pub"),
          h("button", { className: "go ghost", onClick: () => download("publisher.key", keys.key) },
            "Download publisher.key")),
        h("div", { className: "hint" },
          "Give consumers publisher.pub. Keep publisher.key secret — anyone who has it becomes you, and there is no revocation."))),

    h("div", { className: "panel" },
      h("h2", null, h("span", { className: "n" }, "2"), "Select the model and describe it"),
      h(Drop, { label: "model.onnx", file: model, onFile: setModel }),
      h("div", { className: "grid2", style: { marginTop: 14 } },
        h("div", null, h("label", null, "training source"),
          h("input", { type: "text", value: src, onChange: e => setSrc(e.target.value) })),
        h("div", null, h("label", null, "version"),
          h("input", { type: "text", value: ver, onChange: e => setVer(e.target.value) }))),
      h("div", { className: "hint" },
        "The model is streamed through SHA-256 in 1 MB chunks — a multi-gigabyte file never enters memory whole.")),

    h("div", { className: "panel" },
      h("h2", null, h("span", { className: "n" }, "3"), "Sign"),
      h("button", { className: "go green", onClick: doSign,
        disabled: !keys || !model || busy === "sign" },
        busy === "sign" ? "Hashing and signing…" : "Hash and sign in this browser"),
      !keys && h("div", { className: "hint" }, "Generate a keypair first."),
      busy === "sign" && h("div", { className: "bar" },
        h("i", { style: { width: (prog * 100).toFixed(1) + "%" } }))),

    h(Err, { msg: err }),

    out && h("div", null,
      h("div", { className: "panel" },
        h("div", { className: "verdict ok" }, "SIGNED"),
        h("table", null, h("tbody", null,
          h("tr", null, h("td", null, "artifact bytes"), h("td", null, out.bytes)),
          h("tr", null, h("td", null, "digest"), h("td", null, out.digest)),
          h("tr", null, h("td", null, "signature"), h("td", null, out.sigBytes + " bytes")),
          h("tr", null, h("td", null, "signing time"), h("td", null, out.elapsed)))),
        h("div", { style: { marginTop: 14 } },
          h("button", { className: "go ghost", onClick: () => download("manifest.json", out.manB) },
            "Download manifest.json"),
          h("button", { className: "go ghost", onClick: () => download("model.sig", out.sig) },
            "Download model.sig"))),
      h("div", { className: "panel" },
        h("div", { className: "hint", style: { margin: "0 0 10px" } },
          "The exact bytes that were signed — a verifier reads these back and checks the signature before parsing anything:"),
        h("pre", null, out.manifest)))
  );
}

// ---------- consumer ----------
function Consumer() {
  const [pub, setPub] = useState(null);
  const [model, setModel] = useState(null);
  const [man, setMan] = useState(null);
  const [sig, setSig] = useState(null);
  const [prog, setProg] = useState(0);
  const [busy, setBusy] = useState(false);
  const [res, setRes] = useState(null);
  const [err, setErr] = useState("");

  const run = async () => {
    setErr(""); setRes(null); setBusy(true); setProg(0);
    try {
      await loadWasm();
      const fin = await hashFile(model, setProg);
      const r = msVerify(await readBytes(pub), await readBytes(man),
                         await readBytes(sig), fin.digest, fin.bytes);
      if (r.error) throw new Error(r.error);
      setRes(r);
    } catch (e) { setErr(e.message); } finally { setBusy(false); }
  };

  const ready = pub && model && man && sig;
  return h("div", null,
    h("div", { className: "panel" },
      h("div", { className: "chain" },
`publisher.key ─signs─→ manifest.json ─contains─→ sha256(model.onnx)
                          │                          │
                      model.sig                      │
                          │                          │
  publisher.pub ─verifies─┘                          │
                          └──── re-hash, compare ────┘
                                      │
                            only then: open the file`)),

    h("div", { className: "panel" },
      h("h2", null, "Supply the four files"),
      h("div", { className: "grid4" },
        h(Drop, { label: "publisher.pub", file: pub, onFile: setPub }),
        h(Drop, { label: "model.onnx", file: model, onFile: setModel }),
        h(Drop, { label: "manifest.json", file: man, onFile: setMan }),
        h(Drop, { label: "model.sig", file: sig, onFile: setSig })),
      h("button", { className: "go", style: { marginTop: 16 }, onClick: run, disabled: !ready || busy },
        busy ? "Verifying…" : "Run the four checks"),
      busy && h("div", { className: "bar" }, h("i", { style: { width: (prog * 100).toFixed(1) + "%" } })),
      h("div", { className: "hint" },
        "Everything runs in this browser. Nothing is uploaded — you do not have to trust this server's verdict.")),

    h(Err, { msg: err }),
    h(Pipeline, { result: res }),
    res && res.ok && h(Provenance, { manifest: res.manifest }),

    h("div", { className: "panel warn" },
      h("b", null, "What a green result does not prove."),
      " Verification is only as good as the public key you supplied — if an attacker",
      " gave you publisher.pub, everything above passes and means nothing. A complete,",
      " authentic ", h("i", null, "older"), " release also passes every check: signatures",
      " prove authenticity, never freshness.")
  );
}

// ---------- attacks ----------
const ATTACKS = [
  { id: "tamper_weights", star: 1, name: "Tampered weights — flip one byte of the model", want: 4,
    why: "The digest binds the bytes. Check 3 re-hashes and refuses." },
  { id: "tamper_manifest", star: 1, name: "Tampered manifest — edit training_source", want: 2,
    why: "Metadata sits inside the signed region, so check 1 breaks." },
  { id: "rollback", star: 1, name: "Rollback — v1 manifest and signature with a v2 artifact", want: 4,
    why: "Digests differ. But a COMPLETE authentic v1 bundle would pass — signatures prove authenticity, never freshness." },
  { id: "alg_unsigned", star: 1, name: "Algorithm confusion — edit sig_alg to Ed25519", want: 2,
    why: "The edit is inside the signed region, so check 1 kills it. Check 2 never runs — this does NOT test check 2." },
  { id: "alg_signed", star: 1, name: "Algorithm confusion — publisher SIGNS the Ed25519 manifest", want: 3,
    why: "Check 1 passes legitimately. Check 2 is what refuses. The only case that proves we never dispatch on the algorithm field." },
  { id: "wrong_key", star: 1, name: "Wrong key — signed with key B, verified with key A", want: 2,
    why: "Verification is bound to one specific public key." },
  { id: "sig_truncated", name: "Signature truncated to half length", want: 2,
    why: "Malformed signature, refused cleanly with no panic." },
  { id: "sig_empty", name: "Signature is 0 bytes", want: 2,
    why: "Malformed signature, refused cleanly with no panic." },
  { id: "sig_random", name: "Signature is random bytes of the correct length", want: 2,
    why: "Right length, invalid signature. Lattice verification refuses." },
  { id: "same_size", name: "Artifact swapped for a different file of the same size", want: 4,
    why: "Length is not identity. The digest binds content." },
];

function Attacks() {
  const [ready, setReady] = useState(false);
  const [rows, setRows] = useState({});
  const [detail, setDetail] = useState(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const base = useRef(null);

  const setup = async () => {
    setErr(""); setBusy(true);
    try {
      await loadWasm();
      const k = msKeygen();
      const data = new Uint8Array(65536);
      crypto.getRandomValues(data);
      const { id } = msHashInit();
      msHashUpdate(id, data);
      const fin = msHashFinal(id);
      const mm = msBuildManifest("model.onnx", fin.bytes, fin.digest, "imagenet-1k subset A", "v1.0.0");
      const manB = enc.encode(mm.manifest);
      const s = msSign(k.key, manB);
      base.current = { k, data, fin, manifest: mm.manifest, manB, sig: s.sig };
      setReady(true); setRows({});
    } catch (e) { setErr(e.message); } finally { setBusy(false); }
  };

  const runOne = async id => {
    const b = base.current;
    let pub = b.k.pub, manB = b.manB, sig = b.sig, digest = b.fin.digest, bytes = b.fin.bytes;

    if (id === "tamper_weights") {
      const d = new Uint8Array(b.data); d[d.length >> 1] ^= 0xff;
      const { id: hid } = msHashInit(); msHashUpdate(hid, d);
      const f = msHashFinal(hid); digest = f.digest;
    } else if (id === "rollback" || id === "same_size") {
      const d = new Uint8Array(b.data.length); crypto.getRandomValues(d);
      const { id: hid } = msHashInit(); msHashUpdate(hid, d);
      const f = msHashFinal(hid); digest = f.digest;
    } else if (id === "tamper_manifest") {
      manB = enc.encode(b.manifest.replace("imagenet-1k", "HACKED-CORPUS"));
    } else if (id === "alg_unsigned") {
      manB = enc.encode(b.manifest.replace('"sig_alg": "ML-DSA-65"', '"sig_alg": "Ed25519"'));
    } else if (id === "alg_signed") {
      manB = enc.encode(b.manifest.replace('"sig_alg": "ML-DSA-65"', '"sig_alg": "Ed25519"'));
      sig = msSign(b.k.key, manB).sig;
    } else if (id === "wrong_key") {
      pub = msKeygen().pub;
    } else if (id === "sig_truncated") {
      sig = b.sig.slice(0, b.sig.length >> 1);
    } else if (id === "sig_empty") {
      sig = new Uint8Array(0);
    } else if (id === "sig_random") {
      sig = new Uint8Array(3309); crypto.getRandomValues(sig);
    }

    const r = msVerify(pub, manB, sig, digest, bytes);
    const spec = ATTACKS.find(a => a.id === id);
    const held = r.exit_code === spec.want;
    setRows(x => ({ ...x, [id]: { held, code: r.exit_code } }));
    setDetail({ name: spec.name, result: r });
    return held;
  };

  const runAll = async () => {
    setBusy(true);
    let held = 0;
    for (const a of ATTACKS) { if (await runOne(a.id)) held++; await new Promise(r => setTimeout(r, 60)); }
    setDetail({ summary: held + " of " + ATTACKS.length + " attacks refused", allHeld: held === ATTACKS.length });
    setBusy(false);
  };

  return h("div", null,
    h("div", { className: "panel" },
      h("h2", null, "Attack playground"),
      h("div", { className: "hint", style: { margin: "0 0 14px" } },
        "Builds a valid signed bundle in this browser, then attacks it. Every case must be refused, and each must die at the correct check."),
      h("button", { className: "go", onClick: setup, disabled: busy },
        ready ? "Rebuild a fresh bundle" : "Build a signed bundle"),
      ready && h("button", { className: "go green", onClick: runAll, disabled: busy }, "Run all attacks")),

    h(Err, { msg: err }),

    ready && h("div", { className: "panel" }, ATTACKS.map(a => {
      const r = rows[a.id];
      return h("div", { className: "atk", key: a.id },
        h("div", { className: "t" },
          h("b", null, a.star ? h("span", { className: "star" }, "★ ") : null, a.name),
          h("small", null, a.why)),
        h("div", { className: "res " + (r ? (r.held ? "held" : "broke") : "") },
          r ? (r.held ? "held · exit " : "BROKE · exit ") + r.code : "want " + a.want),
        h("button", { className: "go ghost", style: { margin: 0, padding: "6px 13px", fontSize: 13 },
          onClick: () => runOne(a.id), disabled: busy }, "Run"));
    })),

    detail && detail.summary && h("div", { className: "panel" },
      h("div", { className: "verdict " + (detail.allHeld ? "ok" : "no") }, detail.summary.toUpperCase())),
    detail && detail.result && h("div", null,
      h("div", { className: "panel" }, h("div", { className: "hint", style: { margin: 0 } }, detail.name)),
      h(Pipeline, { result: detail.result }))
  );
}

// ---------- app ----------
function App() {
  const [tab, setTab] = useState("publisher");
  const [wasm, setWasm] = useState("loading");
  useEffect(() => { loadWasm().then(() => setWasm("ready")).catch(e => setWasm("failed: " + e.message)); }, []);

  const tabs = [["publisher", "Publisher"], ["consumer", "Consumer"], ["attacks", "Attacks"]];
  return h("div", { className: "wrap" },
    h("header", null,
      h("h1", null, "modelsig"),
      h("span", { className: "badge" + (wasm === "ready" ? "" : " load") },
        wasm === "ready" ? "ML-DSA-65 · FIPS 204 · in-browser" : wasm)),
    h("div", { className: "sub" },
      "Post-quantum signing for model artifacts. All cryptography runs in your browser via WebAssembly — the same Go code as the CLI."),
    h("nav", null, tabs.map(([k, label]) =>
      h("button", { key: k, className: tab === k ? "on" : "", onClick: () => setTab(k) }, label))),
    tab === "publisher" ? h(Publisher) : tab === "consumer" ? h(Consumer) : h(Attacks)
  );
}

ReactDOM.createRoot(document.getElementById("root")).render(h(App));
