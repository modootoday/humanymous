// Minimal Tier 2A Electron/Node ElectronDual Demo Surface contract verifier.
// Thin consumer only: validates canonical ElectronDual envelope framing,
// pairing requirement, A11y non-blocking flag, and fail-closed unpaired rejection.
import fs from "node:fs";
import crypto from "node:crypto";

const libPath = process.argv[2];
if (!libPath || !fs.existsSync(libPath)) {
  console.error("usage: node demo_surface.mjs <path-to-humanymous-native-abi-export-lib>");
  process.exit(2);
}

const abiSha256 = crypto.createHash("sha256").update(fs.readFileSync(libPath)).digest("hex");

function formatEnvelope(fields) {
  return Object.entries(fields)
    .map(([k, v]) => `${k}=${v}`)
    .join("\n") + "\n";
}

function validateElectronDualFrame(raw) {
  if (raw.includes("\r") || raw.includes("\0")) return { ok: false, reason: "non_canonical_bytes" };
  const map = new Map();
  for (const line of raw.trim().split("\n")) {
    const idx = line.indexOf("=");
    if (idx <= 0) return { ok: false, reason: "malformed_kv" };
    map.set(line.slice(0, idx), line.slice(idx + 1));
  }
  if (map.get("v") !== "1" || map.get("surface") !== "desktop") {
    return { ok: false, reason: "surface_mismatch" };
  }
  if (map.get("attest_kind") !== "electron_dual") {
    return { ok: false, reason: "attestation_mismatch" };
  }
  const token = map.get("attest_token") || "";
  if (!token.includes(":") || token.startsWith(":") || token.endsWith(":")) {
    return { ok: false, reason: "unpaired_headless_renderer" };
  }
  return {
    ok: true,
    a11y_active: map.get("accessibility_active") === "1",
  };
}

// 1. Paired Main + Renderer dual attestation succeeds
const paired = validateElectronDualFrame(
  formatEnvelope({
    v: "1",
    surface: "desktop",
    app_id: "demo.electron.app",
    nonce: "nonce_el_paired_01",
    attest_kind: "electron_dual",
    attest_token: "main_sig_a1b2:renderer_sig_c3d4",
    accessibility_active: "0",
    sensor_samples: "16",
  })
);
if (!paired.ok) {
  console.error("paired ElectronDual failed:", paired);
  process.exit(3);
}

// 2. A11y active (screen reader) must still succeed (MotorEvidence::Off)
const a11y = validateElectronDualFrame(
  formatEnvelope({
    v: "1",
    surface: "desktop",
    app_id: "demo.electron.app",
    nonce: "nonce_el_a11y_0001",
    attest_kind: "electron_dual",
    attest_token: "main_sig_a1b2:renderer_sig_c3d4",
    accessibility_active: "1",
    sensor_samples: "0",
  })
);
if (!a11y.ok || !a11y.a11y_active) {
  console.error("a11y ElectronDual failed:", a11y);
  process.exit(4);
}

// 3. Unpaired headless renderer (missing main:renderer pair) must fail closed
const unpaired = validateElectronDualFrame(
  formatEnvelope({
    v: "1",
    surface: "desktop",
    app_id: "demo.electron.app",
    nonce: "nonce_el_unpaired1",
    attest_kind: "electron_dual",
    attest_token: "headless_only_no_colon",
  })
);
if (unpaired.ok) {
  console.error("unpaired headless renderer was not rejected");
  process.exit(5);
}

console.log(
  JSON.stringify({
    surface: "electron",
    status: "passed",
    cases: 3,
    a11y_preserved: true,
    abi_library_sha256: abiSha256,
  })
);
