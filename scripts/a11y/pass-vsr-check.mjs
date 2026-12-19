#!/usr/bin/env node
/**
 * Dynamic Virtual Screen Reader component verification for web/pass.html.
 *
 * Governed by sot:root/a11y-offline-benchmark. Loads web/pass.html into a real
 * JSDOM runtime, exercises @guidepup/virtual-screen-reader cursor traversal and
 * spoken-phrase assertions, aligns all 3 Pass sliders strictly via keyboard
 * events (zero pointer movement), and verifies live-region announcements and
 * /api/pass/solve submission.
 *
 * Claim ceiling: evidence_class = "virtual-screen-reader-component",
 * scope = "component-only". Never replaces real-human + AT attestation.
 *
 * Usage (with jsdom + @guidepup/virtual-screen-reader installed in an isolated
 * cache directory via NODE_PATH):
 *   NODE_PATH=third_party/a11y-research/.cache/vsr-runner/node_modules \
 *     node scripts/a11y/pass-vsr-check.mjs
 */

import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const { JSDOM } = require("jsdom");
const { virtual } = require("@guidepup/virtual-screen-reader");

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const repoRoot = path.resolve(__dirname, "../..");
const passHtmlPath = path.join(repoRoot, "web/pass.html");
const passHtml = fs.readFileSync(passHtmlPath, "utf8");

// Deterministic 3-row challenge (N=11, center=5, non-aligned starting keyIndices).
const mockChallenge = {
  n: 11,
  center: 5,
  rows: [
    { chars: ["A", "B", "C", "D", "E", "F", "G", "H", "I", "J", "K"], keyIndex: 2 },
    { chars: ["L", "M", "N", "O", "P", "Q", "R", "S", "T", "U", "V"], keyIndex: 7 },
    { chars: ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "X"], keyIndex: 1 },
  ],
};

let solvePayload = null;
let attestCalls = 0;

function jsonResp(obj) {
  const raw = JSON.stringify(obj);
  return {
    ok: true,
    status: 200,
    async text() {
      return raw;
    },
    async json() {
      return obj;
    },
  };
}

async function mockFetch(url, opts = {}) {
  const pathStr = String(url);
  if (pathStr === "/api/pass/new") {
    return jsonResp({
      alreadySolved: false,
      bucket: 1,
      challengeNonce: "vsr-test-nonce",
      challenge: mockChallenge,
      preflight: {
        pow: { bucket: 1, seed: "0011223344556677", difficulty: 4 },
        attestRequired: true,
      },
    });
  }
  if (pathStr === "/api/pass/pow") {
    return jsonResp({ ok: true });
  }
  if (pathStr === "/api/pass/attest") {
    attestCalls++;
    return jsonResp({ ok: true, token: "vsr-deferred-attest-token" });
  }
  if (pathStr === "/api/pass/solve") {
    solvePayload = JSON.parse(opts.body);
    return jsonResp({ ok: true, verdict: "ALLOW" });
  }
  throw new Error(`Unexpected fetch URL: ${pathStr}`);
}

const dom = new JSDOM(passHtml, {
  url: "https://localhost/pass",
  runScripts: "dangerously",
  pretendToBeVisual: true,
  beforeParse(window) {
    window.fetch = mockFetch;
    Object.defineProperty(window, "crypto", { value: webcrypto });
    window.TextEncoder = TextEncoder;
    window.TextDecoder = TextDecoder;
  },
});

const { window } = dom;
const { document } = window;

// Allow loadNew() + background PoW microtasks to settle.
async function tick(ms = 60) {
  await new Promise((resolve) => setTimeout(resolve, ms));
}
await tick(150);

const sliders = [...document.querySelectorAll('.reel[role="slider"]')];
assert.equal(sliders.length, 3, "expected 3 dynamically constructed slider rows");

// 1. Virtual Screen Reader full document traversal (zero keyboard trap check).
await virtual.start({ container: document.body });
const spoken = [];
for (let step = 0; step < 80; step++) {
  const phrase = await virtual.lastSpokenPhrase();
  spoken.push(phrase);
  if (phrase === "end of document") {
    break;
  }
  await virtual.next();
}
await virtual.stop();

assert.ok(
  spoken.includes("end of document"),
  "virtual screen reader must reach end of document without a navigation trap"
);

const joined = spoken.join(" | ");
for (const expectedFragment of [
  "main",
  "humanymous Pass",
  "Row 1 of 3",
  "Row 2 of 3",
  "Row 3 of 3",
  "Slide the selected row left",
  "Snap the selected row's key into the slot",
  "Slide the selected row right",
  "Submit",
  "New puzzle",
]) {
  assert.ok(
    joined.includes(expectedFragment),
    `virtual screen reader spoken log missing "${expectedFragment}"; got: ${joined}`
  );
}

// 2. Keyboard-only alignment of all 3 rows (zero pointer moves).
function dispatchKey(target, key) {
  target.dispatchEvent(
    new window.KeyboardEvent("keydown", { key, bubbles: true, cancelable: true })
  );
}

// Row 1: keyIndex=2 -> center=5 via 3x ArrowRight (+1 test of End then Home).
sliders[0].focus();
dispatchKey(sliders[0], "End");
assert.equal(sliders[0].getAttribute("aria-valuenow"), String((2 + 10) % 11));
dispatchKey(sliders[0], "Home");
assert.equal(sliders[0].getAttribute("aria-valuenow"), "5");

// Move focus to Row 2 via ArrowDown; align keyIndex=7 -> center=5 via 2x ArrowLeft.
dispatchKey(sliders[0], "ArrowDown");
assert.equal(document.activeElement, sliders[1], "ArrowDown must move focus to Row 2");
dispatchKey(sliders[1], "ArrowLeft");
dispatchKey(sliders[1], "ArrowLeft");
assert.equal(sliders[1].getAttribute("aria-valuenow"), "5");

// Move focus to Row 3 via ArrowDown; align keyIndex=1 -> center=5 via Home.
dispatchKey(sliders[1], "ArrowDown");
assert.equal(document.activeElement, sliders[2], "ArrowDown must move focus to Row 3");
dispatchKey(sliders[2], "Home");
assert.equal(sliders[2].getAttribute("aria-valuenow"), "5");

// Verify polite live region announces alignment completion.
await tick(50);
const liveAnnouncement = document.getElementById("live").textContent;
assert.ok(
  liveAnnouncement.includes("All 3 rows aligned. Press Submit."),
  `expected alignment live announcement, got: "${liveAnnouncement}"`
);

// 3. Verify attest is deferred until Submit (eliminating 60-120s AT timeout trap),
// then submit strictly via keyboard/button activation with zero mouse movement.
assert.equal(
  attestCalls,
  0,
  "/api/pass/attest must be deferred until Submit so slow AT users never expire"
);
document.getElementById("submit").click();
await tick(120);

assert.equal(attestCalls, 1, "/api/pass/attest must run exactly once on Submit");
assert.ok(solvePayload !== null, "/api/pass/solve must be called on Submit");
assert.equal(
  solvePayload.attestToken,
  "vsr-deferred-attest-token",
  "deferred attestToken must be attached to /api/pass/solve"
);
assert.equal(solvePayload.moves, 0, "keyboard-only solve must have zero mouse moves");
assert.ok(solvePayload.keys >= 5, `expected >= 5 key actions, got ${solvePayload.keys}`);
for (let r = 0; r < 3; r++) {
  const aligned = (mockChallenge.rows[r].keyIndex + solvePayload.offsets[r]) % mockChallenge.n;
  assert.equal(aligned, mockChallenge.center, `row ${r + 1} offset not aligned`);
}

const statusText = document.getElementById("status").textContent;
assert.ok(
  statusText.includes("additional check completed"),
  `expected completion status, got: "${statusText}"`
);

// 4. Conditional deception A11y isolation check (sot:root/conditional-deception):
// Injecting the exact decoy_field_snippet markup must produce ZERO extra spoken
// phrases in @guidepup/virtual-screen-reader.
const decoyHtml =
  '<div aria-hidden="true" hidden style="display:none!important">' +
  '<a href="/.well-known/decoy-trap" tabindex="-1" rel="nofollow noindex" aria-hidden="true"></a>' +
  '<input type="text" name="hp_company_site" tabindex="-1" autocomplete="new-password" aria-hidden="true" readonly>' +
  "</div>";
const decoyDom = new JSDOM(
  `<!doctype html><html lang="en"><body><main><h1>Visible Page</h1><p>Content</p>${decoyHtml}</main></body></html>`,
  { url: "https://localhost/decoy-check", pretendToBeVisual: true }
);
await virtual.start({ container: decoyDom.window.document.body });
const decoySpoken = [];
for (let step = 0; step < 30; step++) {
  const phrase = await virtual.lastSpokenPhrase();
  decoySpoken.push(phrase);
  if (phrase === "end of document") {
    break;
  }
  await virtual.next();
}
await virtual.stop();
const decoyJoined = decoySpoken.join(" | ");
for (const forbidden of ["decoy-trap", "hp_company_site", "textbox", "link"]) {
  assert.ok(
    !decoyJoined.toLowerCase().includes(forbidden),
    `conditional decoy leaked into virtual screen reader speech ("${forbidden}"): ${decoyJoined}`
  );
}

console.log(
  JSON.stringify(
    {
      schema: "humanymous.a11y-vsr-check/1",
      evidence_class: "virtual-screen-reader-component",
      scope: "component-only",
      target: "web/pass.html",
      vsr_steps: spoken.length,
      reached_end_of_document: true,
      decoy_vsr_isolated: true,
      keyboard_only_moves: solvePayload.moves,
      keyboard_only_keys: solvePayload.keys,
      live_announcement: liveAnnouncement,
      status_text: statusText,
      spoken_phrases_sample: spoken.slice(0, 20),
    },
    null,
    2
  )
);
