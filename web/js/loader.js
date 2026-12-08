// loader.js — orchestrates the client detection flow via Rust WASM:
//   1. injector.js has already run (imported first) → pristine refs + CDP flags
//   2. instantiate the Rust WASM BrowserCollector (L1-L3, guard, behavior)
//   3. observe behavior over the sampling window
//   4. assemble + post the ClientReport via report_json()
//   5. render the verdict

import { nativeRefs } from './injector.js';
import { postReport } from './transport.js';
import { initRIT } from './rit.js';
import { solveAndSubmit } from './pow.js';

const out = document.getElementById('out');
const log = (o) => { if (out) out.textContent = typeof o === 'string' ? o : JSON.stringify(o, null, 2); };

async function loadWasm() {
  const mod = await import('/static/detector.js');
  const resp = await nativeRefs.fetch('/static/detector.wasm', {
    credentials: 'same-origin',
  });
  if (!resp.ok) {
    throw new Error('detector.wasm HTTP ' + resp.status);
  }
  await mod.default({ module_or_path: resp });
  return mod;
}

async function run() {
  log('running WASM detector…');
  await initRIT();          // fetch session + first RIT seed (SoT-07)
  const mod = await loadWasm();
  const collector = new mod.BrowserCollector();
  let report;
  try {
    collector.enable_guard_hooks();

    // Observe behavior, then attach the summary and post. The window is long
    // enough to capture the LLM inference-loop cadence (multi-second pauses); a
    // production detector would observe over the session and re-score (SoT-16).
    log('observing behavior… move the mouse / type to build a human profile');
    await new Promise((r) => setTimeout(r, 6000));
    report = JSON.parse(await collector.report_json());
  } finally {
    try { collector.stop(); } catch (_) {}
    try { collector.free(); } catch (_) {}
  }

  let verdict = await postReport(report);

  // If challenged, solve the proof-of-work to prove CPU work and upgrade trust
  // (SoT-13). A real browser solves in well under a second.
  if (verdict.verdict === 'CHALLENGE' && verdict._powChallenge) {
    log('solving proof-of-work challenge…');
    try {
      const upgraded = await solveAndSubmit(verdict._powChallenge);
      if (upgraded && upgraded.ok) verdict = { ...verdict, verdict: upgraded.verdict, riskScore: upgraded.riskScore, powUpgraded: true };
    } catch (_) {}
  }
  log(verdict);
}

run().catch((e) => log('error: ' + e.message));
