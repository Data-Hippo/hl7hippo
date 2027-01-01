import fs from "node:fs";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const redoxHl7 = require("@redoxengine/redox-hl7-v2");

const dataDir = path.resolve(import.meta.dirname, "..", "data");
const resultsDir = path.resolve(import.meta.dirname, "..", "results");
fs.mkdirSync(resultsDir, { recursive: true });

function splitMessages(raw) {
  const parts = raw.split(/\n(?=MSH\|)/g).map((s) => s.trim()).filter(Boolean);
  return parts;
}

function getParserFn() {
  if (typeof redoxHl7.Parser === "function") {
    const p = new redoxHl7.Parser();
    if (typeof p.parse === "function") return (s) => p.parse(s);
  }
  if (typeof redoxHl7.parse === "function") return (s) => redoxHl7.parse(s);
  if (typeof redoxHl7.default?.parse === "function") return (s) => redoxHl7.default.parse(s);
  throw new Error("Could not locate parse function on @redoxengine/redox-hl7-v2: " + Object.keys(redoxHl7));
}

const parseFn = getParserFn();
const results = [];

function runBench(workload, msgs, fn) {
  // Warmup V8 JIT
  fn();
  let best = Infinity;
  let checksum = 0;
  for (let i = 0; i < 3; i++) {
    const t0 = performance.now();
    checksum = fn();
    const dt = (performance.now() - t0) / 1000;
    if (dt < best) best = dt;
  }
  const totalBytes = msgs.reduce((acc, s) => acc + Buffer.byteLength(s, "utf8"), 0);
  const mbPerSec = totalBytes / (1024 * 1024) / best;
  const msgsPerSec = msgs.length / best;
  const usPerMsg = (best * 1e6) / msgs.length;
  console.log(
    `  [${workload.padEnd(24)}] ${"@redoxengine/redox-hl7-v2".padEnd(30)} ${mbPerSec
      .toFixed(2)
      .padStart(9)} MiB/s | ${msgsPerSec.toFixed(1).padStart(11)} msg/s | ${usPerMsg
      .toFixed(2)
      .padStart(8)} us/msg`
  );
  results.push({
    workload,
    library: "@redoxengine/redox-hl7-v2",
    language: "Node.js",
    messages: msgs.length,
    bytes: totalBytes,
    seconds: Number(best.toFixed(6)),
    mb_per_sec: Number(mbPerSec.toFixed(2)),
    msgs_per_sec: Number(msgsPerSec.toFixed(1)),
    us_per_msg: Number(usPerMsg.toFixed(3)),
    note: `checksum=${checksum}`,
  });
}

console.log(`Node ${process.version}`);
for (const [wk, fname] of [
  ["small_adt_parse", "small_adt.hl7"],
  ["medium_oru_parse", "medium_oru.hl7"],
  ["large_oru_parse", "large_oru.hl7"],
]) {
  const raw = fs.readFileSync(path.join(dataDir, fname), "utf8");
  const msgs = splitMessages(raw);
  runBench(wk, msgs, () => {
    let c = 0;
    for (const s of msgs) {
      const m = parseFn(s);
      if (m) c += 1;
    }
    return c;
  });

  if (wk === "medium_oru_parse") {
    runBench("medium_oru_extract", msgs, () => {
      let c = 0;
      for (const s of msgs) {
        const m = parseFn(s);
        if (!m) continue;
        const v1 = m.MSH?.[9]?.[1];
        const v2 = m.MSH?.[10];
        const pr = m.PATIENT_RESULT?.[0];
        const v3 = pr?.PATIENT?.PID?.[3]?.[0]?.[1];
        const fn = pr?.PATIENT?.PID?.[5]?.[0]?.[1];
        const v4 = typeof fn === "string" ? fn : fn?.[1];
        const pv19 = pr?.PATIENT?.VISIT?.PV1?.[19];
        const v5 = typeof pv19 === "string" ? pv19 : pv19?.[1];
        const v6 = pr?.ORDER_OBSERVATION?.[0]?.OBSERVATION?.[0]?.OBX?.[5]?.[0];
        if (v1) c += v1.length;
        if (v2) c += v2.length;
        if (v3) c += v3.length;
        if (v4) c += v4.length;
        if (v5) c += v5.length;
        if (v6) c += v6.length;
      }
      return c;
    });
  }
}

fs.writeFileSync(
  path.join(resultsDir, "node.json"),
  JSON.stringify({ node_version: process.version, results }, null, 2)
);
