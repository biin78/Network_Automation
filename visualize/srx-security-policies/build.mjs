#!/usr/bin/env node
// Standalone HTML builder for "How SRX Security Policies Work" (Visualize Studio · Engine C).
//
//   node visualize/srx-security-policies/build.mjs [--out <page.html>]
//
// Needs the Visualize skill (https://github.com/Aaryan1524/Visualize) with `npm install` run in it.
// Looks for it at $VISUALIZE_SKILL, else ~/.claude/skills/visualize.
import { createRequire } from "node:module";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const SKILL = resolve(process.env.VISUALIZE_SKILL || join(homedir(), ".claude", "skills", "visualize"));
if (!existsSync(join(SKILL, "src", "studio", "director.mjs"))) {
  console.error(`Visualize skill not found at ${SKILL}. Clone it there or set VISUALIZE_SKILL.`);
  process.exit(1);
}
const { studioPage } = await import(pathToFileURL(join(SKILL, "src", "studio", "director.mjs")).href);
const { buildSync } = createRequire(join(SKILL, "package.json"))("esbuild");

const outArg = process.argv.indexOf("--out");
const out = outArg > 0 ? resolve(process.argv[outArg + 1]) : join(HERE, "dist", "srx-security-policies.html");

// Offline Kokoro narration is embedded automatically once voice.json exists.
const voicePath = join(HERE, "voice.json");
const VOICE = existsSync(voicePath) ? JSON.parse(readFileSync(voicePath, "utf8")) : null;

const modelSrc = readFileSync(join(HERE, "model.mjs"), "utf8");

const engineBundle = buildSync({
  entryPoints: [join(HERE, "scene.mjs")],
  bundle: true,
  write: false,
  format: "iife",
  platform: "browser",
  target: ["es2022"],
  minify: true,
  alias: { "@visualize/engine-c": join(SKILL, "src", "studio", "engine-c.ts") },
  nodePaths: [join(SKILL, "node_modules")],
}).outputFiles[0].text;

// Stage indices (see SRX_STAGES in model.mjs)
const S = { screens: 0, dnat: 1, route: 2, zones: 3, policy: 4, snat: 5, session: 6 };
// Probe indices (see SRX_PROBES in model.mjs)
const P = { staffWeb: 0, quarantined: 1, guestTelnet: 2, guestWeb: 3 };

const REVEAL_RULES = ["zones", "packet", "path", "rules"];
const REVEAL_ALL = [...REVEAL_RULES, "threads", "fastpath"];
// Final step: hide the zone-pair tiles (the zone circles still show the pair) so the challenge card has room.
const REVEAL_FINAL = ["zones", "path", "rules", "threads", "pkt_src", "pkt_dst", "pkt_app"];

const STEPS = [
  {
    step: 0,
    tab: "Zones",
    title: "Interfaces belong to zones; policies belong to zone pairs",
    narration:
      "On an SRX, every interface that passes traffic is bound to a security zone, and security policies are written for a zone pair: a from-zone and a to-zone. Here a staff laptop in the trust zone opens an HTTPS connection, and the firewall does not know the to-zone yet.",
    focus: ["zones", "pkt_from", "pkt_to"],
    reveal: REVEAL_RULES,
    camera: { preset: "overview", zoom: 1.0 },
    sim: { probe: P.staffWeb, stage: S.screens, phase: 0 },
    callouts: [{ target: "zone_trust_bottom", label: "ge-0/0/1.0 is in trust", place: "bottom" }],
    tryOut: null,
  },
  {
    step: 1,
    tab: "First packet",
    title: "The first packet walks the first-packet path",
    narration:
      "The first packet of a new flow takes the first-packet path. Screens run, static and destination NAT rewrite the destination, then a route lookup picks the egress interface. That interface's zone, untrust, becomes the to-zone.",
    focus: ["path", "pkt_to", "zone_untrust"],
    reveal: REVEAL_RULES,
    camera: { preset: "path", zoom: 1.04 },
    sim: { probe: P.staffWeb, stage: S.zones, phase: 0 },
    callouts: [{ target: "stage_route_bottom", label: "egress interface → to-zone", place: "bottom" }],
    tryOut: null,
  },
  {
    step: 2,
    tab: "Match fields",
    title: "Zone pair picks the rule set; rules match source, destination, application",
    narration:
      "Now the policy lookup has its inputs. The zone pair selects the trust to untrust rule set, and each rule matches on source address, destination address and application. Destination NAT already ran, so rules see the translated destination; source NAT runs later, so they see the original source.",
    focus: ["packet", "rules"],
    reveal: REVEAL_RULES,
    camera: { preset: "overview", zoom: 1.0 },
    sim: { probe: P.staffWeb, stage: S.zones, phase: 0 },
    callouts: [{ target: "pkt_dst_bottom", label: "post-DNAT (unchanged here)", place: "bottom" }],
    tryOut: null,
  },
  {
    step: 3,
    tab: "First match",
    title: "Rules are read top-down; the first match wins",
    narration:
      "Rules are read top-down, from first to last, and the first match wins. Any rule above the match that does not fit is skipped; the staff laptop matches allow-staff and is permitted, and every rule below the match is never read.",
    focus: ["rules", "threads", "stage_policy"],
    reveal: REVEAL_ALL,
    camera: { preset: "rules", zoom: 0.95 }, // keeps the "first match wins" callout clear of the subtitle at 1280x800
    sim: { probe: P.staffWeb, stage: S.policy, phase: 0 },
    callouts: [{ target: "tile_allow-staff_bottom", label: "first match wins", place: "bottom" }],
    tryOut: null,
  },
  {
    step: 4,
    tab: "Default deny",
    title: "No match: global policies, then default deny-all",
    narration:
      "Now a guest tries telnet. It fails all three rules, so the SRX checks global policies next. Nothing matches there either, so the default policy, deny-all, silently drops it. A reject action would also send a TCP reset, or an ICMP unreachable for UDP.",
    focus: ["rules", "threads", "stage_policy", "pkt_src", "pkt_app"],
    reveal: REVEAL_ALL,
    camera: { preset: "rules", zoom: 1.0 },
    sim: { probe: P.guestTelnet, stage: S.policy, phase: 0 },
    callouts: [{ target: "pkt_app_bottom", label: "no rule matches telnet", place: "bottom" }],
    tryOut: null,
  },
  {
    step: 5,
    tab: "Fast path",
    title: "A permit installs a session; later packets take the fast path",
    narration:
      "Back to the staff laptop's permitted flow. Its first packet installed a session with a forward and a reverse wing. Later packets, including the server's replies, match that session and take the fast path, skipping the route, zone and policy lookups. No reverse policy is needed.",
    focus: ["path", "zones", "fastpath"],
    reveal: REVEAL_ALL,
    camera: { preset: "path", zoom: 1.0 },
    sim: { probe: P.staffWeb, stage: S.session, phase: 1 },
    callouts: [{ target: "stage_session_top", label: "session: both directions", place: "top" }],
    tryOut: null,
  },
  {
    step: 6,
    tab: "Rule order",
    title: "Order matters: a broad rule above a narrow one shadows it",
    narration:
      "Order matters. With the narrow quarantine deny on top, the quarantined host is denied. Put the broad allow-staff rule first and it shadows the deny: the host matches allow-staff and gets out, and quarantine is never read. Find these with show security shadow-policies, and fix them with insert before.",
    focus: null,
    reveal: REVEAL_FINAL,
    camera: { preset: "order", zoom: 0.9 },
    // Run to SESSION: the permitted case is visibly forwarded; a denied packet still stops at POLICY.
    sim: { probe: P.quarantined, stage: S.session, phase: 0 },
    callouts: [],
    tryOut: {
      prompt: "Switch the preset below to “Broad permit first” and watch allow-staff move ahead of quarantine.",
      checkSrc: "(sim) => sim.ruleOrder === 1 && sim.probe === 1 && sim.action === 'permit'",
      successText:
        "Verified: allow-staff now matches the quarantined host first, so the deny is shadowed and never read. Fix: insert security policies from-zone trust to-zone untrust policy quarantine before policy allow-staff.",
    },
  },
];

const html = studioPage({
  title: "How SRX Security Policies Work",
  about: "Juniper SRX · zones, first-packet path, first-match lookup, sessions",
  hint: "",
  sceneId: "srx-security-policies",
  themeDefault: "light",
  variants: [
    // Only ruleOrder belongs to the presets: every step sets probe/stage/phase itself, and anything else here
    // would be reset by a preset click (that broke the step 6 challenge in review round 1).
    { name: "specific", label: "Specific deny first", defaults: { ruleOrder: 0 } },
    { name: "broad", label: "Broad permit first", defaults: { ruleOrder: 1 } },
  ],
  controls: [
    { id: "probe", label: "Test packet", min: 0, max: 3, step: 1, unit: "" },
    { id: "stage", label: "Path stage", min: 0, max: 6, step: 1, unit: "" },
    { id: "phase", label: "Later packet", min: 0, max: 1, step: 1, unit: "" },
  ],
  telemetry: [
    { id: "zonesLabel", label: "ZONES", formatSrc: "(s) => s.zonesLabel" },
    { id: "matchLabel", label: "MATCH", formatSrc: "(s) => s.matchLabel" },
    { id: "actionLabel", label: "ACTION", formatSrc: "(s) => s.actionLabel" },
    { id: "readLabel", label: "READ", formatSrc: "(s) => s.readLabel" },
  ],
  steps: STEPS,
  voice: VOICE,
  modelSrc,
  engineBundle,
});

mkdirSync(dirname(out), { recursive: true });
writeFileSync(out, html);
console.log(`Built ${out} (${(Buffer.byteLength(html) / 1024).toFixed(1)} KB)`);
