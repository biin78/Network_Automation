// Single source of truth for the "How SRX Security Policies Work" studio page.
// Imported by model.test.mjs and embedded verbatim (exports stripped) into the HTML by build.mjs,
// so it must stay dependency-free, pure and deterministic.
//
// VERIFIED_ARCHITECTURE (cross-checked 2026-12-05 against Juniper TechLibrary excerpts returned by web search;
// juniper.net itself was not reachable from the build machine)
//  - Every (logical) interface is bound to a security zone. Policies live in a zone-pair context
//    (from-zone X to-zone Y); intra-zone traffic also needs a policy.
//  - First packet of a new flow: screens -> static NAT -> destination NAT -> route lookup ->
//    zone lookup (to-zone = zone of the egress interface) -> policy lookup -> reverse static NAT ->
//    source NAT -> session installed.
//  - Inside the context, `match` requires source-address, destination-address and application
//    (`any` allowed). Destination is matched post-DNAT, source pre-SNAT.
//  - Lookup is top-down and stops at the first match. No match -> global policies -> default-policy
//    (deny-all unless changed). deny = silent drop; reject = TCP RST (TCP) / ICMP port-unreachable (UDP).
//  - A permit installs a session with forward and reverse wings. Later packets and return traffic take
//    the fast path: route, zone and policy lookups are skipped (screens, TCP checks, NAT, ALG still apply).
//  - A policy fully covered by one above it is shadowed; `show security shadow-policies` lists them.

export const SRX_STAGES = [
  { id: "screens", key: "SCREENS" },
  { id: "dnat", key: "DST NAT" },
  { id: "route", key: "ROUTE" },
  { id: "zones", key: "ZONES" },
  { id: "policy", key: "POLICY" },
  { id: "snat", key: "SRC NAT" },
  { id: "session", key: "SESSION" },
];
export const SRX_STAGE = { screens: 0, dnat: 1, route: 2, zones: 3, policy: 4, snat: 5, session: 6 };
// Lookups the fast path skips because the session already holds their result.
export const SRX_FAST_PATH_SKIPS = ["route", "zones", "policy"];

export const SRX_FROM_ZONE = "trust";
export const SRX_TO_ZONE = "untrust";

// from-zone trust to-zone untrust — the zone-pair rulebase.
export const SRX_RULES = {
  quarantine: {
    name: "quarantine",
    action: "deny",
    src: "10.1.1.66/32",
    dst: "any",
    apps: ["any"],
    brief: "deny · 10.1.1.66",
  },
  "allow-staff": {
    name: "allow-staff",
    action: "permit",
    src: "10.1.1.0/24",
    dst: "any",
    apps: ["any"],
    brief: "permit · 10.1.1.0/24",
  },
  "guest-web": {
    name: "guest-web",
    action: "permit",
    src: "10.1.2.0/24",
    dst: "any",
    apps: ["junos-http", "junos-https"],
    brief: "permit · guest web",
  },
};

// Variant "specific" keeps the narrow deny on top; variant "broad" moves allow-staff above it.
export const SRX_RULE_ORDERS = [
  ["quarantine", "allow-staff", "guest-web"],
  ["allow-staff", "quarantine", "guest-web"],
];

export const SRX_PROBES = [
  { id: "staff-web", label: "staff HTTPS", src: "10.1.1.10", dst: "203.0.113.80", app: "junos-https" },
  { id: "quarantined", label: "quarantined host", src: "10.1.1.66", dst: "203.0.113.80", app: "junos-https" },
  { id: "guest-telnet", label: "guest telnet", src: "10.1.2.15", dst: "203.0.113.80", app: "junos-telnet" },
  { id: "guest-web", label: "guest HTTPS", src: "10.1.2.15", dst: "203.0.113.80", app: "junos-https" },
];

function srxClampInt(value, lo, hi, fallback) {
  const n = Number(value);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(lo, Math.min(hi, Math.round(n)));
}

function srxIpToInt(ip) {
  const parts = String(ip).split(".").map(Number);
  return (((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3]) >>> 0;
}

export function srxAddressMatches(prefix, ip) {
  if (prefix === "any") return true;
  const [net, lenStr] = String(prefix).split("/");
  const len = lenStr == null ? 32 : Number(lenStr);
  const mask = len === 0 ? 0 : (0xffffffff << (32 - len)) >>> 0;
  return ((srxIpToInt(net) & mask) >>> 0) === ((srxIpToInt(ip) & mask) >>> 0);
}

// Returns null when the rule matches, otherwise the first failing criterion.
export function srxFirstMismatch(rule, probe) {
  if (!srxAddressMatches(rule.src, probe.src)) return "source";
  if (!srxAddressMatches(rule.dst, probe.dst)) return "dest";
  if (!(rule.apps.includes("any") || rule.apps.includes(probe.app))) return "app";
  return null;
}

/**
 * Pure deterministic model of one packet meeting the trust -> untrust rulebase.
 * @param {{ ruleOrder?: number, probe?: number, stage?: number, phase?: number }} params
 *   ruleOrder 0 = specific deny first, 1 = broad permit first (variant-controlled)
 *   probe     index into SRX_PROBES
 *   stage     how far the first packet has travelled along SRX_STAGES (0..6)
 *   phase     0 = first packet of the flow, 1 = a later packet / return traffic
 * @param {string} variant "specific" | "broad"
 */
export function simModel(params, variant) {
  const p = params || {};
  const ruleOrder = srxClampInt(p.ruleOrder, 0, 1, variant === "broad" ? 1 : 0);
  const probeIdx = srxClampInt(p.probe, 0, SRX_PROBES.length - 1, 0);
  const stage = srxClampInt(p.stage, 0, SRX_STAGES.length - 1, SRX_STAGE.policy);
  const phase = srxClampInt(p.phase, 0, 1, 0);
  const probe = SRX_PROBES[probeIdx];
  const order = SRX_RULE_ORDERS[ruleOrder];

  // Full top-down evaluation (first match wins).
  const evaluated = order.map((id) => ({ id, rule: SRX_RULES[id], mismatch: srxFirstMismatch(SRX_RULES[id], probe) }));
  const matchIdx = evaluated.findIndex((e) => e.mismatch === null);
  const matched = matchIdx >= 0 ? evaluated[matchIdx].rule : null;
  const verdict = matched ? matched.action : "deny"; // default-policy deny-all
  const sessionExists = verdict === "permit";

  // A later packet only takes the fast path if the first packet installed a session.
  const fastPath = phase === 1 && sessionExists;
  const policyRan = !fastPath && stage >= SRX_STAGE.policy;
  const toZoneKnown = fastPath || stage >= SRX_STAGE.zones;
  const dropped = policyRan && verdict === "deny";
  // The first packet only leaves after source NAT and session install have run.
  const forwarded = fastPath || (policyRan && verdict === "permit" && stage >= SRX_STAGE.session);
  const rulesChecked = fastPath ? 0 : policyRan ? (matchIdx >= 0 ? matchIdx + 1 : order.length) : 0;

  const rules = evaluated.map((e, i) => {
    let status = "pending";
    let sublabel = e.rule.brief;
    if (policyRan) {
      if (matchIdx < 0 || i < matchIdx) {
        status = "skip";
        sublabel = `✕ ${e.mismatch}`;
      } else if (i === matchIdx) {
        status = "match";
        sublabel = `✓ ${e.rule.action}`;
      } else {
        status = "unread";
        sublabel = "· not read";
      }
    }
    return { id: e.id, name: e.rule.name, action: e.rule.action, status, sublabel };
  });

  // Where the packet is on the first-packet path (or which lookups the fast path skips).
  const reach = dropped ? SRX_STAGE.policy : stage;
  const path = SRX_STAGES.map((s, i) => {
    let state;
    if (fastPath) {
      state = SRX_FAST_PATH_SKIPS.includes(s.id) ? "skipped" : s.id === "session" ? "active" : "done";
    } else if (i < reach) state = "done";
    else if (i === reach) state = "active";
    else state = dropped ? "never" : "todo";
    return { id: s.id, key: s.key, state };
  });

  let matchLabel = "—";
  if (fastPath) matchLabel = "session";
  else if (policyRan) matchLabel = matched ? matched.name : "default-policy";

  const action = fastPath || policyRan ? verdict : "pending";

  return {
    ruleOrder,
    probe: probeIdx,
    probeId: probe.id,
    probeLabel: probe.label,
    stage,
    phase,
    packet: {
      fromZone: SRX_FROM_ZONE,
      toZone: toZoneKnown ? SRX_TO_ZONE : "pending",
      src: probe.src,
      dst: probe.dst,
      app: probe.app,
    },
    rules,
    path,
    matchIdx,
    matchName: matched ? matched.name : null,
    matchedBy: matched ? "zone-policy" : "default-policy",
    verdict,
    action,
    policyRan,
    fastPath,
    sessionExists,
    forwarded,
    dropped,
    toZoneKnown,
    rulesChecked,
    rulesTotal: order.length,
    zonesLabel: `${SRX_FROM_ZONE}→${toZoneKnown ? SRX_TO_ZONE : "pending"}`,
    matchLabel,
    actionLabel: action === "pending" ? "—" : action.toUpperCase(),
    readLabel: fastPath || policyRan ? `${rulesChecked}/${order.length}` : "—",
  };
}
