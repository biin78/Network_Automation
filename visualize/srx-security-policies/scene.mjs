import { createEditorialStage } from "@visualize/engine-c";

/**
 * SRX security policies — Engine C tactile scene (1120 × 640 logical).
 *   Top row   : the packet's lookup fields (stageNode tiles) — zone pair + source, destination, application.
 *   Middle    : trust zone ○ → FIRST-PACKET PATH strip (screens … session) → ○ untrust zone.
 *   Bottom    : the trust → untrust rulebase as a milled rail, read left to right (top-down in Junos),
 *               with a drop-off edge for "no match → global → default deny-all".
 *   Threads   : POLICY key → each rule it read; only the matching rule's thread is lit.
 * VERIFIED_ARCHITECTURE: see model.mjs header (Juniper Junos flow + policy docs).
 */

const W = 1120;
const H = 640;
const CAMERA_PRESETS = {
  overview: { x: 560, y: 268, zoom: 1.0 },
  packet: { x: 560, y: 214, zoom: 1.06 },
  path: { x: 560, y: 248, zoom: 1.04 },
  rules: { x: 586, y: 300, zoom: 1.03 },
  // Final step: content sits lower so the top-left challenge card (which grows once verified) stays clear.
  order: { x: 590, y: 238, zoom: 0.9 },
};

const ROW_Y = 64; // packet tiles
const LANE_Y = 236; // centre line of zones + strip
const RAIL_Y = 352; // rulebase rail
const ITEM_W = 96;
const STRIP_W = 7 * ITEM_W + 6 * 10;
const STRIP_X = Math.round((W - STRIP_W) / 2);

const FIELDS = [
  ["pkt_from", "fromZone", "from-zone"],
  ["pkt_to", "toZone", "to-zone"],
  ["pkt_src", "src", "source-address"],
  ["pkt_dst", "dst", "destination-address"],
  ["pkt_app", "app", "application"],
];

const verdictAccent = (v) => (v === "permit" ? "teal" : "ember");

export function mount(canvas, ctx = {}) {
  const stage = createEditorialStage(canvas, {
    width: W,
    height: H,
    grid: 16,
    theme: ctx.theme === "dark" ? "dark" : "light",
    cameraPresets: CAMERA_PRESETS,
    initialCamera: "overview",
  });

  function sync(sim) {
    if (!sim || !sim.packet) return;
    const active = new Set(["path", "rules", "zone_trust", "zone_untrust", "pipe_in", "pipe_out"]);

    // 1 · Packet lookup fields
    const tileW = 150;
    const rowX = Math.round((W - (5 * tileW + 4 * 14)) / 2);
    FIELDS.forEach(([id, key, sub], i) => {
      active.add(id);
      stage.stageNode(id, {
        x: rowX + i * (tileW + 14), y: ROW_Y, w: tileW, h: 62,
        value: String(sim.packet[key]), sublabel: sub,
        state: id === "pkt_to" && !sim.toZoneKnown ? "muted" : "idle",
        accent: "cobalt", group: "packet",
      });
    });

    // 2 · Zones and the first-packet / fast path strip
    stage.stageNode("zone_trust", { x: 58, y: LANE_Y - 42, shape: "circle", r: 42, value: "trust", sublabel: "zone", accent: "cobalt", group: "zones" });
    stage.stageNode("zone_untrust", { x: W - 142, y: LANE_Y - 42, shape: "circle", r: 42, value: "untrust", sublabel: "zone", accent: "cobalt", group: "zones" });
    stage.flowPipe("pipe_in", { from: [144, LANE_Y], to: [STRIP_X - 8, LANE_Y], active: true, accent: "cobalt", rate: 0.9, group: "zones" });
    stage.flowPipe("pipe_out", {
      from: [STRIP_X + STRIP_W + 8, LANE_Y], to: [W - 144, LANE_Y],
      active: sim.forwarded, accent: "teal", rate: 0.9, group: "zones",
    });

    const policyAccent = sim.policyRan ? verdictAccent(sim.verdict) : "cobalt";
    stage.strip("path", {
      x: STRIP_X, y: LANE_Y - 23, itemW: ITEM_W, itemH: 46, gap: 10, group: "path",
      eyebrow: sim.fastPath ? "FAST PATH · SESSION MATCHED ON ARRIVAL" : "FIRST-PACKET PATH",
      items: sim.path.map((s) => ({
        id: `stage_${s.id}`, key: s.key,
        active: s.state === "active",
        occupied: s.state === "done" || s.state === "active",
        dimmed: s.state === "skipped" || s.state === "never",
        accent: s.state !== "active" ? null : s.id === "policy" ? policyAccent : s.id === "session" ? "teal" : "cobalt",
      })),
    });

    // Return traffic rides the session's reverse wing (fast path only; always registered so reveal IDs resolve)
    active.add("pipe_return");
    stage.flowPipe("pipe_return", {
      from: [W - 120, LANE_Y + 70], to: [120, LANE_Y + 70], visible: sim.fastPath,
      active: sim.fastPath, accent: "teal", rate: 0.8, label: "RETURN TRAFFIC · REVERSE WING", group: "fastpath",
    });

    // 3 · trust → untrust rulebase, read left to right (= top-down)
    const defaultDrop = sim.policyRan && sim.matchIdx < 0;
    stage.track("rules", {
      x: 232, y: RAIL_Y, slots: sim.rules.length, slotW: 170, slotH: 78, gap: 22, group: "rules",
      eyebrow: "TRUST → UNTRUST", leftTick: "|← first", rightTick: "last →|",
      evictEdge: true, evictLabel: "global → deny-all ↘", showLinks: false,
      tiles: sim.rules.map((r) => ({
        id: `tile_${r.id}`, key: r.name, sublabel: r.sublabel,
        state: r.status === "match" ? "active" : "idle",
        accent: r.status === "match" ? verdictAccent(r.action) : null,
      })),
      evictedTiles: defaultDrop
        ? [{ id: "tile_dropped", key: sim.packet.app.replace("junos-", ""), sublabel: "dropped", state: "evicting", accent: "ember" }]
        : [],
    });

    // 4 · Threads from the POLICY key to every rule it actually read (only the match is lit)
    sim.rules.forEach((r) => {
      const id = `thread_${r.id}`;
      active.add(id);
      const lit = r.status === "match";
      stage.arcLink(id, {
        from: "stage_policy", to: `tile_${r.id}`, visible: sim.policyRan && r.status !== "unread",
        active: lit, pulse: lit, accent: lit ? verdictAccent(r.action) : null, pulseSpeed: 0.55, group: "threads",
      });
    });

    stage.removeMissing(active);
  }

  return {
    engineKind: "C",
    getRegisteredIds: () => stage.getRegisteredIds(),
    getCameraPresets: () => stage.getCameraPresets(),
    setFocus: (ids, accents) => stage.setFocus(ids, accents),
    setReveal: (ids) => stage.setReveal(ids),
    setCamera: (preset, zoom) => stage.setCamera(preset || "overview", zoom),
    resetCamera: () => stage.resetCamera(),
    setTheme: (t) => stage.setTheme(t === "dark" ? "dark" : "light"),
    resize: () => stage.resize(),
    getCalloutPos: (id) => stage.projectAnchor(id),
    update(dt, sim = {}) {
      sync(sim);
      stage.render(Number.isFinite(dt) ? Math.max(0, Math.min(0.1, dt)) : 0.016);
    },
  };
}

globalThis.STUDIO_SCENE = { mount };
