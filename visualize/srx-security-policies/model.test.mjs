import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  SRX_PROBES,
  SRX_RULES,
  SRX_RULE_ORDERS,
  SRX_STAGE,
  simModel,
  srxAddressMatches,
  srxFirstMismatch,
} from "./model.mjs";

const PROBE = { staffWeb: 0, quarantined: 1, guestTelnet: 2, guestWeb: 3 };
const atPolicy = (probe, extra = {}) => ({ probe, stage: SRX_STAGE.policy, phase: 0, ...extra });

describe("address-book prefix matching", () => {
  it("matches hosts inside a prefix and rejects hosts outside it", () => {
    assert.ok(srxAddressMatches("10.1.1.0/24", "10.1.1.66"));
    assert.ok(srxAddressMatches("10.1.1.66/32", "10.1.1.66"));
    assert.ok(!srxAddressMatches("10.1.1.66/32", "10.1.1.10"));
    assert.ok(!srxAddressMatches("10.1.1.0/24", "10.1.2.15"));
    assert.ok(srxAddressMatches("any", "203.0.113.80"));
  });
});

describe("top-down, first-match policy lookup", () => {
  it("permits staff HTTPS on allow-staff after quarantine fails on source, and never reads guest-web", () => {
    const s = simModel(atPolicy(PROBE.staffWeb), "specific");
    assert.equal(s.matchName, "allow-staff");
    assert.equal(s.action, "permit");
    assert.deepEqual(
      s.rules.map((r) => [r.name, r.status, r.sublabel]),
      [
        ["quarantine", "skip", "✕ source"],
        ["allow-staff", "match", "✓ permit"],
        ["guest-web", "unread", "· not read"],
      ],
    );
    assert.equal(s.rulesChecked, 2);
    assert.equal(s.readLabel, "2/3");
  });

  it("denies the quarantined host on the first rule when the specific deny is on top", () => {
    const s = simModel(atPolicy(PROBE.quarantined), "specific");
    assert.equal(s.matchName, "quarantine");
    assert.equal(s.action, "deny");
    assert.equal(s.rulesChecked, 1);
    assert.ok(s.dropped && !s.forwarded && !s.sessionExists);
  });

  it("guest HTTPS reads all three rules and matches the last one", () => {
    const s = simModel(atPolicy(PROBE.guestWeb), "specific");
    assert.equal(s.matchName, "guest-web");
    assert.equal(s.rulesChecked, 3);
    assert.equal(s.action, "permit");
  });
});

describe("no match: global policies, then default-policy deny-all", () => {
  it("drops guest telnet through the default policy after three misses", () => {
    const s = simModel(atPolicy(PROBE.guestTelnet), "specific");
    assert.equal(s.matchName, null);
    assert.equal(s.matchedBy, "default-policy");
    assert.equal(s.matchLabel, "default-policy");
    assert.equal(s.action, "deny");
    assert.deepEqual(
      s.rules.map((r) => r.sublabel),
      ["✕ source", "✕ source", "✕ app"],
    );
    assert.equal(s.rulesChecked, 3);
    assert.ok(s.dropped);
    // Nothing after the policy stage happens to a dropped packet.
    assert.deepEqual(
      s.path.slice(SRX_STAGE.policy).map((p) => p.state),
      ["active", "never", "never"],
    );
  });
});

describe("rule order and shadowing", () => {
  it("moving allow-staff above quarantine lets the quarantined host out", () => {
    const specific = simModel(atPolicy(PROBE.quarantined), "specific");
    const broad = simModel(atPolicy(PROBE.quarantined, { ruleOrder: 1 }), "broad");
    assert.equal(specific.action, "deny");
    assert.equal(broad.action, "permit");
    assert.equal(broad.matchName, "allow-staff");
    assert.equal(broad.rules.find((r) => r.name === "quarantine").status, "unread");
  });

  it("quarantine is fully shadowed by allow-staff (every packet it could match, allow-staff matches)", () => {
    const q = SRX_RULES.quarantine;
    const a = SRX_RULES["allow-staff"];
    const srcCovered = srxAddressMatches(a.src, q.src.split("/")[0]) && Number(a.src.split("/")[1]) <= Number(q.src.split("/")[1]);
    const dstCovered = a.dst === "any";
    const appCovered = a.apps.includes("any");
    assert.ok(srcCovered && dstCovered && appCovered);
  });

  it("the variant alone selects rule order when ruleOrder is not passed", () => {
    assert.equal(simModel(atPolicy(PROBE.quarantined), "broad").ruleOrder, 1);
    assert.equal(simModel(atPolicy(PROBE.quarantined), "specific").ruleOrder, 0);
    assert.deepEqual(
      simModel(atPolicy(0), "broad").rules.map((r) => r.id),
      SRX_RULE_ORDERS[1],
    );
  });
});

describe("first-packet path and zones", () => {
  it("does not know the to-zone until route + zone lookup", () => {
    assert.equal(simModel({ stage: SRX_STAGE.screens }, "specific").packet.toZone, "pending");
    assert.equal(simModel({ stage: SRX_STAGE.route }, "specific").packet.toZone, "pending");
    assert.equal(simModel({ stage: SRX_STAGE.zones }, "specific").packet.toZone, "untrust");
  });

  it("does not run a policy lookup before the POLICY stage", () => {
    const s = simModel({ stage: SRX_STAGE.zones, probe: 0 }, "specific");
    assert.equal(s.policyRan, false);
    assert.equal(s.action, "pending");
    assert.equal(s.actionLabel, "—");
    assert.ok(s.rules.every((r) => r.status === "pending"));
    assert.equal(s.path[SRX_STAGE.zones].state, "active");
    assert.equal(s.path[SRX_STAGE.dnat].state, "done");
  });
});

describe("sessions and the fast path", () => {
  it("a permitted first packet only leaves after source NAT and session install", () => {
    const atPolicyStage = simModel(atPolicy(PROBE.staffWeb), "specific");
    assert.equal(atPolicyStage.action, "permit");
    assert.equal(atPolicyStage.forwarded, false);
    assert.equal(simModel({ probe: PROBE.staffWeb, stage: SRX_STAGE.snat }, "specific").forwarded, false);
    assert.equal(simModel({ probe: PROBE.staffWeb, stage: SRX_STAGE.session }, "specific").forwarded, true);
    assert.equal(simModel({ probe: PROBE.guestTelnet, stage: SRX_STAGE.session }, "specific").forwarded, false);
  });

  it("later packets of a permitted flow match the session and skip route, zone and policy lookups", () => {
    const s = simModel({ probe: PROBE.staffWeb, stage: SRX_STAGE.session, phase: 1 }, "specific");
    assert.ok(s.fastPath && s.forwarded);
    assert.equal(s.matchLabel, "session");
    assert.equal(s.rulesChecked, 0);
    assert.equal(s.readLabel, "0/3");
    const states = Object.fromEntries(s.path.map((p) => [p.id, p.state]));
    assert.deepEqual(states, {
      screens: "done",
      dnat: "done",
      route: "skipped",
      zones: "skipped",
      policy: "skipped",
      snat: "done",
      session: "active",
    });
  });

  it("a denied flow has no session, so its next packet is first-path again", () => {
    const s = simModel({ probe: PROBE.guestTelnet, stage: SRX_STAGE.session, phase: 1 }, "specific");
    assert.equal(s.fastPath, false);
    assert.equal(s.sessionExists, false);
    assert.equal(s.matchLabel, "default-policy");
  });
});

describe("robustness", () => {
  it("is deterministic and clamps junk input without NaN", () => {
    assert.deepEqual(simModel(atPolicy(0), "specific"), simModel(atPolicy(0), "specific"));
    for (const params of [{}, null, { probe: 99, stage: -4, phase: 7, ruleOrder: 5 }, { probe: Number.NaN }]) {
      const s = simModel(params, "nope");
      for (const [k, v] of Object.entries(s)) {
        if (typeof v === "number") assert.ok(Number.isFinite(v), `${k} not finite`);
      }
      for (const label of [s.zonesLabel, s.matchLabel, s.actionLabel, s.readLabel]) {
        // The studio QA gate rejects blank, NaN/undefined/Infinity and any "?" placeholder.
        assert.ok(typeof label === "string" && label.trim().length > 0 && !/NaN|undefined|Infinity|\?/.test(label));
      }
    }
  });

  it("every probe yields a definite verdict at the policy stage", () => {
    for (let i = 0; i < SRX_PROBES.length; i++) {
      for (const v of ["specific", "broad"]) {
        const s = simModel(atPolicy(i), v);
        assert.ok(["permit", "deny"].includes(s.action));
        assert.equal(s.rules.length, 3);
      }
    }
  });

  it("first mismatch checks source, then destination, then application", () => {
    assert.equal(srxFirstMismatch(SRX_RULES["guest-web"], SRX_PROBES[PROBE.guestTelnet]), "app");
    assert.equal(srxFirstMismatch(SRX_RULES.quarantine, SRX_PROBES[PROBE.staffWeb]), "source");
    assert.equal(
      srxFirstMismatch({ src: "any", dst: "198.51.100.53/32", apps: ["any"] }, SRX_PROBES[PROBE.staffWeb]),
      "dest",
    );
  });
});
