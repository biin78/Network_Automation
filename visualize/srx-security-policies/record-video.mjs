#!/usr/bin/env node
// Renders the built studio page into a narrated 1080p MP4.
//
//   node visualize/srx-security-policies/record-video.mjs [--fps 30] [--theme light|dark] [--out <file.mp4>] [--limit <s>]
//
// Needs Playwright (with a Chromium) and ffmpeg on PATH, and a voiced build (run build.mjs after voice.json exists).
//
// How it works: the page's own autoplay runs under a virtual clock (performance.now / Date.now /
// requestAnimationFrame are replaced before any page script runs), so every frame is exactly 1/fps apart however
// long a screenshot takes. In-page audio is stubbed out, which makes the director fall back to its silent timer
// (one clip duration per step). Each step's Kokoro clip is then laid into the soundtrack at the virtual moment that
// step started. On the last step a cursor clicks "Broad permit first" just as the narration says so.
import { spawn } from "node:child_process";
import { createRequire } from "node:module";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const arg = (name, fallback) => {
  const i = process.argv.indexOf(name);
  return i > 0 ? process.argv[i + 1] : fallback;
};
const FPS = Number(arg("--fps", 30));
const THEME = arg("--theme", "light") === "dark" ? "dark" : "light";
const OUT = resolve(arg("--out", join(HERE, "video", "srx-security-policies.mp4")));
const LIMIT = Number(arg("--limit", Infinity)); // s; stop early (test renders)
const HTML = join(HERE, "dist", "srx-security-policies.html");
const VOICE = JSON.parse(readFileSync(join(HERE, "voice.json"), "utf8"));

const VIEWPORT = { width: 1600, height: 900 }; // captured at × 1.2 (re-rasterised) = 1920 × 1080
const SCALE = 1.2;
const LEAD_IN = 1.2; // s of the opening frame before narration starts
const GAP = 0.9; // s of breathing room after each step's narration
const HOLD_END = 3.2; // s held on the verified final state after the last line
const SWITCH_CUE = "Put the broad"; // narration words on which the cursor clicks the Broad preset
const CURSOR_TRAVEL = 1.0; // s the cursor takes to reach the button

const require = createRequire(import.meta.url);
const { chromium } = require("playwright");

const CLOCK = `(() => {
  let now = 0;
  const epoch = Date.now();
  const queue = new Map();
  let nextId = 0;
  performance.now = () => now;
  Date.now = () => epoch + now;
  window.requestAnimationFrame = (cb) => { queue.set(++nextId, cb); return nextId; };
  window.cancelAnimationFrame = (id) => { queue.delete(id); };
  window.__vt = {
    advance(ms) {
      now += ms;
      const cbs = [...queue.values()];
      queue.clear();
      for (const cb of cbs) { try { cb(now); } catch (e) { console.error(e); } }
      return now;
    },
    get now() { return now; },
  };
  // No real audio while recording: the director then times each step with its silent timer.
  window.Audio = function () {
    return { play: () => Promise.reject(new Error("recording")), pause() {}, currentTime: 0, duration: NaN, src: "" };
  };
})();`;

function run(cmd, args, input) {
  return new Promise((res, rej) => {
    const p = spawn(cmd, args, { stdio: [input ? "pipe" : "ignore", "ignore", "pipe"] });
    let err = "";
    p.stderr.on("data", (d) => (err += d));
    p.on("close", (code) => (code === 0 ? res() : rej(new Error(`${cmd} exited ${code}\n${err.slice(-2000)}`))));
    if (input) input(p);
  });
}

const easeInOut = (t) => (t < 0.5 ? 2 * t * t : 1 - Math.pow(-2 * t + 2, 2) / 2);

async function main() {
  if (!existsSync(HTML)) throw new Error(`Build first: ${HTML}`);
  const work = mkdtempSync(join(tmpdir(), "srx-video-"));
  const silent = join(work, "video.mp4");
  mkdirSync(dirname(OUT), { recursive: true });

  const browser = await chromium.launch();
  const page = await browser.newPage({ viewport: VIEWPORT });
  await page.addInitScript(CLOCK);
  await page.goto(pathToFileURL(HTML).href);
  await page.waitForFunction(() => window.__studio && window.__vt);
  await page.evaluate(() => document.fonts.ready);
  const cdp = await page.context().newCDPSession(page);

  // Steps are timed by clip duration; add a little air after each line.
  const clips = VOICE.variants.specific;
  await page.evaluate((gap) => {
    for (const list of Object.values(STUDIO_CONFIG.voice.variants)) for (const c of list) c.duration += gap;
  }, GAP);
  await page.evaluate((t) => {
    window.__studio.setTheme(t);
    window.__studio.seekStep(0);
  }, THEME);

  // Cursor overlay for the one interaction in the film.
  await page.evaluate(() => {
    const c = document.createElement("div");
    c.id = "rec-cursor";
    c.style.cssText =
      "position:fixed;left:0;top:0;width:22px;height:22px;margin:-11px 0 0 -11px;border-radius:50%;" +
      "background:rgba(20,20,20,.82);box-shadow:0 0 0 3px rgba(255,255,255,.95),0 4px 14px rgba(0,0,0,.25);" +
      "pointer-events:none;z-index:2147483647;opacity:0;";
    const ring = document.createElement("div");
    ring.style.cssText =
      "position:absolute;inset:-4px;border-radius:50%;border:2px solid rgba(20,20,20,.55);opacity:0;";
    c.appendChild(ring);
    document.body.appendChild(c);
  });

  const ffmpeg = spawn(
    "ffmpeg",
    ["-y", "-loglevel", "error", "-f", "image2pipe", "-framerate", String(FPS), "-c:v", "mjpeg", "-i", "-",
      "-c:v", "libx264", "-preset", "medium", "-crf", "20", "-pix_fmt", "yuv420p", "-r", String(FPS), silent],
    { stdio: ["pipe", "ignore", "pipe"] },
  );
  let ffErr = "";
  ffmpeg.stderr.on("data", (d) => (ffErr += d));
  const ffDone = new Promise((res, rej) =>
    ffmpeg.on("close", (code) => (code === 0 ? res() : rej(new Error(`ffmpeg exited ${code}\n${ffErr}`)))),
  );

  const dtMs = 1000 / FPS;
  const stepStarts = {};
  let lastStep = -1;
  let playing = false;
  let plan = null; // last-step interaction timeline (ms, virtual)
  let endAt = Infinity;
  let frames = 0;
  const t0 = Date.now();

  const lastIdx = clips.length - 1;
  const lastText = clips[lastIdx].text;
  const cueFrac = Math.max(0, lastText.indexOf(SWITCH_CUE)) / lastText.length;

  while (true) {
    const { now, step } = await page.evaluate((d) => {
      const n = window.__vt.advance(d);
      return { now: n, step: window.__studio.currentStep };
    }, dtMs);

    if (!playing && now >= LEAD_IN * 1000) {
      await page.evaluate(() => document.getElementById("sd-play").click());
      playing = true;
      lastStep = -1;
    }
    if (playing && step !== lastStep) {
      stepStarts[step] = now;
      lastStep = step;
      process.stdout.write(`  step ${step} starts at ${(now / 1000).toFixed(2)}s\n`);
      if (step === lastIdx) {
        const d = clips[lastIdx].duration * 1000;
        const click = now + cueFrac * d;
        const btn = await page.evaluate(() => {
          const b = [...document.querySelectorAll("button")].find((x) => x.textContent.trim() === "Broad permit first");
          const r = b.getBoundingClientRect();
          return { x: r.left + r.width / 2, y: r.top + r.height / 2 };
        });
        plan = { click, moveFrom: click - CURSOR_TRAVEL * 1000, btn, clicked: false, remaining: now + d - click };
        endAt = now + d + HOLD_END * 1000;
      }
    }

    if (plan) {
      const { click, moveFrom, btn } = plan;
      if (now >= moveFrom - 400 && now <= click + 1600) {
        // Fade in near the subtitle, glide to the button, press, fade out.
        const start = { x: btn.x + 260, y: btn.y - 170 };
        const k = easeInOut(Math.min(1, Math.max(0, (now - moveFrom) / (click - moveFrom))));
        const x = start.x + (btn.x - start.x) * k;
        const y = start.y + (btn.y - start.y) * k;
        const fadeIn = Math.min(1, Math.max(0, (now - (moveFrom - 400)) / 400));
        const fadeOut = 1 - Math.min(1, Math.max(0, (now - (click + 1000)) / 600));
        const press = now >= click ? Math.min(1, (now - click) / 450) : 0;
        await page.evaluate(
          ({ x, y, o, press, down }) => {
            const c = document.getElementById("rec-cursor");
            c.style.opacity = String(o);
            c.style.transform = `translate(${x}px, ${y}px) scale(${down ? 0.82 : 1})`;
            const ring = c.firstChild;
            ring.style.opacity = press > 0 ? String(1 - press) : "0";
            ring.style.transform = `scale(${1 + press * 1.6})`;
          },
          { x, y, o: Math.min(fadeIn, fadeOut), press, down: now >= click && now < click + 160 },
        );
      }
      if (!plan.clicked && now >= click) {
        // The preset restarts the step's silent timer; make it run out exactly when the film ends.
        await page.evaluate(
          ({ i, secs }) => {
            STUDIO_CONFIG.voice.variants.broad[i].duration = secs;
            [...document.querySelectorAll("button")].find((x) => x.textContent.trim() === "Broad permit first").click();
          },
          { i: lastIdx, secs: (endAt - click) / 1000 },
        );
        plan.clicked = true;
      }
    }

    const { data } = await cdp.send("Page.captureScreenshot", {
      format: "jpeg", quality: 92, optimizeForSpeed: true,
      clip: { x: 0, y: 0, width: VIEWPORT.width, height: VIEWPORT.height, scale: SCALE },
    });
    const buf = Buffer.from(data, "base64");
    if (!ffmpeg.stdin.write(buf)) await new Promise((r) => ffmpeg.stdin.once("drain", r));
    frames++;
    if (frames % (FPS * 10) === 0) {
      process.stdout.write(`  ${(now / 1000).toFixed(0)}s rendered (${((Date.now() - t0) / frames).toFixed(0)} ms/frame)\n`);
    }
    if (now >= endAt || now >= LIMIT * 1000) break;
  }

  const finalState = await page.evaluate(() => {
    const s = window.__studio.state();
    return { variant: s.variant, verified: s.challenge.verified, match: s.sim.matchLabel, action: s.sim.actionLabel };
  });
  ffmpeg.stdin.end();
  await ffDone;
  await browser.close();

  // Soundtrack: each step's clip at the virtual time its step began.
  const inputs = [];
  const filters = [];
  const started = clips.map((clip, i) => ({ clip, i })).filter(({ i }) => Number.isFinite(stepStarts[i]));
  started.forEach(({ clip, i }, k) => {
    const ext = clip.type === "audio/wav" ? "wav" : "m4a";
    const file = join(work, `step${i}.${ext}`);
    writeFileSync(file, Buffer.from(String(clip.audio).replace(/^data:[^,]+,/, ""), "base64"));
    inputs.push("-i", file);
    filters.push(`[${k + 1}:a]adelay=${Math.round(stepStarts[i])}:all=1[a${k}]`);
  });
  const mix = `${started.map((_, k) => `[a${k}]`).join("")}amix=inputs=${started.length}:normalize=0:dropout_transition=0,apad[aout]`;
  await run("ffmpeg", [
    "-y", "-loglevel", "error", "-i", silent, ...inputs,
    "-filter_complex", `${filters.join(";")};${mix}`,
    "-map", "0:v", "-map", "[aout]", "-c:v", "copy", "-c:a", "aac", "-b:a", "160k", "-shortest",
    "-movflags", "+faststart", OUT,
  ]);
  rmSync(work, { recursive: true, force: true });

  console.log(
    `Wrote ${OUT}: ${frames} frames at ${FPS} fps (${(frames / FPS).toFixed(1)}s), final state ${JSON.stringify(finalState)}`,
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
