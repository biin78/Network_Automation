# How SRX Security Policies Work

A narrated, interactive explainer of Juniper SRX security policies, built with the
[Visualize](https://github.com/Aaryan1524/Visualize) skill (Engine C, the 2D tactile studio).

| File | What it is |
| --- | --- |
| `video/srx-security-policies.mp4` | The narrated film (1920×1080, 30 fps, about 2½ minutes) |
| `dist/srx-security-policies.html` | The same lesson as a standalone offline page: play/pause, step tabs, presets, sliders, captions, voice |
| `model.mjs` | The policy model: zone pair, first-packet path, top-down first-match lookup, default deny, sessions and fast path |
| `model.test.mjs` | Tests for the model (`node --test visualize/srx-security-policies/model.test.mjs`) |
| `scene.mjs` | The diagram: packet fields, zones, first-packet path strip, rulebase rail, threads |
| `build.mjs` | The seven steps (narration, focus, camera, callouts, the closing challenge) and the page build |
| `voice.json` | Offline Kokoro narration for each step, embedded into the page at build time |
| `record-video.mjs` | Renders the page into the MP4 |
| `review.json` | The sealed record of the two independent review passes (see "QA" below) |

## What the lesson covers

1. **Zones**: interfaces are bound to security zones; policies are written for a from-zone/to-zone pair.
2. **First packet**: screens, static and destination NAT, route lookup; the egress interface's zone becomes the to-zone.
3. **Match fields**: the zone pair selects the rule set; rules match source, destination (post-DNAT) and application.
4. **First match**: rules are read top-down and the first match wins; rules below it are never read.
5. **Default deny**: no match falls through to global policies, then `default-policy` deny-all (deny is silent, reject sends a TCP RST or ICMP unreachable).
6. **Fast path**: a permit installs a session with forward and reverse wings; later packets and replies skip route, zone and policy lookups.
7. **Rule order**: a broad `allow-staff` above the narrow `quarantine` deny shadows it. The page asks you to try it, then shows `show security shadow-policies` and the `insert ... before` fix.

The rulebase (`from-zone trust to-zone untrust`):

| Order | Policy | Match | Action |
| --- | --- | --- | --- |
| 1 | quarantine | source 10.1.1.66/32, any, any | deny |
| 2 | allow-staff | source 10.1.1.0/24, any, any | permit |
| 3 | guest-web | source 10.1.2.0/24, any, junos-http / junos-https | permit |

## Rebuilding

Needs Node 22+ and the Visualize skill cloned with `npm install` run in it (set `ONNXRUNTIME_NODE_INSTALL_CUDA=skip`
if the install tries to download CUDA binaries). `build.mjs` looks for the skill at `$VISUALIZE_SKILL`, else
`~/.claude/skills/visualize`.

```bash
node visualize/srx-security-policies/build.mjs                       # -> dist/srx-security-policies.html
node --test visualize/srx-security-policies/model.test.mjs

# Narration (downloads the Kokoro model from Hugging Face on first run; needs huggingface.co and us.aws.cdn.hf.co)
NODE_USE_ENV_PROXY=1 node <skill>/scripts/studio-voice.mjs \
  --from-html visualize/srx-security-policies/dist/srx-security-policies.html \
  --out visualize/srx-security-policies/voice.json
node visualize/srx-security-policies/build.mjs                       # embeds voice.json

# Video (needs Playwright with Chromium, and ffmpeg)
node visualize/srx-security-policies/record-video.mjs                # [--theme dark] [--fps 30] [--out file.mp4]
```

(`NODE_USE_ENV_PROXY=1` is only needed behind an HTTPS proxy, since Node's built-in fetch ignores `HTTPS_PROXY` otherwise.)

## QA

- Model tests pass (16).
- The skill's headless Chrome gate (`check-studio.mjs --shots`) passes at 1440×900 and 1280×800 for the final
  silent build, and `check-studio.mjs --fast` passes for the final voiced build.
- Two fresh-context reviewers (a concept auditor and a visual design reviewer) passed review round 2 with no
  blockers; `studio-review.mjs verify` passed against the build they reviewed. `review.json` holds that sealed verdict
  and its hashes.
- After sealing, three of the reviewers' non-blocking notes were applied, so the shipped page's hash differs from the one
  in `review.json`: step 7 runs to SESSION so the permitted case is visibly forwarded, step 7's camera sits lower so the
  verified challenge card no longer touches the path, and the challenge prompt says "move ahead of" instead of "lift
  above". The step 4 camera also eases slightly (zoom 0.95), so its callout clears the captions at 1280×800. The Chrome
  gate was re-run and passes on the final build.
- Fact sources: Juniper TechLibrary material on the Junos flow module, security policies, and shadowed policies, as
  summarised in the `VERIFIED_ARCHITECTURE` header in `model.mjs`. juniper.net could not be reached from the build
  machine, so the facts were cross-checked from search excerpts and by the concept reviewer.
