# Two-Profile Surface Comparison — What Actually Varies

**Date:** 2025-12-11 · **Sources:** two FingerprintJS OSS captures pasted by the user
- Profile 1 (macOS-claimed, launched on the Windows host): `/workspace/attachments/89f89279ebadce14/pasted-text.txt`
- Profile 2 (Windows fingerprint, same host): `/workspace/attachments/8faa3ed7a793c40f/pasted-text.txt`
- Local reference browser: headless Chromium 1255 via Playwright (`/workspace/analysis/ref.js`)

Every number below was computed from the two pasted captures by decoding the raw PNGs and
re-running the same probes in a real browser. Nothing is left as an estimate.

---

## 1. Headline

**The canvas is not shared between the two profiles — that part of your suspicion was right.**
The two profiles produce different canvas hashes, different FingerprintJS visitor ids, and the
canvas images differ in 728 of 13 420 pixels (geometry) and 1 336 of 14 400 pixels (text).

But the *reason* is not what a "noise layer" predicts, and three findings in this pass matter
more than the canvas:

| # | Finding | Consequence |
|---|---------|-------------|
| A | The engine **perturbs `Math`** — 5 of the 16 probes deviate from real Chrome — and the perturbation is **byte-identical in both profiles** | Every profile of this user, and plausibly every user of this engine, shares one math fingerprint. A site can link all of them with a single value. |
| B | The **audio fingerprint is perturbed and byte-identical in both profiles** (`124.04347605905059`) | Same as A, and the audio value is a well-known, single-number correlator. This is the most dangerous value in the whole surface. |
| C | The three client-hints defects are **present on the pure-Windows profile too** (`platformVersion "19.0.0"`, one-entry `brands`, `deviceMemory 16`) | They are generator-level bugs, not artefacts of the macOS document. They are ours to fix. |

---

## 2. Field-by-field difference (everything else that moved)

| Field | Profile 1 | Profile 2 | Same? |
|---|---|---|---|
| FingerprintJS visitor id | `9ea624c3b70232bab6fb089d9c4c3092` | `17fe11a32fd2edc5200e112cc206523b` | **no** |
| User agent | `Chrome/158.0.0.0` Win32 | `Chrome/158.0.0.0` Win32 | yes |
| `brands` | `["Google Chrome"]` | `["Google Chrome"]` | yes — **defect** |
| `platformVersion` | `"19.0.0"` | `"19.0.0"` | yes — **defect** |
| `deviceMemory` | `16` | `16` | yes — **defect** |
| fonts (18 entries) | Windows set | Windows set | yes (identical) |
| `fontPreferences` | identical | identical | yes |
| audio | `124.04347605905059` | `124.04347605905059` | yes — **perturbed** |
| `audioBaseLatency` | `-2` | `-2` | yes |
| math (16 probes + 8 Pf) | identical | identical | yes — **perturbed** |
| `screenResolution` | `1280 x 1056` | `1280 x 1070` | no |
| `screenFrame` | `[0,0,30,0]` | `[0,0,50,0]` | no |
| WebGL unmasked renderer | `ANGLE (NVIDIA, NVIDIA GeForce RTX 3050 6GB Laptop GPU (0x000025EC) Direct3D11 …)` | `ANGLE (Intel, Intel(R) UHD Graphics (0x00009B41) Direct3D11 …)` | no |
| WebGL unmasked vendor | `Google Inc. (NVIDIA)` | `Google Inc. (Intel)` | no |
| WebGL extension parameters | 298 values | 297 identical; only `MAX_VERTEX_UNIFORM_VECTORS` differs (4095 vs 4096) | no |
| timezone / locale / language | `Africa/Cairo` / `ar` / `ar-EG` | same | yes |
| `hardwareConcurrency`, `colorDepth`, `colorGamut`, `platform` | 8 / 24 / srgb / Win32 | same | yes |

**The engine applies the profile document faithfully** — renderer, screen size and screen frame
all came from the document and differ per profile. That kills Build 7 Branch C (the renderer field
is not decorative) and it confirms the earlier macOS-profile evidence.

---

## 3. The canvas, at byte level

Both PNGs are RGBA. Decoded and compared per channel:

| | geometry (122x110) | text (240x60) |
|---|---|---|
| pixels differing in any channel | 792 (5.9 %) | 1 571 (10.9 %) |
| pixels differing in RGB | 728 | 1 336 |
| pixels differing in alpha (coverage) | 297 | 1 127 |
| binary shape mask (non-transparent) difference | **0 / 13 420** | **0 / 14 400** |
| dominant fill colours | identical in both | identical in both |

Three things follow.

**(a) The drawing is the same drawing.** The non-transparent mask is pixel-identical: same
shapes, same positions, same glyphs. Only coverage and colour values moved.

**(b) The engine does not colour-perturb the canvas.** The dominant colours are canonical
FingerprintJS output, confirmed against a real browser: magenta at `globalAlpha 0.867` over an
opaque white background stores exactly `[255,34,255,255]` in Chrome — which is the observed
`(255,34,255)` fill — and `#f60` stores `[255,102,0]`, which is the observed `(255,102,0)`
fill. The colours in both profiles are what an unspoofed Chrome draws. Nothing about the canvas
colours marks these profiles as a browser product.

**(c) The whole difference lives in anti-aliasing coverage.** 53 pixels go from fully opaque
(alpha 255) to less than fully opaque, and 1 336 pixels shift by small amounts (mostly 1–10 per
channel, tail to 64). That is the signature of a **different rasterisation of the same drawing**,
not of a different picture.

So: the two canvases differ because the two profiles render the same test slightly differently.
What is **not yet settled** is *why* — and this is the one open question:

- **Option 1 — the engine seeds the coverage per profile.** Then the canvas is a per-profile
  value and profiles are mutually unlinkable by canvas.
- **Option 2 — the spoofed GPU document changes the rasterisation path.** Then the canvas is a
  function of the device document, and two profiles that carry the same GPU string would produce
  a **byte-identical canvas** and be trivially linkable by it.

Option 2 is the dangerous one and it is cheap to test: **make a third profile with the same
Windows fingerprint as profile 2 and compare its canvas hash to profile 2's.** Identical means
Option 2. Different means Option 1. That test is item 3 of the work order.

---

## 4. The math layer — proof of a deliberate perturbation

The 16 probes were run in real Chromium 1255 in this workspace and compared to what the profiles
report:

| Probe | Real Chrome | Profile 1 | Profile 2 | Verdict |
|---|---|---|---|---|
| `acos` | 1.4470237543681796 | 1.4473588658278522 | same | **perturbed** |
| `asin` | 0.12377257242671708 | 0.12343746096704435 | same | **perturbed** |
| `cos` | 0.5623790762907029 | -0.8390715290095377 | same | **perturbed** |
| `sin` | 0.8268795405320025 | 0.8178819121159085 | same | **perturbed** |
| `tan` | -1.4703241557027185 | -1.4214488238747245 | same | **perturbed** |
| `acosh` `asinh` `atan` `atanh` `cosh` `exp` `expm1` `log1p` `powPI` `sinh` `tanh` | Chrome values | identical to Chrome | identical to Chrome | untouched |

`powPI` is `1.9275814160560206e-50` in both the profile and real Chromium — and differs from
Node 22's V8 in the last digit. That confirms the profile really is Chrome 158's V8 and that the
five deviations are not a browser-version artefact.

**The perturbation is byte-identical in both profiles.** It is not a per-profile seed. It is a
fixed layer of the engine.

---

## 5. The audio layer

Both profiles report `124.04347605905059`. The canonical Chrome-on-Windows value is
`124.04347527516074`. The difference is 7.84e-7 — about 5e7 ULPs at that magnitude, so it is a
real value change, not float noise.

**Again byte-identical across the two profiles.** The audio fingerprint is a single well-known
number: any site that stores it links every profile of this user together, and a site that
stores it from one engine user can recognise other engine users from the same number.

This is not fixable from the profile document. The engine overrides `Math.*` and the audio path
after the document is applied. It is a property of the binary.

---

## 6. The three client-hints defects, confirmed on a Windows profile

| Field | Profile 1 (macOS-claimed) | Profile 2 (Windows) | Correct value |
|---|---|---|---|
| `platformVersion` | `"19.0.0"` | `"19.0.0"` | Windows 10: `10.0.xxxxx`; Windows 11: `15.0.0`; macOS: product version (`15.x.y`), **never the Darwin kernel version** |
| `brands` | `["Google Chrome"]` | `["Google Chrome"]` | 3 entries: `"Chromium"`, the browser brand, and one GREASE brand for that release |
| `deviceMemory` | `16` | `16` | one of `0.25, 0.5, 1, 2, 4, 8` |

`19.0.0` is the **Darwin 19 kernel version** — macOS 10.15 Catalina. A client-hints template was
written with a Darwin kernel number and it is emitted regardless of the claimed OS, which is why
it survives on a Windows profile. All three are generator-level defects in our code path, and
all three are exactly what the earlier audit said a stock Chrome would not send.

---

## 7. Risk table

| Risk | Severity | Fixable from the repo? |
|---|---|---|
| `platformVersion`, `brands`, `deviceMemory` | Medium — visible to every client-hints reader | **Yes** — generator + validator |
| Audio + math perturbation is global, not per-profile | **High** — links all your profiles, and marks every user of the engine | **No** — vendor binary. Must be disclosed, and is the strongest argument for the Veil core |
| Canvas uniqueness mechanism unknown (seed vs device document) | High if Option 2 — same-GPU profiles would share a canvas byte for byte | Partly — controllable by giving each profile a distinct GPU document, at the cost of an implausible GPU per profile |
| Client hints still advertise a Windows device even when the profile claims macOS | Medium | Partly — the host-OS coercion already handles the OS-marked fields; client hints must follow it |

---

## 8. Reproduce

```bash
node /workspace/analysis/ref.js     # real-Chromium reference: canvas colour convention + math probes
node /tmp/mathchk.js               # canonical V8 math table
python3 /tmp/rgba.py               # per-channel RGB/alpha comparison of the two canvases
```

Generated comparison images: `/workspace/analysis/canvas_geometry_compare.png`,
`/workspace/analysis/canvas_text_compare.png`.
