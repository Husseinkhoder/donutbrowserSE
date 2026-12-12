# Build 7 — Pre-Edit Technical Analysis

Written before any code edit, per the work order. Everything below was read
out of the working tree at `main` (`5667e34`), not carried over from an
earlier build: the current series (`origin/main..main`, 6 commits) rewrote
the launch path, and several structures an older analysis described no
longer exist. Line numbers refer to this tree.

## 1. The pipeline as it stands

### 1.1 Profile creation

| Site | What it does | Blocks cross-OS? |
| --- | --- | --- |
| `src/components/create-profile-dialog.tsx:109` `OS_OPTIONS` | Offers all five OS values (`windows`, `macos`, `linux`, `android`, `ios`) | no |
| `src/components/wayfern-config-form.tsx:585` | The edit dialog offers the same five | no |
| `src-tauri/src/profile/manager.rs:2031,3359`, `profile_importer.rs:880`, `profile_templates.rs:452`, `api_server.rs:1878` | Every create/edit/import/template path funnels `os` through `cloud_auth::is_fingerprint_os_allowed` | no — `can_use_cross_os_fingerprints` returns `true` from `LOCAL_UNLOCKED` (`cloud_auth.rs:1682`) |

There is no remaining internal check that rejects creating a Wayfern profile
claimed as another OS. The only refusals left on the create side are the
vendor's own (`WAYFERN_CROSS_OS_REQUIRES_PLAN`, emitted by the binary's
`Wayfern.createIdentity`), which the next section routes around.

### 1.2 Fingerprint generation — `generate_fingerprint_config`

`src-tauri/src/wayfern_manager.rs:2899`. Decision point
`use_local_fingerprint` (`wayfern_manager.rs:3159`):

```rust
if !crate::cloud_auth::gate::LOCAL_UNLOCKED { return false; }
if wayfern_token.is_some() { return false; }
match (claimed, native) { (Some(c), Some(n)) => c != n, _ => false }
```

Two consequences:

1. **Cross-OS, no token, unlock build** → `synthesize_local_fingerprint`
   (`wayfern_manager.rs:3185`) builds the device document in Rust through
   `local_fingerprint::synthesize` (`local_fingerprint.rs:553`) and returns
   it as the stored payload; no headless browser starts, no token is minted,
   nothing is patched.
2. **Same-OS (e.g. Windows on a Windows host), no token** → the browser path
   (`Wayfern.createIdentity`, `wayfern_manager.rs:3038-3060`). This is the
   path that produced the measured pure-Windows profile carrying
   `platformVersion "19.0.0"`, a one-entry `brands` list and
   `deviceMemory 16` — all three defects live in the vendor binary's
   client-hints template, not in this repository (`grep -rn "19\.0\.0"
   src-tauri/src src/` returns zero matches today).

`profile/manager.rs:1806-1818` (clone) and `browser_runner.rs:672-759`
(launch with `randomize_fingerprint_on_launch` or an empty stored shape)
both funnel through the same `generate_fingerprint_config`, so the same
routing decision applies everywhere.

### 1.3 Launch — `launch_wayfern`

- `src-tauri/src/browser_runner.rs:207` `local_os_refusal` refuses a profile
  only when `is_cross_os()` (`profile/types.rs:177`), and a Wayfern profile
  is never cross-OS (`runs_on_any_os`). Wayfern profiles claimed as
  `macos`/`linux`/`android`/`ios` are launchable here; the refusal exists for
  browsers whose data directory genuinely only exists on their creating OS
  (Camoufox and friends) and stays.
- `src-tauri/src/wayfern_manager.rs:3966-4043`: the stored document is
  applied **verbatim** through `Wayfern.setFingerprint` (line 3999). Nothing
  in the launch path re-derives, coerces or overwrites the claimed OS.
  `grep -n coerce src-tauri/src/wayfern_manager.rs` finds no coercion
  function in this series — the pre-emptive host-OS rewrite an earlier build
  had is gone.
- An apply that fails on any page target kills the browser and fails the
  launch with a coded error (`wayfern_manager.rs:4016-4037`,
  `apply_failure_error`). That is the **reactive** behaviour the work order
  asks to keep: if the vendor binary ever refuses a cross-OS payload at
  launch, the user gets the coded failure with the claimed OS named — never
  a silent rewrite to Windows.
- Measured evidence agrees: the macOS-claimed profile in
  `two-profile-surface-findings.md` **did launch on the Windows host** and
  applied the document's renderer, screen and frame. `setFingerprint` does
  not block non-host-OS payloads; the only measured vendor gate sits on
  `createIdentity` (generation), which §1.2 already routes around.
- `launch_gate.rs:274` `enforce_fingerprint_gate` checks exit-IP vs
  fingerprint timezone consistency, not OS; `warn_on_screen_over_host`
  (`wayfern_manager.rs:680`) only logs. Neither rewrites the device.

### 1.4 What the synthesizer does and does not cover

`local_fingerprint.rs` already derives **everything from one descriptor per
OS** (`device_for`, line 366): UA token, `navigator.platform`, CH platform
version, brand, GPU vendor/renderer, cores, memory, touch, screen, DPR,
fonts, voices, vendor, productSub. Tests hold coherence
(`the_ua_platform_and_client_hints_name_one_os`, line 755) and
determinism/uniqueness (line 890). Gaps against this work order:

| Gap | Where | Work order item |
| --- | --- | --- |
| `platformVersion` shapes: windows `"13.0.0.0"`, macos `"10.15.7"` (a stale Catalina product version), linux `"6.5.13"` (a kernel number), android `"14.0.0.0"`, ios `"17.5.0.0"` | `local_fingerprint.rs:376,404,428,453,477` | WI 2.1 — windows `10.0.xxxxx` / `15.0.0`; macos `14.x.y`/`15.x.y`; linux `""`; android `major.0.0` |
| No `brands` / `fullVersionList` in the document at all — the engine's one-entry `["Google Chrome"]` list is the only thing a client-hints reader sees | `local_fingerprint.rs:594-595` emits only `brand`/`brandVersion` | WI 2.2 — three entries (Chromium, browser brand, one GREASE), deterministic per profile id |
| `deviceMemory` is a flat `8` with no clamp helper and no variety | `local_fingerprint.rs:104,385,409,433,458,482,597` | WI 2.3 — clamp to `{0.25, 0.5, 1, 2, 4, 8}`, never emit `16` |
| No `model` field (handset model on mobile, empty on desktop) | — | WI 3 (model rule) |
| Variety: one fallback screen per desktop OS, one DPR per OS, 6/5/4 hardware rows, Windows ANGLE strings without PCI device ids | `local_fingerprint.rs:128-204,383,387-388` | WI 1 — "rich, varied, coherent ... rather than reusing one static host template" |
| No static coherence validator over a finished document | — | WI 3 — `validate_identity_coherence` |

## 2. Root causes of the measured problems

1. **Cross-OS profiles ended up "running as Windows".** Historical builds
   coerced at launch. In this series that code does not exist; a cross-OS
   profile launches on its own document (§1.3). The residual problem is the
   inverse one: same-OS profiles still get the vendor's defective template
   (§1.2, consequence 2), which is why the pure-Windows capture carries the
   three client-hints defects.
2. **The three client-hints defects are vendor-template emissions**, not
   fields we compute: no `19.0.0`, no one-entry brand template and no `16`
   deviceMemory exists in this repository. A generator-level fix inside this
   repo therefore has exactly one honest shape: make the local synthesizer
   the generator for **every** supported OS in the unlock build (no token),
   with correct per-OS values, and validate its output before it is stored.
3. **Engine-global linkability (Math + audio)** is inside the binary and is
   documented, not fixed (WI 4). Nothing in the document reaches those
   overrides — the two captures are byte-identical across profiles.

## 3. Chosen path

**WI 1 — own generation, keep launch reactive.**

- Extend `use_local_fingerprint` to return `true` for any normalized
  supported OS (same-OS included) while `LOCAL_UNLOCKED` is on and no token
  exists. The vendor path stays exactly as it is for: a session with a real
  token, and a build with `LOCAL_UNLOCKED = false` (upstream behaviour,
  `DONUT_STRICT_PLAN_CHECKS` untouched — no new flag is needed, so
  `cloud_auth::gate` gains nothing; the rule "new flags go in the gate"
  is satisfied vacuously and noted here).
- Enrich the per-OS tables so two profiles of one OS differ: more hardware
  rows, per-row screens/DPR (desktop fallback picks deterministically when
  the engine offers no inventory), Windows ANGLE strings with PCI device ids
  matching the format the captures show, macOS product versions tied to the
  chip row. Fonts/voices stay the OS's own sets — two real machines of one
  OS genuinely share those; per-profile uniqueness comes from the hardware
  row, screen/DPR and the seeds (the module's existing, correct stance).
- Creation-side: verified open (§1.1 table); no code change needed.
- Launch-side: verified reactive already (§1.3); no pre-emptive coercion
  exists to remove, and none is added. If the binary refuses a payload at
  launch, the launch fails with the coded error — an honest, reactive
  failure, not a fallback that rewrites the device.

**WI 2 — client hints from one descriptor.**

- `platformVersion` per row: Windows rows carry a Windows 10 build
  (`10.0.19045`) or a Windows 11 value (`15.0.0`, as the work order fixes
  it); macOS rows carry a product version (`14.x.y`/`15.x.y`) while the UA
  keeps the Chromium-frozen `Mac OS X 10_15_7` token (that freeze is what
  real Chrome does; the UA-CH value is what must not be stale); Linux `""`;
  Android `major.0.0`; iOS `major.minor.0`. No literal `19.0.0` anywhere;
  `grep -rn "19\.0\.0"` stays zero across the repo.
- `brands` + `fullVersionList` added to the document, JSON-stringified like
  the other list fields (`fonts`, `voices`, `plugins` — the stored-payload
  shape the browser already parses). Three entries: `Chromium`, the browser
  brand, one GREASE brand picked deterministically per profile id from the
  real-world set (`Not(A:Brand`/24, `Not/A)Brand`/8, `Not A;Brand`/99).
  `fullVersionList` carries the full build for `Google Chrome` and the major
  for `Chromium`, per the work order. Chromium-shaped documents only; an
  iOS/Safari document carries no brand list (client hints are Chromium-only).
- `deviceMemory` clamped into `{0.25, 0.5, 1, 2, 4, 8}` at synthesis.
- Alignment (WI 2.4) holds by construction: every OS-marked field derives
  from the single `Device` descriptor, and WI 3's validator enforces it on
  the finished document. There is no coercion/fallback site left to align —
  §1.3 — so the alignment requirement is met by the validator plus a test
  asserting the whole OS-marked field set moves together.

**WI 3 — `validate_identity_coherence` in `local_fingerprint.rs`.**

Pure function over the document, no host input, no I/O: derives the claimed
OS family from the document itself, then checks — brand list shape (exactly
three entries, correct full-version shapes, only on Chromium claims),
platform-version plausibility per family (windows `10.0.xxxxx`|`15.0.0`,
macos `14.x.y`|`15.x.y`, never a Darwin number, android `major.0.0`, linux
`""`, ios `major.minor.0`), `deviceMemory` membership in the spec set,
`model` empty on desktop / non-empty on mobile, `maxTouchPoints` zero on
desktop / positive on mobile, and renderer/canvas coupling (top-level
`webglVendor`/`webglRenderer` equal to the `UNMASKED_*` entries of both
parameter blobs, 32-hex `canvasNoiseSeed` present). Violations come back as
an ordered list of strings. `synthesize_local_fingerprint` runs it before
storing: an incoherent document fails generation instead of shipping.

**WI 4 — evidence.** Commit
`docs/evidence/build7/two-profile-surface-findings.md` unchanged (the user's
own capture analysis), add `global-noise.json` (reference Chromium 1255 vs
the engine-global Math/audio values), add a copy-pasteable
`surface-probe.js`, write this analysis, and document the engine-global
linkability in `docs/launch-gate-analysis.md` (new file in this series) and
an appended row set in `docs/plan-gate-audit.md`.

**WI 5 — persistent badge.** The launch-time toast this item references does
not exist in the current series (the earlier build's fallback toast went out
with the rewrite). The persistent, honest condition in this architecture is:
a Wayfern profile whose device document claims an OS different from this
machine — it runs on the host engine under another OS's device. The badge
sits next to the profile name in `profile-data-table.tsx` (the name cell
already renders small status marks), shows the target OS, and carries a
tooltip; two new keys land in all 11 locale files and
`test:i18n-parity` passes.

## 4. What is deliberately not done

- No vendor binary change, no shim, no token/plan fakery, no new network
  calls, no auto-updater touch, no log-level changes, no new flags (none
  needed — `LOCAL_UNLOCKED` already expresses the unlock).
- No launch-time host-OS fallback is (re)introduced: the measured evidence
  says the binary applies cross-OS documents, so a pre-emptive rewrite would
  only destroy real device claims. The reactive failure surface is kept.
- `Math`/audio engine-global noise cannot be fixed from the profile
  document; it is disclosed (WI 4) as the vendor-boundary limitation it is.

---

# Build 8 — Pre-Edit Technical Analysis

Written before any code edit of Build 8, per the same workflow. Base tree:
`main` with the Build 7 series applied (`11d8e03`). Line numbers refer to
this tree.

## 1. What the Profile 5 failure changes

Build 7's launch analysis (§1.3 above) rested on one reading of the
surface evidence: `Wayfern.setFingerprint` applies cross-OS documents, and
the vendor's OS gate sits on `Wayfern.createIdentity` only. Build 7
therefore removed every launch-time rewrite and shipped the verbatim-apply
launch path. The Windows-host measurement that motivated Build 8 falsifies
that reading:

- A locally synthesized `macOS` profile (`Profile 5`) launched on the
  Windows 10 host, `CLOUD_ENABLED = false`, no `wayfernToken`, fails at
  the apply stage with the engine's own cross-OS refusal — the frontend
  sentence for `WAYFERN_LAUNCH_REQUIRES_PLAN`
  (`apply_failure_error`, `wayfern_manager.rs:1981`).
- Earlier, the same class of profile only opened under Build 6 because
  `coerce_fingerprint_to_host_os` rewrote the launch payload to the host
  OS before the apply. Removing the rewrite exposed the gate, it did not
  remove it.

So the launch chain in the Build 7 tree is: stored macOS document →
`launch_fingerprint_payload` (`wayfern_manager.rs:1766`, parse + unwrap +
denormalize — identity for these documents) → `Wayfern.setFingerprint`
verbatim (`wayfern_manager.rs:4020`) → engine refuses → browser killed →
`apply_failure_error` (`wayfern_manager.rs:4052`) → the user-visible
refusal. The launch identity file, when a result file exists, carries the
same claim one stage earlier: `launch_document_keys` embeds
`stored_fields(config)` — the raw fingerprint and `config.os`
(`wayfern_identity_storage.rs:101-113`) — so the engine can judge the OS
from the file too.

## 2. Root cause

The engine enforces `operatingSystem == host OS` on every fingerprint
application while the session carries no `wayfernToken`. Locally
synthesized cross-OS documents are internally coherent and stored fine
(creation, generation and validation all pass — Build 7's work held); the
stored claim simply cannot be applied on this machine offline. No edit to
the stored document's content short of changing its OS claim can change
that: the gate reads the claim itself.

## 3. Chosen path — disclosed, in-memory, per-profile host-OS fallback

1. **Gate flag** (`cloud_auth::gate`): `allow_cross_os_launch_fallback()`
   — the default in this build is to allow the fallback (without it, every
   cross-OS profile is unlaunchable offline), and
   `DONUT_STRICT_PLAN_CHECKS=1` turns it off so the engine's own refusal
   governs again. The flag and its default live in the gate module per the
   standing rule.
2. **Coercion** (`local_fingerprint::coerce_document_to_host_os`): the
   pure half. It rebuilds every OS-marked field from the **host**
   descriptor — UA, platform, client-hint platform version, `brand`/
   `brandVersion`, the Build 7 three-entry `brands` + `fullVersionList`
   (through `brand_lists`), `model`, `maxTouchPoints`, `vendor`,
   `productSub`, `pdfViewerEnabled`, GPU vendor/renderer and both
   parameter blobs, fonts, voices — and carries over what says nothing
   about an OS: the stored screen when it is desktop-plausible (>= 1280x720,
   aspect <= 2) with its DPR coerced into the desktop set, CPU cores when
   in range, `deviceMemory` clamped into the Web API set, the audio
   fields, the 32-hex `canvasNoiseSeed`, the media-preference and
   connection keys, the geo/locale keys (`timezone`, `timezoneOffset`,
   `language`, `languages`, `latitude`, `longitude`) and every stored key
   the rebuilt document does not carry. The host GPU row comes from the
   profile's own seed (`device_for(host_os, profile_id)`), so two profiles
   coerced onto one host keep distinct devices. The rebuilt document runs
   through `validate_identity_coherence` in the launch path; a document
   that fails is never sent — the stored document goes instead and the
   engine's refusal governs, with the violations in the log.
3. **Wiring** (`launch_wayfern`): proactive coercion before the identity
   file is written — no token, claimed OS != host, gate allows — and the
   coerced fingerprint plus host OS form the launch config view passed to
   `launch_document_keys`, so the launch file and the CDP payload read one
   claim. The stored profile and every read-back/save path keep the
   original `config`. In the apply branch, a reactive retry runs when the
   engine still reports its cross-OS refusal and this launch has not
   coerced yet (strict builds off, unparseable documents, unknown
   claims): coerce once, re-apply, and only then fail. A refusal after a
   fallback attempt maps through the Build 6 semantics:
   `apply_failure_error(.., fallback_attempted = true)` →
   `LOCAL_FEATURE_UNAVAILABLE` with the engine reason — no faked success,
   no softened failure.
4. **Disclosure**: the launch emits `profile-launch-fallback`
   (`profileId`, `claimedOs`, `hostOs`, `incoherentFields`) whenever a
   coerced payload is used; the frontend toast key
   `backendErrors.launchFallbackNotice` returns in all 11 locales with the
   OS display names, and Build 7's persistent cross-OS badge stays
   untouched in the profile list.
5. **Tests**: the coercion x validator matrix (macos/linux/android/ios
   sources onto windows/linux/macos hosts), trait preservation (seed,
   audio, geo, screen, cores, memory), per-profile distinctness on one
   host, mobile-to-desktop mark erasure (`model`, `maxTouchPoints`),
   the gate switch and the fallback-aware apply-failure translation.

## 4. What is deliberately not done

- No vendor binary change, no shim, no token/plan fakery, no new network
  calls, no auto-updater touch, no blanket log-level changes. The stored
  profile on disk keeps its claimed OS; only the runtime launch payload is
  coerced, and every coercion is disclosed to the user.
- The engine-global Math/audio layer is untouched and stays documented
  (`launch-gate-analysis.md` §2, `global-noise.json`).
