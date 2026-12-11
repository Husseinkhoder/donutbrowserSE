# Launch gate analysis — cross-OS devices and the engine-global noise layer

As of the Build 7 changes. This file analyses the launch chain end to end:
where an OS claim can be refused, rewritten or leaked, and what the two
captured Wayfern profiles proved about what the engine actually applies.
Companion evidence lives in `docs/evidence/build7/`.

## 1. The chain, from OS selection to an applied device

1. **Selection** — the create and edit dialogs offer all five OS values
   (`create-profile-dialog.tsx`, `wayfern-config-form.tsx`). Every backend
   entry point (REST, MCP, templates, import, edit) funnels the value through
   `is_fingerprint_os_allowed` → `can_use_cross_os_fingerprints`, which is
   granted by `LOCAL_UNLOCKED` in this build. No internal check rejects a
   cross-OS claim.
2. **Generation** — `generate_fingerprint_config` decides
   (`use_local_fingerprint`): while `LOCAL_UNLOCKED` is on and no real
   Wayfern token exists, the device document is synthesized in Rust
   (`local_fingerprint::synthesize`) for **every** supported OS, same-OS
   included. Rationale: the browser build refuses cross-OS generation
   without a plan (`WAYFERN_CROSS_OS_REQUIRES_PLAN`), and its same-OS
   template emitted the three client-hints defects measured in
   `two-profile-surface-findings.md` (Darwin kernel `platformVersion`,
   a one-entry brand list, `deviceMemory 16`). The vendor path stays for a
   real token and for builds with the unlock off. A plan refusal after a
   token retry still falls back to local synthesis.
3. **Validation** — before a synthesized document is stored,
   `validate_identity_coherence` (pure, over the document) derives the
   claimed OS family and holds UA, platform, client-hint platform version,
   brand list, model, touch, deviceMemory and the WebGL/canvas fields to
   that one family. A violation fails generation with
   `LOCAL_FEATURE_UNAVAILABLE` and the rules broken; nothing incoherent
   reaches a profile.
4. **Launch** — the stored document applies **verbatim** through
   `Wayfern.setFingerprint`. Nothing in the launch path re-derives or
   rewrites the claimed OS; there is no host-OS coercion in this series.
   A refusal or a failed apply kills the browser and fails the launch with
   a coded error — reactive honesty instead of a silent host-OS rewrite.
5. **Guards that stay** — `local_os_refusal` still refuses profiles of
   non-Wayfern browsers bound to another creating OS (their data
   directories genuinely only exist there); the fingerprint-vs-exit
   timezone gate (`launch_gate.rs`) checks routing consistency, not OS;
   `warn_on_screen_over_host` only logs.

## 2. What the two captured profiles proved

`docs/evidence/build7/two-profile-surface-findings.md` (macOS-claimed and
Windows profiles, one Windows host) measured:

- **The engine applies the profile document faithfully** for renderer,
  screen size and screen frame — the fields differ per profile and match
  the document. A cross-OS document therefore launches and applies; the
  measured vendor gate sits on generation (`createIdentity`), which the
  local synthesizer routes around, not on application (`setFingerprint`).
- **The engine perturbs `Math` and the audio fingerprint globally.** Five
  math probes (`acos`, `asin`, `cos`, `sin`, `tan`) deviate from stock
  Chromium 1255 and the audio sum is `124.04347605905059` (stock:
  `124.04347527516074`) — and both are **byte-identical across the two
  profiles**. This is a device-global layer inside the external binary,
  applied after the document; the profile document does not reach it.
  Consequence: every profile of one engine user shares one math/audio
  fingerprint, so those two values link all of them — and mark every user
  of the engine. Numbers: `docs/evidence/build7/global-noise.json`.
- **The canvas is not global, and not colour-perturbed.** It differs per
  profile, entirely in anti-aliasing coverage (zero differing pixels in the
  non-transparent shape mask; canonical fill colours). Whether the coverage
  is per-profile seeded or a function of the spoofed GPU document is
  unresolved; the cheap discriminator (two profiles sharing one GPU
  document, compare canvas hashes) is noted in the findings and can be run
  on the Windows host with `surface-probe.js`.
- **Three client-hints defects are generator-level.** With generation owned
  locally they are fixed at the source (per-OS platform versions, a
  three-entry brand list with a per-profile GREASE entry, a deviceMemory
  clamp), and the coherence validator keeps them fixed.

## 3. Consequences for the launch gates

- No gate may rewrite a claimed OS: the measured application path is
  faithful, so a rewrite would only destroy real device claims. The only
  correct failure is a reactive, coded one (`WAYFERN_LAUNCH_REQUIRES_PLAN`,
  `apply_failure_error`) that names the claimed OS — which is what the
  launch path does.
- The engine-global noise cannot be gated away locally and must not be
  hidden: it is disclosed here, in `plan-gate-audit.md` (Build 7 addendum)
  and to the user through the cross-OS device badge on profiles whose
  device claims another OS than this machine.
- The remaining unproven boundary is Windows-specific and stays honest:
  whether the vendor binary ever refuses a cross-OS `setFingerprint` at
  launch was never observed (the captured macOS-claimed profile launched),
  but the reactive error surface exists for the case it does. Claims about
  it stay "unproven, with a coded failure path" — never softened.
