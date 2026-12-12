# Launch gate analysis — cross-OS devices and the engine-global noise layer

As of the Build 8 changes. This file analyses the launch chain end to end:
where an OS claim can be refused, rewritten or leaked, and what the two
captured Wayfern profiles proved about what the engine actually applies.
Companion evidence lives in `docs/evidence/build7/`. The Build 8 addendum at
the end records the runtime measurement that corrected this file's Build 7
assumptions.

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
4. **Launch** — the stored document applies through `Wayfern.setFingerprint`
   after one gate of our own (`wayfern_manager.rs`, `launch_wayfern`): when
   no `wayfernToken` exists, the profile claims another OS than the host
   (`std::env::consts::OS`), and `cloud_auth::gate::allow_cross_os_launch_fallback`
   allows it, the **runtime launch payload** is coerced in memory to a
   coherent host-OS device (`local_fingerprint::coerce_document_to_host_os`,
   re-validated by `validate_identity_coherence`) before the first apply.
   The stored profile keeps its own OS claim on disk; the launch identity
   file and the CDP payload both read the coerced, host-OS claim, so every
   engine stage sees one device. A reactive retry runs the same coercion if
   the engine still reports its cross-OS refusal, and a refusal after the
   fallback fails the launch with `LOCAL_FEATURE_UNAVAILABLE` naming the
   engine's own reason — never a faked success. The frontend is told through
   the `profile-launch-fallback` event and keeps the persistent cross-OS
   badge from Build 7.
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
  the document. The capture suggested the vendor gate sat on generation
  (`createIdentity`) and not on application (`setFingerprint`); the Build 8
  measurement below **falsifies that reading** — the application gate is
  real, it simply did not trip under the capture's conditions.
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

## 3. Consequences for the launch gates (Build 7 reading, corrected by Build 8)

Build 7 drew two conclusions here — that no gate may rewrite a claimed OS
because the measured application path is faithful, and that a vendor
refusal of a cross-OS `setFingerprint` at launch was never observed and
stayed "unproven, with a coded failure path". Both are superseded by the
Build 8 addendum below: the application gate is measured, it refuses every
cross-OS payload when `wayfernToken` is absent, and the launch path now
carries the disclosed, in-memory host-OS fallback as the only way a
cross-OS profile can run offline. The engine-global noise conclusions are
unchanged: the Math/audio layer cannot be gated away locally and must not
be hidden — it is disclosed here, in `plan-gate-audit.md`, and to the user
through the cross-OS device badge.

## 4. Build 8 addendum — the application gate, measured

A newly created macOS profile (`Profile 5`, locally synthesized document,
Build 7 client-hints fixes included) launched on the Windows 10 host
without a cloud `wayfernToken` failed with the engine's own refusal:

> `Could not launch Profile 5: This profile runs as macOS, and its device
> was built on this computer. The browser build still refuses to open a
> profile for another operating system without an active Wayfern plan (a
> wayfernToken), so the launch was stopped.`

The message maps to `WAYFERN_LAUNCH_REQUIRES_PLAN` — the apply-stage code
`apply_failure_error` returns when `Wayfern.setFingerprint` reports a
cross-OS refusal. This is the definitive proof of three things:

1. **The engine enforces the host-OS check at application time.** The
   refusal is not confined to `Wayfern.createIdentity`: with no token in
   the session, `wayfern.exe` refuses any fingerprint document that claims
   an OS other than the machine's (`std::env::consts::OS`), on every
   launch. Build 7's §2 reading — that the gate sits on generation only —
   is falsified; the earlier two-profile capture launched a cross-OS
   document under conditions that no longer hold.
2. **Storage, validation and client-hint generation are not the problem.**
   Creating and storing `macOS`, `Linux`, `Android` and `iOS` profiles
   works cleanly, and the Build 7 client-hints fixes
   (`platformVersion` per OS, the three-entry brand list with GREASE, the
   clamped `deviceMemory`) hold. The failure is exclusively the launch-time
   vendor gate.
3. **The fallback is mandatory, not optional.** Without a token there is no
   configuration of the stored document that the engine will open when it
   claims another OS. The only way a cross-OS profile runs offline is on a
   coherent device of the host OS — which is exactly what the Build 8
   launch path does, in memory, per profile, and disclosed through the
   launch-fallback toast and the persistent badge. Nothing faked: the
   launch genuinely runs the coerced device, and a refusal after the
   fallback still fails with the engine's reason attached.
