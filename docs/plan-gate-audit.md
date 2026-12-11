# Plan-gate audit

Scope: every backend gate that requires Donut Cloud to be on, a signed-in
session, or a pro/team plan — `src-tauri/` (Rust) and `src/` (TypeScript) —
as of this change. Build flags: `CLOUD_ENABLED = false`, `LOCAL_UNLOCKED =
true` (`src-tauri/src/cloud_auth.rs:371,378`, mirrored in
`src/lib/feature-flags.ts`).

Legend for the "resolution" column:

- **passes locally** — the gate already evaluates to "granted" in this build
  (no change needed, verified by reading the condition).
- **flipped** — this change rewires the gate so the local branch answers
  instead of refusing.
- **silenced** — the gate still exists but no longer produces log noise or a
  refusal for a state the UI hits automatically (polling, focus handlers).
- **kept** — a genuine vendor-service boundary that stays closed; the error
  surface now names the missing dependency precisely.

## The flags

| Flag | Value | Meaning |
| --- | --- | --- |
| `CLOUD_ENABLED` | `false` | No Donut Cloud: the stored session is never loaded, cloud commands are refused at the invoke layer (`cloud_auth::gate::refusal`), token minting never happens. Not flipped blanket-true anywhere in this change. |
| `LOCAL_UNLOCKED` | `true` | Every capability that executes on this machine is granted without a session and every local quota is unlimited (`Entitlements::unlocked`). |
| `DONUT_STRICT_PLAN_CHECKS` | unset (permissive) | New opt-out switch. Set `=1` to restore upstream plan resolution: `CloudUser::entitlements()` then returns the account's real set (`cloud_auth.rs:379`). Default resolves ANY signed-in account — free included — to a paid-equivalent set for everything local (`paid_equivalent`, `cloud_auth.rs:278-295`). Cloud-hosted columns keep the account's own values either way: no fake billing state reaches the vendor. |

## Gate table

| # | Gate (`file:line`) | Condition source | What it controls | Local dependency | Resolution |
| --- | --- | --- | --- | --- | --- |
| 1 | `wayfern_manager.rs:782` `known_wayfern_failure` | CDP error text from the browser build ("Cross-OS fingerprinting requires…") | Cross-OS identity GENERATION by the browser build | The document can be built locally | **flipped** — `generate_fingerprint_config` pre-checks `use_local_fingerprint` (`wayfern_manager.rs:3159`) and synthesizes the device in Rust (`local_fingerprint.rs`) before any browser starts (`wayfern_manager.rs:2916,2984`); a plan refusal after a token retry also falls back to local synthesis (`wayfern_manager.rs:3109`) |
| 2 | `wayfern_manager.rs:931,975,1981` `early_exit_error` / `launch_refusal_error` / `apply_failure_error` | Launch-result `reason=planRequired` / CDP apply refusal | Cross-OS device at LAUNCH time (the browser build's own check) | Vendor-side; nothing local can satisfy it | **kept + honest surface** — now reported as `WAYFERN_LAUNCH_REQUIRES_PLAN` with the profile's OS in `params.detail`; message added to all 11 locales; registered as a launch block code (`browser_runner.rs:157`) and mapped to 402 by `manager_error_response` (`api_server.rs:1601`) |
| 3 | `cloud_auth.rs:478` `gate::refusal` + `CLOUD_COMMANDS` (`cloud_auth.rs:401-417`) | `CLOUD_ENABLED == false` | Cloud-only Tauri commands | See rows 4-7 | **partially flipped** — commands that read local state removed from the list; the rest kept |
| 4 | `get_team_locks` / `get_team_lock_status` (was in `CLOUD_COMMANDS`; command body `team_lock.rs:621,626`) | invoke-layer refusal | Team lock display | Reads the LOCAL lock manager (`PROFILE_LOCK`) — honest state with or without cloud | **flipped** — removed from `CLOUD_COMMANDS`; no refusal spam on window focus, local locks still shown |
| 5 | `get_mcp_remote_credential` (was in `CLOUD_COMMANDS`; command body `lib.rs:995`) | invoke-layer refusal | Whether a remote-MCP key is stored | Reads LOCAL settings | **flipped** — removed from the list; returns the local state |
| 6 | `start_remote_session_events` (was in `CLOUD_COMMANDS`; command body `lib.rs:2239`, impl `remote_session.rs:1066`) | invoke-layer refusal, then an SSE reconnect loop | Remote-session event stream | Needs a cloud session; nothing to stream without one | **silenced** — removed from the list; `start_session_events` no-ops and releases the startup hand check when `!CLOUD_ENABLED` (`remote_session.rs:1070`) instead of starting a refused socket loop |
| 7 | sign-in, plan, team-write, cloud-proxy, cloud-VM commands (still in `CLOUD_COMMANDS`) | `CLOUD_ENABLED == false` | Vendor service actions | Vendor only | **kept** — explicit user actions still get the one refusal; not noise |
| 8 | `agent_tasks/schedule.rs:103-110` `step()` | `cloud::list_routines` / `claim_fires` every 10 min | Cloud agent-routine claiming | Routines live only in Donut cloud | **silenced** — the loop idles (returns `REREAD_EVERY`) when `!CLOUD_ENABLED`: no `CLOUD_NOT_SIGNED_IN`, no `Agent routine claim failed`, no streak warnings |
| 9 | `cloud_auth.rs:2003` `request_wayfern_token` | `is_entitled_to_wayfern_token()` → false with no session | Minting a vendor Wayfern token | No token exists without a plan; NOT faked | **silenced** — returns `Ok` without logging when `!CLOUD_ENABLED` (`cloud_auth.rs:2008-2012`); the "Wayfern token not requested: plan not active" line is gone. The token mint itself still only runs for a real entitled session — no fake token, no vendor call |
| 10 | `sync/mod.rs:114` `start_pipeline` | Scheduler + subscription start at boot | Profile sync to Donut cloud | Self-hosted donut-sync server (explicit URL in settings) | **flipped** — when `!CLOUD_ENABLED` the pipeline starts ONLY if `settings.sync_server_url` is configured (`sync/mod.rs:126-139`); self-hosted path unchanged |
| 11 | `sync/engine.rs:717` `create_from_settings` | `is_logged_in` / self-hosted URL | Which sync server an engine talks to | Self-hosted URL | **passes locally** — with no session it falls through to the self-hosted settings; with neither, the engine errors and the pipeline is not started (row 10) |
| 12 | `cloud_auth.rs:1712` `can_use_cross_os_fingerprints` | `LOCAL_UNLOCKED` | App-side cross-OS permission (profile edit `profile/manager.rs:2024,2034,3362`, templates `profile_templates.rs:455`, import `profile_importer.rs:884`, REST `api_server.rs:1883`, MCP `mcp_server.rs:10664,10704`, launch notice `launch_gate.rs:309`, token retry `wayfern_manager.rs`) | Granted locally | **passes locally** — returns `true` via `LOCAL_UNLOCKED` |
| 13 | `cloud_auth.rs:1777` `is_fingerprint_os_allowed` | `can_use_cross_os_fingerprints` | Creating/editing a profile claimed as another OS | Granted locally | **passes locally** |
| 14 | `cloud_auth.rs:1635` `has_active_paid_subscription` | `entitlements().active` — no session resolves to `Entitlements::unlocked` | MCP extension gates (`mcp_server.rs`, 11 sites), agent subscriptions | Granted locally | **passes locally** |
| 15 | `cloud_auth.rs:1623` `entitlements()` | Session or `Entitlements::unlocked` | Every capability helper | `unlocked()` grants all local columns | **passes locally**; signed-in resolution now merges to paid-equivalent unless `DONUT_STRICT_PLAN_CHECKS=1` (rows above; regression tests in `cloud_auth.rs` tests) |
| 16 | `cloud_auth.rs:1654` `is_entitled_to_wayfern_token` | Session entitlements | Vendor token minting | Requires a real plan | **kept** — never faked; in this build there is no session so no token and no vendor call |
| 17 | `cloud_auth.rs:1754` `automation_rate_limit` | `LOCAL_UNLOCKED` → `None` | REST/MCP rate limiting | Unlimited locally | **passes locally** |
| 18 | `commercial_license.rs:39` | `LOCAL_UNLOCKED` | Trial expiry modal | Never expires locally | **passes locally** |
| 19 | `cookie_bot.rs:1497` | `LOCAL_UNLOCKED` | Cookie Bot enrolment | Local | **passes locally** |
| 20 | `api_server.rs:1601` `manager_error_response` | code suffixes (`_REQUIRES_PRO`, `_REQUIRES_PLAN`) | REST status mapping | n/a (mapping only) | **passes locally**; `WAYFERN_LAUNCH_REQUIRES_PLAN` maps to 402 by the existing suffix rule |
| 21 | `team_roles.rs:180` `refusal` | gate refusal + read-only role | Invoke wrapper (`lib.rs:3542` `guarded()`) | n/a | **passes locally** — the wrapper chain is untouched |
| 22 | `launch_gate.rs:274` `enforce_fingerprint_gate` | fingerprint-vs-exit consistency | Local anti-leak launch check | Local measurement | **kept** — it is a local safety feature, not a plan gate |
| 23 | Frontend `src/lib/entitlements.ts` `getEntitlements` | `LOCAL_UNLOCKED` → `UNLOCKED` | All UI plan gates | Local | **passes locally** |
| 24 | Frontend plan labels / upgrade surfaces | `getEntitlements` | Upgrade banners | Local | **passes locally** — every gate reads the unlocked set; no banner renders |

## Flags turned on

None. `CLOUD_ENABLED` stays `false` everywhere (verified: the only assignments
are the constant and the gate's `if CLOUD_ENABLED` checks). `LOCAL_UNLOCKED`
stays `true`. No `LOCAL_MODE` equivalent was needed: every locally satisfiable
feature already routes through an existing local implementation once the
invoke-layer refusals and the two background loops above are gone.

## What still needs the vendor

1. **Cross-OS launch-time device application** (row 2). The device document is
   built locally and stored on the profile; the browser build's own check at
   launch may still refuse to open a window on a cross-OS device without a
   `wayfernToken`. This is inside the vendor binary and was not patched,
   shimmed or faked, per constraints. The user sees
   `WAYFERN_LAUNCH_REQUIRES_PLAN` with the exact dependency named, in their
   locale — not a generic paid-plan popup.
2. **Wayfern token minting** (row 16) — vendor auth, only for a real entitled
   session. Never faked.
3. **Cloud sync, teams, cloud proxies, cloud VM sessions** (row 7) — vendor
   services; the self-hosted donut-sync path remains the offline substitute.

## Log-noise regression checks

After this change, in a `!CLOUD_ENABLED` build:

- no `Agent cloud request failed action=list code=CLOUD_NOT_SIGNED_IN`
  (schedule loop idles, `schedule.rs:108`),
- no `Agent routine claim failed` / `Agent routine claim still failing`
  (same path),
- no `Command refused, cloud is disabled command=get_team_locks |
  start_remote_session_events | get_mcp_remote_credential` on window focus
  (rows 4-6),
- no `Wayfern token not requested: plan not active`
  (`cloud_auth.rs:2008`),
- no `Sync scheduler started` on a cloud-only boot (`sync/mod.rs:133`).

Real failures keep their logs: explicit cloud commands still refuse at the
invoke layer, and every launch/generation failure still logs with its code.

## Build 7 addendum — cross-OS generation, client hints, engine-global noise

Status after the Build 7 changes (`docs/evidence/build7/` holds the
measured basis; `docs/launch-gate-analysis.md` holds the full chain).

- **Row 1 (cross-OS identity generation), resolution widened.** The local
  path is no longer only for cross-OS claims: `use_local_fingerprint`
  (`wayfern_manager.rs`) now answers for every supported OS while
  `LOCAL_UNLOCKED` is on and no token exists, because the browser build's
  same-OS template is what emitted the measured client-hints defects
  (`platformVersion "19.0.0"`, one-entry `brands`, `deviceMemory 16` —
  `two-profile-surface-findings.md`). The vendor path keeps a real token
  and `LOCAL_UNLOCKED = false` builds. No new flag: the unlock already
  expresses it.
- **New gate — synthesis coherence (`local_fingerprint.rs`
  `validate_identity_coherence`).** Pure, over the document; fails the
  generation with `LOCAL_FEATURE_UNAVAILABLE` and the broken rules when any
  OS-marked field contradicts the claimed family. Fail-closed by design:
  an incoherent device is never stored.
- **Client hints fixed at the source** — per-OS platform versions (Windows
  `10.0.<build>`/`15.0.0`, macOS product `14.x.y`/`15.x.y`, Linux `""`,
  Android `major.0.0`, iOS `major.minor.0`), a three-entry brand list with
  a per-profile GREASE entry, `deviceMemory` clamped into
  `{0.25, 0.5, 1, 2, 4, 8}`. `grep -rn "19\.0\.0"` across the repo returns
  zero matches.
- **Launch (row 2) unchanged and still honest.** The stored document
  applies verbatim through `Wayfern.setFingerprint`; nothing rewrites a
  claimed OS. A refusal at launch fails the launch with the coded error
  naming the OS — reactive, never a silent host-OS fallback.
- **Engine-global noise — vendor boundary, kept and disclosed.** The
  external binary perturbs five `Math` probes and the audio fingerprint
  identically for every profile of a host (byte-identical across the two
  captured profiles; `global-noise.json`). Nothing in the profile document
  reaches that layer, so this remains a vendor-side limitation: disclosed
  here and in `launch-gate-analysis.md`, measurable anywhere with
  `surface-probe.js`. Not faked, not hidden.
- **New informational surface — cross-OS device badge.** A Wayfern profile
  whose device claims an OS different from this machine shows a persistent
  badge in the profile list (11 locales, i18n parity enforced), so the
  host-OS device relationship is visible without opening a window.
