/**
 * Runtime feature flags.
 *
 * Plain constants on purpose: one place to flip a capability for this build,
 * with no cargo features and no build-time configuration.
 */

/**
 * Donut Cloud: account sign-in and everything that requires it — cloud sync
 * through the account, cloud proxies, teams, remote control, and sessions on
 * cloud VMs.
 *
 * `false` keeps every cloud module compiled but runs the app as a local-only
 * build: the stored session is never loaded, the backend refuses the cloud
 * commands (see `src-tauri/src/cloud_auth.rs`, `cloud_auth::gate`), and the
 * cloud entry points stay out of the UI. Self-hosted sync (a shared-token
 * donut-sync server) and every local feature are unaffected. Flip to `true`
 * to restore cloud.
 */
export const CLOUD_ENABLED: boolean = false;

/**
 * Local plan unlock: with no cloud session, every capability that executes on
 * this machine is granted and unlimited — browser automation, the Cookie Bot,
 * cross-OS fingerprints, the agent and scheduled recipes — and the UI shows
 * "Unlimited" for the hour and request quotas. Cloud-hosted features stay
 * behind `CLOUD_ENABLED`. Flip to `false` to restore plan gating.
 */
export const LOCAL_UNLOCKED: boolean = true;
