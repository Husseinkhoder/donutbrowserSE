import { listen } from "@tauri-apps/api/event";
import { useEffect, useRef } from "react";
import { useTranslation } from "react-i18next";
import { showToast } from "@/lib/toast-utils";
import { getOSDisplayName } from "@/lib/browser-utils";
import type { BrowserProfile } from "@/types";

/** Something a launch will not do, said while the launch goes on. */
interface LaunchNotice {
  profile_id: string;
  code: string;
}

/**
 * The launch-time host-OS fallback: the profile's device document claims
 * another OS than this machine, and without a Wayfern token the browser
 * build only opens a coherent device of the host OS, so this launch ran
 * the coerced one. The stored profile keeps its claim — the persistent
 * cross-OS badge in the profile list marks it; this toast explains the
 * one launch that ran under the host shape.
 */
interface LaunchFallback {
  profileId: string;
  claimedOs: string;
  hostOs: string;
}

/**
 * One info toast per launch notice. A second notice for the same profile
 * replaces the first toast, so a retried launch never shows two.
 */
export function useLaunchNotices(profiles: readonly BrowserProfile[]) {
  const { t } = useTranslation();
  const latest = useRef({ t, profiles });
  latest.current = { t, profiles };

  useEffect(() => {
    let disposed = false;
    const unlisten = listen<LaunchNotice>("launch-notice", (event) => {
      if (disposed) return;
      const { profile_id, code } = event.payload;
      const { t: translate, profiles: known } = latest.current;
      if (code !== "FINGERPRINT_EDITS_NOT_APPLIED") return;
      const name =
        known.find((profile) => profile.id === profile_id)?.name ??
        translate("common.labels.unknownProfile");
      showToast({
        type: "info",
        id: `launch-notice-${profile_id}`,
        title: translate("launchNotice.fingerprintEditsNotApplied", { name }),
        description: translate("launchNotice.fingerprintEditsNeedPro"),
      });
    });
    const unlistenFallback = listen<LaunchFallback>(
      "profile-launch-fallback",
      (event) => {
        if (disposed) return;
        const { profileId, claimedOs, hostOs } = event.payload;
        const { t: translate } = latest.current;
        showToast({
          type: "info",
          id: `launch-fallback-${profileId}`,
          title: translate("backendErrors.launchFallbackNotice", {
            claimed: getOSDisplayName(claimedOs),
            host: getOSDisplayName(hostOs),
          }),
        });
      },
    );
    return () => {
      disposed = true;
      void unlisten.then((stop) => stop());
      void unlistenFallback.then((stop) => stop());
    };
  }, []);
}
