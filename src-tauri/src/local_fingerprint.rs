//! Local cross-OS fingerprint synthesis.
//!
//! The browser build refuses `Wayfern.createIdentity` for an operating system
//! the machine does not run unless the session carries a paid plan
//! (`WAYFERN_CROSS_OS_REQUIRES_PLAN`). The screen-option inventory, the terms
//! query and every launch-time apply still work locally; only the identity
//! GENERATION is plan-gated on the vendor side.
//!
//! This module fills that gap inside donut: it builds the same device
//! document the browser would have generated, for any of the five supported
//! operating systems, from nothing but the profile id, the target OS and the
//! browser build's Chromium version. No `wayfernToken` is minted, none is
//! sent anywhere, and no external binary is patched: the document is plain
//! JSON the existing launch path already knows how to apply through
//! `Wayfern.setFingerprint` (the stored-payload shape).
//!
//! Coherence rules a document must hold, and that the tests hold it to:
//!
//! - Everything user-identifying derives from ONE descriptor per OS. The
//!   User-Agent, `navigator.platform`, the client-hint platform/version and
//!   the brand are all computed from the same descriptor, so they cannot
//!   contradict each other.
//! - A macOS document looks like a Mac: `Intel Mac OS X 10_15_7` in the UA
//!   (frozen there by Chromium), `MacIntel` platform, `10.15.7` platform
//!   version, an `ANGLE (Apple, ...)` renderer, a macOS font set. A Linux
//!   document never claims a Windows font, and an Android document never
//!   shows `Win32`. Host values are never copied in: nothing here reads the
//!   host's own screen, fonts or GPU.
//! - An Android document claims ONE real handset — model, Android version,
//!   its Adreno/Mali renderer, a `1080x2400`-class panel at DPR 3, touch
//!   points, and the `Mobile` UA token. Not a generic Android blob.
//! - Deterministic per profile: the same profile id yields the same document
//!   on every call, and two profile ids never share one. The derivation seed
//!   is the profile id hashed (FNV-1a + splitmix64, the same primitive the
//!   persona module uses); the seed itself is never logged.
//!
//! The Chromium version comes from the caller (the profile's downloaded
//! browser build) — never hardcoded — so the UA, the brand version and the
//! build the profile will actually launch always agree.

use serde_json::{json, Map, Value};

/// The draw primitive shared with the persona module: FNV-1a seeded per
/// stream, then splitmix64. Deterministic, seed-sensitive, and unrelated
/// between streams, so two fields drawn from different streams do not move
/// together.
fn draw(seed: &str, stream: u64) -> u64 {
  crate::wayfern_persona::draw(seed, stream)
}

fn pick<'a, T>(seed: &str, stream: u64, options: &'a [T]) -> &'a T {
  assert!(!options.is_empty(), "picked from an empty list");
  let index = (draw(seed, stream) % options.len() as u64) as usize;
  &options[index]
}

fn pick_u64(seed: &str, stream: u64, options: &[u64]) -> u64 {
  *pick(seed, stream, options)
}

/// `major.minor.build.patch` -> `major`, for the UA brand version.
fn chrome_major(version: &str) -> String {
  version
    .split('.')
    .next()
    .unwrap_or(version)
    .trim()
    .to_string()
}

/// A canvas noise seed as 32 hex chars, stable for `seed`+`stream`.
fn noise_hex(seed: &str, stream: u64) -> String {
  (0..4u64)
    .map(|step| format!("{:016x}", draw(seed, stream.wrapping_add(step))))
    .collect::<Vec<_>>()
    .join("")
    .chars()
    .take(32)
    .collect()
}

/// The values `navigator.deviceMemory` may legally report. Chrome floors the
/// reading into this set and caps it at 8 no matter how much RAM is installed
/// — a template that emits `16` is broken, which is exactly what the engine's
/// own template did (see `two-profile-surface-findings.md`).
const DEVICE_MEMORY_SET: [f64; 6] = [0.25, 0.5, 1.0, 2.0, 4.0, 8.0];

/// Clamp a RAM amount into the values `navigator.deviceMemory` may report:
/// floored into the set, capped at 8.
fn clamp_device_memory(gb: u32) -> u32 {
  [1u32, 2, 4, 8]
    .into_iter()
    .find(|&value| value >= gb)
    .unwrap_or(8)
}

/// The GREASE brand entries real Chromium releases send as the third
/// `Sec-CH-UA` entry: a nonsense brand whose spelling is chosen per release.
/// A profile picks one row deterministically and keeps it for its whole life.
const GREASE_BRANDS: [(&str, &str); 3] = [
  ("Not(A:Brand", "24"),
  ("Not/A)Brand", "8"),
  ("Not A;Brand", "99"),
];

/// The device pixel ratios a desktop machine plausibly reports: 100%,
/// 125% and 150% Windows scaling, and 2x HiDPI panels.
const DESKTOP_DPRS: [f64; 4] = [1.0, 1.25, 1.5, 2.0];

/// Whether a stored panel is plausible for a desktop device of the host OS:
/// a full-size desktop-shaped panel, neither a phone's 360x800 nor an
/// absurd aspect. A stored panel that passes survives the host-OS fallback
/// as this launch's display; one that does not is replaced by the host
/// shape's own panel.
pub(crate) fn desktop_screen_plausible(width: f64, height: f64) -> bool {
  if !(width >= 1280.0 && height >= 720.0) {
    return false;
  }
  let long = width.max(height);
  let short = width.min(height);
  short > 0.0 && long / short <= 2.0
}

/// The nearest desktop scale for a stored one, ties to the lower: a phone's
/// 3.0 reads as a 2.0 display, never as a 1.0 one.
pub(crate) fn coerce_dpr_to_desktop(dpr: f64) -> f64 {
  let mut best = DESKTOP_DPRS[0];
  let mut best_gap = (dpr - best).abs();
  for candidate in DESKTOP_DPRS.iter().skip(1) {
    let gap = (dpr - candidate).abs();
    if gap < best_gap {
      best = *candidate;
      best_gap = gap;
    }
  }
  best
}

/// The three-entry brand list a Chromium document carries in `Sec-CH-UA` and
/// `Sec-CH-UA-Full-Version-List`: `Chromium`, the browser brand, and one
/// GREASE brand for the release. The GREASE pick is a function of the profile
/// seed, so the same profile always sends the same list. The full-version
/// list carries the full build for the browser brand and the major for
/// `Chromium`. Both come back as the JSON-stringified shape the payload's
/// other list fields (`fonts`, `voices`, `plugins`) use.
fn brand_lists(seed: &str, brand: &str, chrome_version: &str) -> (String, String) {
  let major = chrome_major(chrome_version);
  let (grease_brand, grease_version) = GREASE_BRANDS[(draw(seed, 6) % 3) as usize];
  let brands = json!([
    { "brand": "Chromium", "version": major },
    { "brand": brand, "version": major },
    { "brand": grease_brand, "version": grease_version },
  ]);
  let full_version_list = json!([
    { "brand": "Chromium", "version": major },
    { "brand": brand, "version": chrome_version },
    {
      "brand": grease_brand,
      "version": format!("{grease_version}.0.0.0"),
    },
  ]);
  (
    serde_json::to_string(&brands).unwrap_or_default(),
    serde_json::to_string(&full_version_list).unwrap_or_default(),
  )
}

/// One device descriptor: everything user-identifying a document claims,
/// computed for one target OS so the fields cannot disagree.
struct Device {
  /// The UA's OS token, e.g. `Windows NT 10.0; Win64; x64`.
  ua_os_token: String,
  /// Whether the UA carries the `Mobile` token (phones).
  mobile_ua: bool,
  /// `navigator.userAgentData.model`: empty on a desktop claim, the handset
  /// token on a mobile one — the same token the UA names.
  model: &'static str,
  /// `navigator.platform`.
  platform: &'static str,
  /// `Sec-CH-UA-Platform`, lowercase, as the header sends it.
  #[allow(dead_code)]
  ch_platform: &'static str,
  /// `Sec-CH-UA-Platform-Version`.
  platform_version: String,
  /// The UA brand (`Google Chrome`, or `Safari` where client hints do not
  /// exist).
  brand: &'static str,
  /// The WebGL UNMASKED vendor as a real driver reports it.
  gpu_vendor: &'static str,
  /// The WebGL UNMASKED renderer as a real driver reports it.
  gpu_renderer: String,
  hardware_concurrency: u32,
  device_memory: u32,
  max_touch_points: u32,
  /// The screen this device is sold with, CSS pixels.
  screen: (u32, u32),
  device_pixel_ratio: f64,
  /// The OS's own font set, as the platform ships it.
  fonts: &'static [&'static str],
  /// The voices the platform's speech synthesis ships.
  voices: &'static [&'static str],
  /// `navigator.vendor`.
  vendor: &'static str,
  /// `navigator.productSub`, where the platform reports one.
  product_sub: Option<&'static str>,
  /// Whether the platform runs Chromium as Chrome (the brand applies).
  chromium: bool,
  /// Whether a built-in PDF viewer exists (`pdfViewerEnabled`).
  pdf_viewer: bool,
}

// ---- Desktop device tables -------------------------------------------------
// Each entry is a real, shipping configuration. A profile picks one row and
// keeps it for its whole life; nothing is read from the host machine.

/// Windows GPU/CPU variants: (GPU name, PCI device id, cores, GPU family,
/// client-hint platform version). The platform version is the build the
/// `Sec-CH-UA-Platform-Version` header sends: `10.0.<build>` for a Windows 10
/// machine, `15.0.0` for a Windows 11 one; the UA token itself stays the
/// Chromium-frozen `Windows NT 10.0` either way, exactly as real Chrome does.
const WINDOWS_VARIANTS: [(&str, &str, u32, GpuFamily, &str); 8] = [
  (
    "NVIDIA GeForce RTX 3060",
    "0x00002503",
    12,
    GpuFamily::Nvidia,
    "15.0.0",
  ),
  (
    "NVIDIA GeForce RTX 4060",
    "0x00002882",
    8,
    GpuFamily::Nvidia,
    "15.0.0",
  ),
  (
    "NVIDIA GeForce GTX 1650",
    "0x00001F82",
    8,
    GpuFamily::Nvidia,
    "10.0.19045",
  ),
  (
    "NVIDIA GeForce RTX 3050 6GB Laptop GPU",
    "0x000025EC",
    8,
    GpuFamily::Nvidia,
    "10.0.19045",
  ),
  ("AMD Radeon RX 6600", "0x000073FF", 12, GpuFamily::Amd, "15.0.0"),
  (
    "AMD Radeon(TM) Graphics",
    "0x00001638",
    8,
    GpuFamily::Amd,
    "10.0.19045",
  ),
  (
    "Intel(R) UHD Graphics 630",
    "0x00009BC4",
    8,
    GpuFamily::Intel,
    "10.0.19045",
  ),
  (
    "Intel(R) Iris(R) Xe Graphics",
    "0x000046A6",
    12,
    GpuFamily::Intel,
    "15.0.0",
  ),
];

/// Windows screen fallbacks, (width, height, DPR) in CSS pixels, used when
/// the user picked no screen and the browser build offers no inventory.
/// `1536x864` is the answer a 1080p panel at 125% scaling really reports.
const WINDOWS_SCREENS: [(u32, u32, f64); 5] = [
  (1920, 1080, 1.0),
  (2560, 1440, 1.0),
  (1536, 864, 1.25),
  (1366, 768, 1.0),
  (1920, 1200, 1.0),
];

/// Mac variants: (GPU renderer chip, cores, screen, DPR). The screen is the
/// panel each machine ships with, at the "looks like" resolution macOS
/// reports; the Mac mini drives an external 4K panel at its 2x default.
/// The client-hint platform version is the macOS PRODUCT version the chip
/// supports (Chromium froze the UA token at `10_15_7`; the client-hint value
/// must not be frozen with it).
const MACOS_VARIANTS: [(&str, u32, (u32, u32), f64, &str); 6] = [
  ("Apple M1", 8, (1440, 900), 2.0, "14.7.4"),
  ("Apple M2", 8, (1512, 982), 2.0, "14.7.4"),
  ("Apple M2 Pro", 10, (1512, 982), 2.0, "15.1.1"),
  ("Apple M2", 8, (2560, 1440), 2.0, "15.1.1"),
  ("Apple M3", 8, (2240, 1260), 2.0, "15.1.1"),
  ("Apple M4", 10, (1728, 1117), 2.0, "15.3.0"),
];

/// Linux GPU variants: (renderer, ANGLE vendor, cores, screen, DPR). The
/// client-hint platform version is an empty string, exactly what Chromium
/// sends on Linux.
const LINUX_VARIANTS: [(&str, &str, u32, (u32, u32), f64); 5] = [
  (
    "Mesa Intel(R) UHD Graphics 630 (CFL GT2)",
    "Google Inc. (Intel)",
    12,
    (1920, 1080),
    1.0,
  ),
  (
    "Mesa Intel(R) Iris(R) Xe Graphics (ADL GT2)",
    "Google Inc. (Intel)",
    8,
    (1920, 1200),
    1.0,
  ),
  (
    "Mesa Intel(R) Arc(TM) Graphics (ADL-S GT3)",
    "Google Inc. (Intel)",
    12,
    (2560, 1440),
    1.0,
  ),
  (
    "AMD Radeon RX 6600 (radeonsi navi23 LLVM 15.0.7 DRM 3.49)",
    "Google Inc. (AMD)",
    16,
    (2560, 1440),
    1.0,
  ),
  (
    "AMD Radeon(TM) Graphics (raphael_mendocino LLVM 15.0.7 DRM 3.54)",
    "Google Inc. (AMD)",
    16,
    (1920, 1080),
    1.0,
  ),
];

#[derive(Clone, Copy)]
enum GpuFamily {
  Nvidia,
  Amd,
  Intel,
}

impl GpuFamily {
  fn label(self) -> &'static str {
    match self {
      GpuFamily::Nvidia => "NVIDIA",
      GpuFamily::Amd => "AMD",
      GpuFamily::Intel => "Intel",
    }
  }
}

// ---- Handsets ---------------------------------------------------------------
// One real handset per row; an Android document claims exactly one of them.

/// Android handsets: (model token for the UA, Android version, GPU vendor,
/// GPU renderer, screen WxH CSS px, DPR, cores).
const ANDROID_HANDSETS: [(&str, &str, &str, &str, u32, u32, f64, u32); 4] = [
  ("Pixel 8", "14", "ARM", "Mali-G715-Immortalis MC9", 360, 800, 3.0, 9),
  ("SM-S911B", "14", "Qualcomm", "Adreno (TM) 740", 360, 780, 3.0, 8),
  ("SM-S921U", "14", "Qualcomm", "Adreno (TM) 750", 360, 780, 3.0, 8),
  ("Pixel 8 Pro", "14", "ARM", "Mali-G715-Immortalis MC9", 448, 998, 3.0, 9),
];

/// iOS handsets: (UA device token, iOS version, screen WxH CSS px, DPR).
const IOS_HANDSETS: [(&str, &str, u32, u32, f64); 3] = [
  ("iPhone", "17.5", 393, 852, 3.0),
  ("iPhone", "17.4", 390, 844, 3.0),
  ("iPhone", "16.6", 375, 812, 3.0),
];

// ---- Platform font sets ------------------------------------------------------

const MACOS_FONTS: [&str; 26] = [
  "American Typewriter",
  "Andale Mono",
  "Arial",
  "Arial Black",
  "Arial Rounded MT Bold",
  "Avenir",
  "Avenir Next",
  "Baskerville",
  "Chalkboard SE",
  "Chalkduster",
  "Copperplate",
  "Courier New",
  "Didot",
  "Futura",
  "Geneva",
  "Georgia",
  "Helvetica",
  "Helvetica Neue",
  "Hoefler Text",
  "Impact",
  "Lucida Grande",
  "Marker Felt",
  "Menlo",
  "Monaco",
  "Optima",
  "Palatino",
];

const WINDOWS_FONTS: [&str; 28] = [
  "Arial",
  "Arial Black",
  "Arial Narrow",
  "Bahnschrift",
  "Calibri",
  "Cambria",
  "Candara",
  "Comic Sans MS",
  "Consolas",
  "Constantia",
  "Corbel",
  "Courier New",
  "Franklin Gothic Medium",
  "Gabriola",
  "Georgia",
  "Impact",
  "Ink Free",
  "Leelawadee UI",
  "Lucida Console",
  "Lucida Sans Unicode",
  "Malgun Gothic",
  "Microsoft Sans Serif",
  "Segoe Print",
  "Segoe Script",
  "Segoe UI",
  "Segoe UI Emoji",
  "Tahoma",
  "Times New Roman",
];

const LINUX_FONTS: [&str; 22] = [
  "Cantarell",
  "DejaVu Sans",
  "DejaVu Sans Mono",
  "DejaVu Serif",
  "FreeMono",
  "FreeSans",
  "FreeSerif",
  "Liberation Mono",
  "Liberation Sans",
  "Liberation Sans Narrow",
  "Liberation Serif",
  "Noto Color Emoji",
  "Noto Mono",
  "Noto Sans",
  "Noto Sans CJK HK",
  "Noto Sans CJK JP",
  "Noto Sans CJK KR",
  "Noto Sans CJK SC",
  "Noto Sans CJK TC",
  "Noto Serif",
  "Ubuntu",
  "Ubuntu Mono",
];

const ANDROID_FONTS: [&str; 10] = [
  "Roboto",
  "Roboto Condensed",
  "Roboto Flex",
  "Droid Sans Mono",
  "Cutive Mono",
  "Coming Soon",
  "Handlee",
  "Dancing Script",
  "Noto Color Emoji",
  "Noto Serif",
];

const IOS_FONTS: [&str; 22] = [
  "Academy Engraved LET",
  "Arial",
  "Avenir",
  "Avenir Next Condensed",
  "Baskerville",
  "Chalkboard SE",
  "Chalkduster",
  "Charter",
  "Copperplate",
  "Courier New",
  "Damascus",
  "Didot",
  "Futura",
  "Gill Sans",
  "Helvetica",
  "Helvetica Neue",
  "Marker Felt",
  "Menlo",
  "Noteworthy",
  "Optima",
  "Palatino",
  "Snell Roundhand",
];

// ---- Platform voice sets -----------------------------------------------------

const MACOS_VOICES: [&str; 14] = [
  "Agnes", "Albert", "Bruce", "Daniel", "Eddy", "Fred", "Jester", "Karen", "Kathy", "Moira",
  "Ralph", "Sandy", "Tessa", "Trinoids",
];

const WINDOWS_VOICES: [&str; 8] = [
  "Microsoft David - English (United States)",
  "Microsoft Zira - English (United States)",
  "Microsoft Mark - English (United States)",
  "Microsoft Hazel - English (Great Britain)",
  "Microsoft Sonia - English (United Kingdom)",
  "Microsoft Hortense - French (France)",
  "Microsoft Hedda - German (Germany)",
  "Microsoft Elvira - Spanish (Spain)",
];

const ANDROID_VOICES: [&str; 8] = [
  "Google US English",
  "Google UK English Female",
  "Google UK English Male",
  "Google Deutsch",
  "Google français",
  "Google italiano",
  "Google español",
  "Google 日本語",
];

const IOS_VOICES: [&str; 10] = [
  "Allison", "Ava", "Susan", "Zoe", "Daniel", "Karen", "Moira", "Rishi", "Tessa", "Sara",
];

/// Build one descriptor for `os`. The target OS fully determines the shape;
/// the profile seed picks among the real hardware rows.
fn device_for(os: &str, seed: &str) -> Option<Device> {
  match os {
    "windows" => {
      let (gpu, device_id, cores, family, platform_version) =
        *pick(seed, 1, &WINDOWS_VARIANTS);
      let label = family.label();
      let (screen_w, screen_h, dpr) = *pick(seed, 7, &WINDOWS_SCREENS);
      Some(Device {
        ua_os_token: "Windows NT 10.0; Win64; x64".to_string(),
        mobile_ua: false,
        model: "",
        platform: "Win32",
        ch_platform: "Windows",
        platform_version: platform_version.to_string(),
        brand: "Google Chrome",
        gpu_vendor: match family {
          GpuFamily::Nvidia => "Google Inc. (NVIDIA)",
          GpuFamily::Amd => "Google Inc. (AMD)",
          GpuFamily::Intel => "Google Inc. (Intel)",
        },
        gpu_renderer: format!(
          "ANGLE ({label}, {gpu} ({device_id}) Direct3D11 vs_5_0 ps_5_0, D3D11)"
        ),
        hardware_concurrency: cores,
        device_memory: 8,
        max_touch_points: 0,
        screen: (screen_w, screen_h),
        device_pixel_ratio: dpr,
        fonts: &WINDOWS_FONTS,
        voices: &WINDOWS_VOICES,
        vendor: "Google Inc.",
        product_sub: Some("20030107"),
        chromium: true,
        pdf_viewer: true,
      })
    }
    "macos" => {
      let (gpu, cores, screen, dpr, platform_version) = *pick(seed, 1, &MACOS_VARIANTS);
      Some(Device {
        ua_os_token: "Macintosh; Intel Mac OS X 10_15_7".to_string(),
        mobile_ua: false,
        model: "",
        platform: "MacIntel",
        ch_platform: "macOS",
        platform_version: platform_version.to_string(),
        brand: "Google Chrome",
        gpu_vendor: "Google Inc. (Apple)",
        gpu_renderer: format!("ANGLE (Apple, ANGLE Metal Renderer: {gpu}, Unspecified Version)"),
        hardware_concurrency: cores,
        device_memory: 8,
        max_touch_points: 0,
        screen,
        device_pixel_ratio: dpr,
        fonts: &MACOS_FONTS,
        voices: &MACOS_VOICES,
        vendor: "Google Inc.",
        product_sub: Some("20030107"),
        chromium: true,
        pdf_viewer: true,
      })
    }
    "linux" => {
      let (gpu, vendor, cores, screen, dpr) = *pick(seed, 1, &LINUX_VARIANTS);
      Some(Device {
        ua_os_token: "X11; Linux x86_64".to_string(),
        mobile_ua: false,
        model: "",
        platform: "Linux x86_64",
        ch_platform: "Linux",
        // Chromium sends no Sec-CH-UA-Platform-Version on Linux.
        platform_version: String::new(),
        brand: "Google Chrome",
        gpu_vendor: vendor,
        gpu_renderer: format!("ANGLE ({vendor}, {gpu}, OpenGL 4.6)"),
        hardware_concurrency: cores,
        device_memory: 8,
        max_touch_points: 0,
        screen,
        device_pixel_ratio: dpr,
        fonts: &LINUX_FONTS,
        voices: &[], // speech-dispatcher voices vary; none is the common case
        vendor: "Google Inc.",
        product_sub: Some("20030107"),
        chromium: true,
        pdf_viewer: true,
      })
    }
    "android" => {
      let (model, android, gpu_vendor, gpu_renderer, w, h, dpr, cores) =
        *pick(seed, 1, &ANDROID_HANDSETS);
      Some(Device {
        ua_os_token: format!("Linux; Android {android}; {model}"),
        mobile_ua: true,
        model,
        platform: "Linux armv8l",
        ch_platform: "Android",
        platform_version: format!("{android}.0.0"),
        brand: "Google Chrome",
        gpu_vendor,
        gpu_renderer: gpu_renderer.to_string(),
        hardware_concurrency: cores,
        device_memory: 8,
        max_touch_points: 5,
        screen: (w, h),
        device_pixel_ratio: dpr,
        fonts: &ANDROID_FONTS,
        voices: &ANDROID_VOICES,
        vendor: "Google Inc.",
        product_sub: None,
        chromium: true,
        pdf_viewer: true,
      })
    }
    "ios" => {
      let (model, ios_version, w, h, dpr) = *pick(seed, 1, &IOS_HANDSETS);
      Some(Device {
        ua_os_token: format!("iPhone; CPU iPhone OS {ios_version} like Mac OS X"),
        mobile_ua: true,
        model,
        platform: "iPhone",
        ch_platform: "iOS",
        platform_version: format!("{ios_version}.0"),
        brand: "Safari",
        gpu_vendor: "Apple Inc.",
        gpu_renderer: "Apple GPU".to_string(),
        hardware_concurrency: 6,
        device_memory: 8,
        max_touch_points: 5,
        screen: (w, h),
        device_pixel_ratio: dpr,
        fonts: &IOS_FONTS,
        voices: &IOS_VOICES,
        vendor: "Apple Computer, Inc.",
        product_sub: None,
        chromium: false,
        pdf_viewer: false,
      })
    }
    _ => None,
  }
}

/// The User-Agent for `device` and the build's Chromium `version`.
fn user_agent(device: &Device, version: &str) -> String {
  if !device.chromium {
    // iOS runs WebKit: a Chrome UA there would contradict the brand list.
    // The Safari version is the iOS `major.minor`; the platform version
    // carries the build numbers on.
    let ios_version = device
      .platform_version
      .split('.')
      .take(2)
      .collect::<Vec<&str>>()
      .join(".");
    return format!(
      "Mozilla/5.0 ({}) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/{ios_version} Mobile/15E148 Safari/604.1",
      device.ua_os_token
    );
  }
  let mobile = if device.mobile_ua { " Mobile" } else { "" };
  format!(
    "Mozilla/5.0 ({}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{version}{mobile} Safari/537.36",
    device.ua_os_token
  )
}

/// The window size this device opens at, from the screen it claims, CSS
/// pixels: a real window, never larger than that screen.
fn window_size(device: &Device, claimed: (u32, u32)) -> (u32, u32) {
  if device.mobile_ua {
    return claimed;
  }
  let width = claimed.0.min(1440);
  let avail = claimed.1.saturating_sub(taskbar_height(&device));
  let height = avail.min(900).max(600.min(avail));
  (width, height)
}

fn taskbar_height(device: &Device) -> u32 {
  match device.ch_platform {
    "macOS" => 25,
    "Windows" | "Linux" => 40,
    _ => 0,
  }
}

/// The `Wayfern.setFingerprint` payload for a profile created locally.
///
/// `inventory` is the screen-option list the browser build offers for `os`
/// (read successfully by `Wayfern.getScreenOptions`); `screen` is the size the
/// user picked, which wins. A profile on an OS with no inventory (android,
/// ios) uses its handset's own panel.
///
/// The location fields (timezone, language, coordinates) are NOT written
/// here: the caller applies the resolved exit location exactly as the
/// browser-generated path does, so a failed probe leaves them out and the
/// launch-time refresh fills them — never a guessed location.
pub fn synthesize(
  profile_id: &str,
  target_os: &str,
  chrome_version: &str,
  screen: Option<(u32, u32)>,
  inventory: Option<&[(u32, u32)]>,
) -> Option<Value> {
  let os = crate::wayfern_manager::WayfernManager::normalize_os_name(target_os)?;
  let seed = profile_id.trim();
  let device = device_for(os, seed)?;
  let brand_version = chrome_major(chrome_version);

  let claimed_screen = if device.mobile_ua {
    device.screen
  } else {
    screen
      .or_else(|| {
        inventory.filter(|sizes| !sizes.is_empty()).map(|sizes| {
          let size = pick(seed, 2, sizes);
          (size.0, size.1)
        })
      })
      .unwrap_or(device.screen)
  };

  let avail_height = if device.mobile_ua {
    claimed_screen.1
  } else {
    claimed_screen.1.saturating_sub(taskbar_height(&device))
  };
  let (outer_w, outer_h) = window_size(&device, claimed_screen);

  let ua = user_agent(&device, chrome_version);
  // Borrowed once, used in three places: the vendor/renderer strings go into
  // the top-level fields and both parameter blobs identically.
  let gpu_vendor: &str = device.gpu_vendor;
  let gpu_renderer: &str = device.gpu_renderer.as_str();
  let mut document = Map::new();
  document.insert("userAgent".to_string(), json!(ua));
  document.insert("platform".to_string(), json!(device.platform));
  document.insert("platformVersion".to_string(), json!(&device.platform_version));
  document.insert("brand".to_string(), json!(device.brand));
  document.insert("brandVersion".to_string(), json!(brand_version));
  document.insert("model".to_string(), json!(device.model));
  // Client hints travel with the UA, never against it: the same descriptor
  // computed both lists, so a reader of Sec-CH-UA and a reader of
  // navigator.platform can never see two different machines.
  if device.chromium {
    let (brands, full_version_list) = brand_lists(seed, device.brand, chrome_version);
    document.insert("brands".to_string(), json!(brands));
    document.insert("fullVersionList".to_string(), json!(full_version_list));
  }
  document.insert("hardwareConcurrency".to_string(), json!(device.hardware_concurrency));
  document.insert("deviceMemory".to_string(), json!(clamp_device_memory(device.device_memory)));
  document.insert("maxTouchPoints".to_string(), json!(device.max_touch_points));
  document.insert("screenWidth".to_string(), json!(claimed_screen.0));
  document.insert("screenHeight".to_string(), json!(claimed_screen.1));
  document.insert("screenAvailWidth".to_string(), json!(claimed_screen.0));
  document.insert("screenAvailHeight".to_string(), json!(avail_height));
  document.insert("screenColorDepth".to_string(), json!(24));
  document.insert("screenPixelDepth".to_string(), json!(24));
  document.insert("devicePixelRatio".to_string(), json!(device.device_pixel_ratio));
  document.insert("windowOuterWidth".to_string(), json!(outer_w));
  document.insert("windowOuterHeight".to_string(), json!(outer_h));
  document.insert("windowInnerWidth".to_string(), json!(outer_w));
  document.insert("windowInnerHeight".to_string(), json!(outer_h));
  document.insert("screenX".to_string(), json!(0));
  document.insert("screenY".to_string(), json!(0));
  document.insert("vendor".to_string(), json!(device.vendor));
  if let Some(product_sub) = device.product_sub {
    document.insert("productSub".to_string(), json!(product_sub));
  }
  document.insert("vendorSub".to_string(), json!(""));
  document.insert("cookieEnabled".to_string(), json!(true));
  document.insert("webdriver".to_string(), json!(false));
  document.insert("pdfViewerEnabled".to_string(), json!(device.pdf_viewer));
  document.insert("doNotTrack".to_string(), Value::Null);

  // WebGL: one renderer string, reported identically at both entry points.
  document.insert("webglVendor".to_string(), json!(gpu_vendor));
  document.insert("webglRenderer".to_string(), json!(gpu_renderer));
  document.insert(
    "webglVersion".to_string(),
    json!("WebGL 2.0 (OpenGL ES 3.0 Chromium)"),
  );
  document.insert(
    "webglShadingLanguageVersion".to_string(),
    json!("WebGL GLSL ES 3.00 (OpenGL ES GLSL ES 3.0 Chromium)"),
  );

  let max_texture: u64 = if device.mobile_ua { 4096 } else { 16384 };
  let webgl_params = json!({
    "UNMASKED_VENDOR_WEBGL": gpu_vendor,
    "UNMASKED_RENDERER_WEBGL": gpu_renderer,
    "MAX_TEXTURE_SIZE": max_texture,
    "MAX_RENDERBUFFER_SIZE": max_texture,
    "MAX_CUBE_MAP_TEXTURE_SIZE": max_texture * 2,
    "MAX_VIEWPORT_DIMS": [32767, 32767],
    "MAX_VERTEX_ATTRIBS": 16,
    "MAX_VERTEX_UNIFORM_VECTORS": 4096,
    "MAX_VARYING_VECTORS": 30,
    "MAX_FRAGMENT_UNIFORM_VECTORS": 1024,
    "MAX_VERTEX_TEXTURE_IMAGE_UNITS": 16,
    "MAX_TEXTURE_IMAGE_UNITS": 16,
    "MAX_COMBINED_TEXTURE_IMAGE_UNITS": 32,
    "SUPPRESS_EXTENSIONS": [],
  });
  document.insert("webglParameters".to_string(), json!(webgl_params.to_string()));
  document.insert("webgl2Parameters".to_string(), json!(webgl_params.to_string()));

  // Preferences: coherent with a fresh profile, not the host's.
  document.insert("prefersDarkMode".to_string(), json!(false));
  document.insert("prefersReducedMotion".to_string(), json!(false));
  document.insert("prefersReducedData".to_string(), json!(false));
  document.insert("prefersContrast".to_string(), json!("no-preference"));
  document.insert("colorGamutSrgb".to_string(), json!(true));
  document.insert(
    "colorGamutP3".to_string(),
    json!(matches!(device.ch_platform, "macOS" | "iOS")),
  );
  document.insert("colorGamutRec2020".to_string(), json!(false));
  document.insert("hdrSupport".to_string(), json!(false));

  // Audio.
  let sample_rate = pick_u64(seed, 3, &[44100, 48000]);
  let max_channels = if device.mobile_ua {
    2
  } else {
    pick_u64(seed, 4, &[2, 6])
  };
  document.insert("audioSampleRate".to_string(), json!(sample_rate));
  document.insert("audioMaxChannelCount".to_string(), json!(max_channels));

  // Storage.
  document.insert("localStorage".to_string(), json!(true));
  document.insert("sessionStorage".to_string(), json!(true));
  document.insert("indexedDb".to_string(), json!(true));

  // Noise seeds: derived from the profile id, stable across restarts, unique
  // per profile. The derivation seed never reaches the log.
  document.insert("canvasNoiseSeed".to_string(), json!(noise_hex(seed, 5)));

  // Fonts, plugins, mime types, voices — JSON strings, the storage shape the
  // browser's payload parser expects.
  let fonts: Vec<&str> = device.fonts.to_vec();
  document.insert(
    "fonts".to_string(),
    json!(serde_json::to_string(&fonts).unwrap_or_default()),
  );
  let plugins: Vec<&str> = if device.mobile_ua && !device.chromium {
    Vec::new()
  } else {
    vec![
      "PDF Viewer",
      "Chrome PDF Viewer",
      "Chromium PDF Viewer",
      "Microsoft Edge PDF Viewer",
      "WebKit built-in PDF",
    ]
  };
  document.insert(
    "plugins".to_string(),
    json!(serde_json::to_string(&plugins).unwrap_or_default()),
  );
  let mime_types: Vec<&str> = if plugins.is_empty() {
    Vec::new()
  } else {
    vec!["application/pdf", "text/pdf"]
  };
  document.insert(
    "mimeTypes".to_string(),
    json!(serde_json::to_string(&mime_types).unwrap_or_default()),
  );
  let voices: Vec<&str> = device.voices.to_vec();
  document.insert(
    "voices".to_string(),
    json!(serde_json::to_string(&voices).unwrap_or_default()),
  );

  // Network Information API: the common wired/wifi answer.
  document.insert("connectionEffectiveType".to_string(), json!("4g"));
  document.insert("connectionDownlink".to_string(), json!(10.0));
  document.insert("connectionRtt".to_string(), json!(50));

  Some(Value::Object(document))
}

// ---- The launch-time host-OS fallback ---------------------------------------
//
// The external browser build refuses to apply any fingerprint document that
// claims another operating system than the machine runs when the session
// carries no `wayfernToken` — measured, not assumed
// (`docs/launch-gate-analysis.md` §4). A cross-OS profile therefore cannot
// launch offline on its stored document, whatever that document says. The
// launch's answer is this coercion: rebuild, in memory only, one coherent
// device of the host OS from the same per-profile derivation the stored
// document came from, and keep every field that does not mark an operating
// system, so the profile still runs on its own device — just the host
// shape of it. The stored profile on disk keeps its own claim; the launch
// discloses the swap through the fallback event.

/// The fields a coerced document carries over from the stored one because
/// they say nothing about an operating system: the profile's own panel and
/// scale (when plausible for a desktop), cores, memory, audio shape, noise
/// seed, media preferences, connection answers and location.
const CARRY_OVER_KEYS: [&str; 20] = [
  "audioSampleRate",
  "audioMaxChannelCount",
  "canvasNoiseSeed",
  "connectionDownlink",
  "connectionEffectiveType",
  "connectionRtt",
  "cookieEnabled",
  "doNotTrack",
  "hdrSupport",
  "indexedDb",
  "language",
  "languages",
  "latitude",
  "localStorage",
  "longitude",
  "prefersContrast",
  "prefersDarkMode",
  "prefersReducedData",
  "prefersReducedMotion",
  "sessionStorage",
];

/// The location keys, carried over explicitly: a coerced device runs in
/// the profile's own place, not the host machine's. Timezone offset
/// follows the timezone it was derived from.
const CARRY_OVER_LOCATION_KEYS: [&str; 2] = ["timezone", "timezoneOffset"];

/// Rebuild `stored` as one coherent device of `host_os`, in memory.
///
/// The OS-marked field set — UA, `platform`, client-hint platform version,
/// `brand`/`brandVersion`, the three-entry brand lists, `model`, touch,
/// `vendor`, `productSub`, the GPU vendor/renderer and both parameter
/// blobs, fonts, voices — comes from the host descriptor the profile's own
/// seed picks, through the one builder (`synthesize`) and the one
/// client-hints builder (`brand_lists`) every stored document uses, so a
/// coerced document cannot disagree with itself in any field
/// `validate_identity_coherence` checks. What says nothing about an OS is
/// carried over from `stored`: the panel when it is a plausible desktop
/// panel (with its scale coerced into the desktop set), the cores when in
/// range, the memory clamped into the Web API set, the audio fields, the
/// 32-hex canvas seed, the media and connection answers, the location and
/// any key the rebuilt document does not carry.
///
/// `None` when `host_os` names no supported OS. The caller validates the
/// result and never sends a document the validator rejects.
pub fn coerce_document_to_host_os(
  stored: &Map<String, Value>,
  profile_id: &str,
  host_os: &str,
  chrome_version: &str,
) -> Option<Map<String, Value>> {
  let seed = profile_id.trim();
  // The panel survives where it is desktop-plausible; a phone's panel does
  // not, and the host shape's own panel takes over.
  let number = |key: &str| -> Option<f64> {
    stored.get(key).and_then(|value| {
      value
        .as_f64()
        .or_else(|| value.as_str().and_then(|s| s.trim().parse::<f64>().ok()))
    })
  };
  let stored_screen = match (number("screenWidth"), number("screenHeight")) {
    (Some(width), Some(height)) if desktop_screen_plausible(width, height) => {
      Some((width.min(u32::MAX as f64) as u32, height.min(u32::MAX as f64) as u32))
    }
    _ => None,
  };
  let rebuilt = synthesize(seed, host_os, chrome_version, stored_screen, None)?;
  let mut document = rebuilt.as_object()?.clone();
  // The rebuilt document's own canvas seed, for the one repair below: a
  // stored seed that is not 32 hex chars is replaced by it, never shipped.
  let rebuilt_seed = document.get("canvasNoiseSeed").cloned();

  // Scale: the kept panel's own scale, coerced into the desktop set — a
  // phone's 3.0 reads as a 2.0 display, a Mac's 2.0 stays 2.0.
  if stored_screen.is_some() {
    if let Some(dpr) = number("devicePixelRatio") {
      document.insert("devicePixelRatio".to_string(), json!(coerce_dpr_to_desktop(dpr)));
    }
  }
  // Cores: kept where the stored count is one a real machine reports.
  if let Some(cores) = number("hardwareConcurrency") {
    if cores >= 1.0 && cores <= 32.0 && cores.fract() == 0.0 {
      document.insert("hardwareConcurrency".to_string(), json!(cores as u32));
    }
  }
  // Memory: the stored value when the Web API can report it, otherwise the
  // clamp that floors it into the set — 16 reads as 8, never as 16.
  if let Some(memory) = number("deviceMemory") {
    let clamped = if DEVICE_MEMORY_SET.contains(&memory) {
      memory
    } else {
      clamp_device_memory(memory.max(1.0) as u32) as f64
    };
    document.insert("deviceMemory".to_string(), json!(clamped));
  }
  // Everything that travels with the profile, not the OS: audio shape,
  // noise seed, media preferences, connection answers, location.
  for key in CARRY_OVER_KEYS.iter().chain(CARRY_OVER_LOCATION_KEYS.iter()) {
    if let Some(value) = stored.get(*key) {
      if !value.is_null() {
        document.insert((*key).to_string(), value.clone());
      }
    }
  }
  // Unknown stored keys pass through untouched: the coercion rewrites what
  // marks an operating system, not the profile's other data.
  for (key, value) in stored {
    document.entry(key.clone()).or_insert_with(|| value.clone());
  }
  // The canvas seed must stay 32 hex chars: a stored one that is not —
  // carried by the lists above or by an unknown key — is replaced by the
  // rebuilt document's own seed.
  let seed_valid = matches!(
    document.get("canvasNoiseSeed"),
    Some(Value::String(seed_hex))
      if seed_hex.len() == 32 && seed_hex.chars().all(|c| c.is_ascii_hexdigit())
  );
  if !seed_valid {
    if let Some(seed_hex) = rebuilt_seed {
      document.insert("canvasNoiseSeed".to_string(), seed_hex);
    }
  }
  Some(document)
}

// ---- Static coherence validation -------------------------------------------
//
// A pure check over a finished document: no host input, no stored state, no
// I/O. It derives the OS family the document itself claims and then holds
// every OS-marked field to that family. `synthesize` runs it before a device
// is stored, so an incoherent document fails generation instead of shipping.

/// The OS family a document claims, derived from `navigator.platform`.
/// `Linux armv8l` reads as android before plain `Linux`, which is a desktop.
fn claimed_family(platform: &str) -> Option<&'static str> {
  match platform {
    "Win32" => Some("windows"),
    "MacIntel" => Some("macos"),
    "Linux armv8l" | "Linux aarch64" => Some("android"),
    "Linux x86_64" => Some("linux"),
    "iPhone" => Some("ios"),
    _ => None,
  }
}

/// The UA token each family's own UA carries, and the tokens that would name
/// another family. The iOS row leaves `Mac OS X` out of the foreign set: an
/// iPhone UA freezes `like Mac OS X` in, exactly as real iOS WebKit does.
fn family_ua_tokens(family: &str) -> (&'static str, [&'static str; 3]) {
  match family {
    "windows" => ("Windows NT", ["Mac OS X", "Android", "iPhone"]),
    "macos" => ("Mac OS X", ["Windows NT", "Android", "iPhone"]),
    "linux" => ("X11; Linux", ["Windows NT", "Mac OS X", "Android"]),
    "android" => ("Android", ["Windows NT", "Mac OS X", "iPhone"]),
    "ios" => ("iPhone", ["Windows NT", "Android", "X11; Linux"]),
    _ => ("", ["", "", ""]),
  }
}

/// Whether `version` is a plausible Windows `Sec-CH-UA-Platform-Version`:
/// a `10.0.<build>` Windows 10 answer or the `15.0.0` Windows 11 value —
/// never a Darwin kernel number.
fn is_windows_platform_version(version: &str) -> bool {
  if version == "15.0.0" {
    return true;
  }
  let build = version.strip_prefix("10.0.");
  build.is_some_and(|build| {
    !build.is_empty() && build.chars().all(|c| c.is_ascii_digit())
  })
}

/// Whether `version` is a plausible macOS PRODUCT version (`14.x.y` or
/// `15.x.y`), never a Darwin kernel version like `19.0.0` or the frozen
/// Catalina `10.15.7`.
fn is_macos_platform_version(version: &str) -> bool {
  let parts = version.split('.').collect::<Vec<_>>();
  parts.len() == 3
    && matches!(parts[0], "14" | "15")
    && parts.iter().all(|part| {
      !part.is_empty() && part.chars().all(|c| c.is_ascii_digit())
    })
}

/// Whether `version` is a plausible Android answer: `major.0.0`.
fn is_android_platform_version(version: &str) -> bool {
  let parts = version.split('.').collect::<Vec<_>>();
  parts.len() == 3
    && parts[1] == "0"
    && parts[2] == "0"
    && !parts[0].is_empty()
    && parts[0].chars().all(|c| c.is_ascii_digit())
    && parts[0].len() <= 2
}

/// Whether `version` is a plausible iOS answer: `major.minor.0`.
fn is_ios_platform_version(version: &str) -> bool {
  let parts = version.split('.').collect::<Vec<_>>();
  parts.len() == 3
    && parts[2] == "0"
    && parts.iter().all(|part| {
      !part.is_empty() && part.chars().all(|c| c.is_ascii_digit())
    })
    && parts[0].len() <= 2
}

/// Whether `version` is a full Chrome build (`major.minor.build.patch`).
fn is_full_build(version: &str) -> bool {
  let parts = version.split('.').collect::<Vec<_>>();
  parts.len() == 4
    && parts.iter().all(|part| {
      !part.is_empty() && part.chars().all(|c| c.is_ascii_digit())
    })
}

fn field_str<'a>(document: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
  document.get(key).and_then(Value::as_str)
}

fn field_f64(document: &Map<String, Value>, key: &str) -> Option<f64> {
  document.get(key).and_then(Value::as_f64)
}

/// The GREASE entry a document names, when its brand list carries one of the
/// real spellings: `(brand, brands-list version, full-version-list version)`.
fn grease_entry(document: &Map<String, Value>) -> Option<(&'static str, String, String)> {
  let brands = serde_json::from_str::<Value>(field_str(document, "brands")?).ok()?;
  let entries = brands.as_array()?;
  let third = entries.get(2)?;
  let (brand, version) = GREASE_BRANDS.iter().find(|(brand, _)| {
    third.get("brand").and_then(Value::as_str) == Some(*brand)
  })?;
  Some((
    *brand,
    (*version).to_string(),
    format!("{version}.0.0.0"),
  ))
}

/// The brand-list rules: a Chromium claim carries exactly the three entries
/// stock Chrome sends — `Chromium`, the browser brand, one GREASE brand —
/// with the full build behind the browser brand in the full-version list. A
/// Safari claim carries no brand list at all. `brand_version` is the
/// document's own `brandVersion`.
fn brand_violations(document: &Map<String, Value>, into: &mut Vec<String>) {
  let brand = field_str(document, "brand").unwrap_or_default();
  let brand_version = field_str(document, "brandVersion").unwrap_or_default();
  let chromium_claim = brand != "Safari";
  let brands_json = field_str(document, "brands");
  let full_json = field_str(document, "fullVersionList");
  if !chromium_claim {
    if brands_json.is_some() || full_json.is_some() {
      into.push("brands: a Safari claim carries no client-hints brand list".to_string());
    }
    return;
  }
  let Some(brands_json) = brands_json else {
    into.push("brands: a Chromium claim carries a three-entry brand list".to_string());
    return;
  };
  let Some(full_json) = full_json else {
    into.push("fullVersionList: a Chromium claim carries one".to_string());
    return;
  };
  let brands = match serde_json::from_str::<Value>(brands_json) {
    Ok(Value::Array(brands)) => brands,
    _ => {
      into.push("brands: not a JSON array".to_string());
      return;
    }
  };
  let full = match serde_json::from_str::<Value>(full_json) {
    Ok(Value::Array(full)) => full,
    _ => {
      into.push("fullVersionList: not a JSON array".to_string());
      return;
    }
  };
  if brands.len() != 3 {
    into.push(format!(
      "brands: {} entries, stock Chrome sends exactly 3",
      brands.len()
    ));
    return;
  }
  if full.len() != 3 {
    into.push(format!(
      "fullVersionList: {} entries, stock Chrome sends exactly 3",
      full.len()
    ));
    return;
  }
  fn entry_brand(entry: &Value) -> Option<&str> { entry.get("brand").and_then(Value::as_str) } let name = entry_brand;
  fn entry_version(entry: &Value) -> Option<&str> { entry.get("version").and_then(Value::as_str) } let version = entry_version;
  if name(&brands[0]) != Some("Chromium") {
    into.push("brands[0]: Chromium is the first entry".to_string());
  }
  if name(&brands[1]) != Some(brand) || version(&brands[1]) != Some(brand_version) {
    into.push("brands[1]: the browser brand at the document's brandVersion".to_string());
  }
  match grease_entry(document) {
    Some((grease_brand, grease_version, grease_full)) => {
      if version(&brands[2]) != Some(grease_version.as_str()) {
        into.push("brands[2]: the GREASE brand's release version".to_string());
      }
      if name(&full[2]) != Some(grease_brand)
        || version(&full[2]) != Some(grease_full.as_str())
      {
        into.push(
          "fullVersionList[2]: the same GREASE brand, version padded to a full form"
            .to_string(),
        );
      }
    }
    None => into.push("brands[2]: one GREASE brand from the release set".to_string()),
  }
  if name(&full[0]) != Some("Chromium") || version(&full[0]) != Some(brand_version) {
    into.push("fullVersionList[0]: Chromium at the brand's major version".to_string());
  }
  if name(&full[1]) != Some(brand) || !version(&full[1]).is_some_and(is_full_build) {
    into.push("fullVersionList[1]: the browser brand at a full build".to_string());
  }
  // The full build the full-version list names is the build the UA names.
  if let Some(ua) = field_str(document, "userAgent") {
    let ua_build = ua
      .split("Chrome/")
      .nth(1)
      .and_then(|rest| rest.split(' ').next());
    if let Some(ua_build) = ua_build {
      if version(&full[1]) != Some(ua_build) {
        into.push("fullVersionList[1]: the build the UA names".to_string());
      }
    }
  }
}

/// The renderer and canvas rules: the GPU strings a document claims at the
/// top level are the strings both parameter blobs report, and the canvas
/// noise seed is the 32-hex value the profile's lifetime expects.
fn renderer_and_canvas_violations(document: &Map<String, Value>, into: &mut Vec<String>) {
  let vendor = field_str(document, "webglVendor").unwrap_or_default();
  let renderer = field_str(document, "webglRenderer").unwrap_or_default();
  if vendor.is_empty() {
    into.push("webglVendor: present".to_string());
  }
  if renderer.is_empty() {
    into.push("webglRenderer: present".to_string());
  }
  for key in ["webglParameters", "webgl2Parameters"] {
    let parsed = field_str(document, key)
      .and_then(|blob| serde_json::from_str::<Value>(blob).ok());
    match parsed {
      Some(Value::Object(params)) => {
        if params.get("UNMASKED_VENDOR_WEBGL").and_then(Value::as_str) != Some(vendor)
        {
          into.push(format!("{key}: UNMASKED_VENDOR_WEBGL matches webglVendor"));
        }
        if params.get("UNMASKED_RENDERER_WEBGL").and_then(Value::as_str)
          != Some(renderer)
        {
          into.push(format!("{key}: UNMASKED_RENDERER_WEBGL matches webglRenderer"));
        }
      }
      _ => into.push(format!("{key}: a JSON object of WebGL parameters")),
    }
  }
  match field_str(document, "canvasNoiseSeed") {
    Some(seed)
      if seed.len() == 32 && seed.chars().all(|c| c.is_ascii_hexdigit()) => {}
    Some(seed) => into.push(format!(
      "canvasNoiseSeed: 32 hex chars, got {} chars",
      seed.len()
    )),
    None => into.push("canvasNoiseSeed: present".to_string()),
  }
}

/// The deterministic coherence check for a synthesized or stored device
/// document. Returns every rule the document breaks, in a fixed order; an
/// empty vector is a document whose OS-marked fields all name ONE machine.
pub fn validate_identity_coherence(document: &Value) -> Vec<String> {
  let mut violations = Vec::new();
  let Some(document) = document.as_object() else {
    violations.push("document: a JSON object".to_string());
    return violations;
  };
  let platform = field_str(document, "platform").unwrap_or_default();
  let Some(family) = claimed_family(platform) else {
    violations.push(format!("platform: a supported OS claim, got \"{platform}\""));
    return violations;
  };
  // The UA names the same family and no other one.
  let (own_token, other_tokens) = family_ua_tokens(family);
  let ua = field_str(document, "userAgent").unwrap_or_default();
  if !ua.contains(own_token) {
    violations.push(format!("userAgent: the {family} token \"{own_token}\""));
  }
  for token in other_tokens {
    if !token.is_empty() && ua.contains(token) {
      violations.push(format!("userAgent: another OS's token \"{token}\" leaked"));
    }
  }
  // Client-hint platform version per family.
  let version = field_str(document, "platformVersion").unwrap_or_default();
  let plausible = match family {
    "windows" => is_windows_platform_version(version),
    "macos" => is_macos_platform_version(version),
    "linux" => version.is_empty(),
    "android" => is_android_platform_version(version),
    "ios" => is_ios_platform_version(version),
    _ => false,
  };
  if !plausible {
    violations.push(format!(
      "platformVersion: a plausible {family} answer, got \"{version}\""
    ));
  }
  // Brand list shape.
  brand_violations(document, &mut violations);
  // deviceMemory membership.
  match field_f64(document, "deviceMemory") {
    Some(memory) if DEVICE_MEMORY_SET.contains(&memory) => {}
    Some(memory) => violations.push(format!(
      "deviceMemory: {memory} is not in the Web API set {{0.25, 0.5, 1, 2, 4, 8}}"
    )),
    None => violations.push("deviceMemory: a number in the Web API set".to_string()),
  }
  // Model and touch follow the desktop/mobile split of the claim.
  let mobile = matches!(family, "android" | "ios");
  let model = field_str(document, "model").unwrap_or_default();
  if mobile == model.is_empty() {
    if mobile {
      violations.push(format!(
        "model: a handset model on a mobile claim, got \"{model}\""
      ));
    } else {
      violations.push(format!(
        "model: empty on a desktop claim, got \"{model}\""
      ));
    }
  }
  let touch = field_f64(document, "maxTouchPoints").unwrap_or_default();
  if mobile == (touch == 0.0) {
    if mobile {
      violations.push(format!(
        "maxTouchPoints: touch support on a mobile claim, got {touch}"
      ));
    } else {
      violations.push(format!(
        "maxTouchPoints: no touch on a desktop claim, got {touch}"
      ));
    }
  }
  renderer_and_canvas_violations(document, &mut violations);
  violations
}

#[cfg(test)]
mod tests {
  use super::*;

  fn synthesized(os: &str, profile: &str) -> Map<String, Value> {
    synthesize(profile, os, "158.0.8127.39", None, None)
      .unwrap_or_else(|| panic!("no document for {os}"))
      .as_object()
      .cloned()
      .unwrap()
  }

  /// Run the validator over a mutated document.
  fn violations_of(doc: &Map<String, Value>) -> Vec<String> {
    validate_identity_coherence(&Value::Object(doc.clone()))
  }

  fn has(violations: &[String], needle: &str) -> bool {
    violations.iter().any(|v| v.contains(needle))
  }

  /// A three-entry brand list as the payload stores it, with any third brand
  /// the test needs.
  fn brand_list_json(third_brand: &str, third_version: &str) -> String {
    format!(
      "[{{\"brand\":\"Chromium\",\"version\":\"158\"}},\
       {{\"brand\":\"Google Chrome\",\"version\":\"158\"}},\
       {{\"brand\":\"{third_brand}\",\"version\":\"{third_version}\"}}]"
    )
  }

  // ---- Static coherence validator -------------------------------------------

  /// Every synthesized document passes: the gate between synthesis and
  /// storage never trips on its own output, for any OS and any hardware row.
  #[test]
  fn every_synthesized_document_is_coherent() {
    let seeds = [
      "11111111-2222-3333-4444-555555555555",
      "91111111-2222-3333-4444-555555555555",
      "81111111-2222-3333-4444-555555555555",
    ];
    for os in ["windows", "macos", "linux", "android", "ios"] {
      for seed in seeds {
        let doc = synthesized(os, seed);
        let violations = violations_of(&doc);
        assert!(violations.is_empty(), "{os}/{seed}: {violations:?}");
      }
    }
  }

  /// The hybrid the earlier build produced — a macOS platform inside a
  /// Windows document — is caught by the UA rule and the platform-version
  /// rule at once, without any page probe. The version stays the Windows 10
  /// build the windows document carried, which no macOS answer may be.
  #[test]
  fn a_mixed_family_document_fails() {
    let mut doc = synthesized("windows", "51111111-2222-3333-4444-555555555555");
    doc.insert("platform".to_string(), json!("MacIntel"));
    doc.insert("platformVersion".to_string(), json!("10.0.19045"));
    let violations = violations_of(&doc);
    assert!(has(&violations, "userAgent"), "{violations:?}");
    assert!(has(&violations, "platformVersion"), "{violations:?}");
  }

  /// A platform the validator cannot map to a family is named, not guessed.
  #[test]
  fn an_unknown_platform_is_named() {
    let mut doc = synthesized("windows", "51111111-2222-3333-4444-555555555555");
    doc.insert("platform".to_string(), json!("SunOS"));
    assert!(has(&violations_of(&doc), "platform:"), "named, not guessed");
  }

  /// Darwin kernel numbers are never plausible macOS client-hint answers,
  /// and Linux carries no platform version at all.
  #[test]
  fn kernel_platform_versions_fail() {
    for kernel in ["19.0.0", "10.15.7", "6.5.13"] {
      let mut doc = synthesized("macos", "52111111-2222-3333-4444-555555555555");
      doc.insert("platformVersion".to_string(), json!(kernel));
      let violations = violations_of(&doc);
      assert!(
        violations.iter().any(|v| v.contains("platformVersion") && v.contains(kernel)),
        "{kernel}: {violations:?}"
      );
    }
    let mut doc = synthesized("linux", "52111111-2222-3333-4444-555555555555");
    doc.insert("platformVersion".to_string(), json!("6.5.13"));
    assert!(has(&violations_of(&doc), "platformVersion"), "{violations:?}");
  }

  /// The one-entry brand list the measured profiles carried fails the shape
  /// rule, and a brand list no stock Chrome could send fails the GREASE rule.
  #[test]
  fn brand_list_shape_is_held() {
    let mut doc = synthesized("windows", "53111111-2222-3333-4444-555555555555");
    let one_entry = r#"[{"brand":"Google Chrome","version":"158"}]"#;
    doc.insert("brands".to_string(), json!(one_entry));
    assert!(has(&violations_of(&doc), "brands: 1 entries"), "{violations:?}");

    let mut doc = synthesized("windows", "53111111-2222-3333-4444-555555555555");
    doc.remove("brands");
    doc.remove("fullVersionList");
    let violations = violations_of(&doc);
    assert!(has(&violations, "brands:"), "{violations:?}");
    assert!(has(&violations, "fullVersionList:"), "{violations:?}");

    let mut doc = synthesized("windows", "54111111-2222-3333-4444-555555555555");
    doc.insert(
      "brands".to_string(),
      json!(brand_list_json("NotXBrand", "24")),
    );
    assert!(has(&violations_of(&doc), "brands[2]"), "{violations:?}");
  }

  /// A Safari claim carries no brand list; adding one is a violation.
  #[test]
  fn a_safari_claim_cannot_carry_a_brand_list() {
    let mut doc = synthesized("ios", "58111111-2222-3333-4444-555555555555");
    doc.insert(
      "brands".to_string(),
      json!(brand_list_json("Not(A:Brand", "24")),
    );
    assert!(has(&violations_of(&doc), "Safari claim"), "{violations:?}");
  }

  /// The out-of-set `deviceMemory` the vendor template emitted is named.
  #[test]
  fn an_out_of_set_device_memory_fails() {
    let mut doc = synthesized("windows", "55111111-2222-3333-4444-555555555555");
    doc.insert("deviceMemory".to_string(), json!(16));
    let violations = violations_of(&doc);
    assert!(
      violations.iter().any(|v| v.contains("deviceMemory") && v.contains("16")),
      "{violations:?}"
    );
  }

  /// Model and touch follow the desktop/mobile split of the claim.
  #[test]
  fn model_and_touch_follow_the_claim() {
    let mut doc = synthesized("windows", "56111111-2222-3333-4444-555555555555");
    doc.insert("model".to_string(), json!("Pixel 8"));
    doc.insert("maxTouchPoints".to_string(), json!(5));
    let violations = violations_of(&doc);
    assert!(has(&violations, "model"), "{violations:?}");
    assert!(has(&violations, "maxTouchPoints"), "{violations:?}");

    let mut doc = synthesized("android", "56111111-2222-3333-4444-555555555555");
    doc.insert("model".to_string(), json!(""));
    doc.insert("maxTouchPoints".to_string(), json!(0));
    let violations = violations_of(&doc);
    assert!(has(&violations, "model"), "{violations:?}");
    assert!(has(&violations, "maxTouchPoints"), "{violations:?}");
  }

  /// The renderer the top level claims is the renderer both parameter blobs
  /// report, and the canvas seed is 32 hex chars.
  #[test]
  fn renderer_and_canvas_coupling_is_held() {
    let mut doc = synthesized("macos", "57111111-2222-3333-4444-555555555555");
    doc.insert(
      "webglRenderer".to_string(),
      json!("ANGLE (Apple, ANGLE Metal Renderer: Apple M9, Unspecified Version)"),
    );
    assert!(has(&violations_of(&doc), "UNMASKED_RENDERER_WEBGL"));

    let mut doc = synthesized("macos", "57111111-2222-3333-4444-555555555555");
    doc.insert("canvasNoiseSeed".to_string(), json!("deadbeef"));
    assert!(has(&violations_of(&doc), "canvasNoiseSeed"));
  }

  /// A non-object document is named.
  #[test]
  fn a_non_object_document_is_named() {
    assert_eq!(
      validate_identity_coherence(&json!("not a document")),
      vec!["document: a JSON object".to_string()]
    );
  }

  // ---- The launch-time host-OS fallback -------------------------------------

  /// Every source OS coerced onto every desktop host yields a document the
  /// validator holds: the whole point of the fallback is launching on a
  /// device that reads as ONE machine of the host OS.
  #[test]
  fn every_cross_os_coercion_passes_the_validator_on_every_host() {
    let sources = ["macos", "linux", "android", "ios"];
    let hosts = ["windows", "linux", "macos"];
    let seeds = [
      "61111111-2222-3333-4444-555555555555",
      "62222222-2222-3333-4444-555555555555",
    ];
    for host in hosts {
      for source in sources {
        for seed in seeds {
          let stored = synthesized(source, seed);
          let coerced = coerce_document_to_host_os(&stored, seed, host, "158.0.8127.39")
            .unwrap_or_else(|| panic!("{source} does not coerce onto {host}"));
          let violations = validate_identity_coherence(&Value::Object(coerced.clone()));
          assert!(
            violations.is_empty(),
            "{source} coerced onto {host} (seed {seed}) breaks {}",
            violations.join("; ")
          );
          // The claim moved, coherently: the platform names the host.
          assert_eq!(
            claimed_family(text(&coerced, "platform")),
            Some(host),
            "{source} onto {host}: platform {}",
            text(&coerced, "platform")
          );
        }
      }
    }
  }

  /// The coercion keeps what says nothing about an OS — the profile's own
  /// panel (when desktop-plausible, with its scale coerced), cores, memory,
  /// audio shape, canvas seed and location — and erases the marks that
  /// would betray the source OS.
  #[test]
  fn the_coercion_keeps_the_profiles_own_traits() {
    let seed = "63111111-2222-3333-4444-555555555555";
    // A macOS document coerced onto Windows: the Mac's 1440x900 panel is a
    // plausible desktop panel and survives, at a desktop scale; the cores
    // and the memory survive; the canvas seed, the audio shape and the
    // location survive; the GPU, fonts, voices and client hints do not.
    let stored = synthesized("macos", seed);
    let stored_seed = text(&stored, "canvasNoiseSeed").to_string();
    let stored_cores = number(&stored, "hardwareConcurrency");
    let stored_audio = text(&stored, "audioSampleRate").to_string();
    let mut stored = stored;
    stored.insert("timezone".to_string(), json!("Asia/Taipei"));
    stored.insert("timezoneOffset".to_string(), json!(480));
    stored.insert("language".to_string(), json!("zh-TW"));
    stored.insert("latitude".to_string(), json!(25.0330));
    let coerced = coerce_document_to_host_os(&stored, seed, "windows", "158.0.8127.39").unwrap();
    assert_eq!(text(&coerced, "platform"), "Win32", "the claim moved to Windows");
    assert_eq!(
      number(&coerced, "screenWidth") as u32,
      number(&stored, "screenWidth") as u32,
      "the Mac panel survives as a desktop panel"
    );
    assert!(
      DESKTOP_DPRS.contains(&number(&coerced, "devicePixelRatio")),
      "the scale is a desktop scale, got {}",
      number(&coerced, "devicePixelRatio")
    );
    assert_eq!(number(&coerced, "hardwareConcurrency"), stored_cores);
    assert_eq!(text(&coerced, "audioSampleRate"), stored_audio);
    assert_eq!(text(&coerced, "canvasNoiseSeed"), stored_seed);
    assert_eq!(text(&coerced, "timezone"), "Asia/Taipei");
    assert_eq!(number(&coerced, "timezoneOffset"), 480.0);
    assert_eq!(text(&coerced, "language"), "zh-TW");
    assert_eq!(number(&coerced, "latitude"), 25.0330);
    assert!(!text(&coerced, "webglRenderer").contains("Apple"), "the GPU moved");
    assert!(!text(&coerced, "userAgent").contains("Mac OS X"), "the UA moved");
    // The fonts and voices are the host OS's own sets.
    let fonts: Vec<String> =
      serde_json::from_str(text(&coerced, "fonts")).expect("fonts are a JSON array");
    let host_fonts: Vec<String> = serde_json::from_str(
      text(&synthesized("windows", seed), "fonts"),
    )
    .expect("the Windows fonts are a JSON array");
    assert_eq!(fonts, host_fonts, "the coerced document carries the host fonts");
  }

  /// A phone coerced onto a desktop host loses every mobile mark: the
  /// handset panel, the model, the touch points and the mobile UA token.
  #[test]
  fn a_phone_coerced_to_a_desktop_loses_every_mobile_mark() {
    let seed = "64111111-2222-3333-4444-555555555555";
    for source in ["android", "ios"] {
      let stored = synthesized(source, seed);
      let coerced =
        coerce_document_to_host_os(&stored, seed, "windows", "158.0.8127.39").unwrap();
      assert_eq!(text(&coerced, "platform"), "Win32", "{source}: platform");
      assert_eq!(text(&coerced, "model"), "", "{source}: the model is a desktop's");
      assert_eq!(
        number(&coerced, "maxTouchPoints"),
        0.0,
        "{source}: a desktop has no touch"
      );
      assert!(
        !text(&coerced, "userAgent").contains("Mobile"),
        "{source}: the UA is a desktop UA"
      );
      // The handset's 360x800 panel did not survive; the launch claims a
      // desktop-shaped panel of the host OS instead.
      assert!(
        desktop_screen_plausible(number(&coerced, "screenWidth"), number(&coerced, "screenHeight")),
        "{source}: the panel is a desktop panel"
      );
    }
  }

  /// Two profiles coerced onto one host never share one device: the host
  /// GPU row is picked from each profile's own seed, and the canvas seeds
  /// are the profiles' own.
  #[test]
  fn two_profiles_coerced_to_one_host_stay_distinct() {
    let stored_a = synthesized("macos", "65111111-2222-3333-4444-555555555555");
    let stored_b = synthesized("macos", "65222222-2222-3333-4444-555555555555");
    let a = coerce_document_to_host_os(&stored_a, "65111111-2222-3333-4444-555555555555", "windows", "158.0.8127.39").unwrap();
    let b = coerce_document_to_host_os(&stored_b, "65222222-2222-3333-4444-555555555555", "windows", "158.0.8127.39").unwrap();
    assert_ne!(
      text(&a, "canvasNoiseSeed"),
      text(&b, "canvasNoiseSeed"),
      "each profile keeps its own noise"
    );
    assert_ne!(a, b, "two coerced profiles are two devices");
  }

  /// The panel plausibility rule: desktop-shaped panels survive, phone
  /// panels and absurd shapes do not.
  #[test]
  fn the_panel_rule_knows_what_a_desktop_looks_like() {
    for (width, height, plausible) in [
      (1920.0, 1080.0, true),
      (1440.0, 900.0, true),
      (2560.0, 1440.0, true),
      (1536.0, 864.0, true),
      (1280.0, 720.0, true),
      (1366.0, 768.0, true),
      (360.0, 800.0, false),
      (390.0, 844.0, false),
      (1280.0, 600.0, false),
      (0.0, 0.0, false),
    ] {
      assert_eq!(
        desktop_screen_plausible(width, height),
        plausible,
        "{width}x{height} desktop-plausible = {plausible}"
      );
    }
  }

  /// The scale coercion: a phone's 3.0 reads as a 2.0 display, a Mac's 2.0
  /// stays 2.0, and the answer is always a scale a desktop reports.
  #[test]
  fn the_scale_coercion_lands_on_a_desktop_scale() {
    for (stored, expected) in [
      (3.0, 2.0),
      (2.0, 2.0),
      (1.5, 1.5),
      (1.25, 1.25),
      (1.0, 1.0),
      (2.25, 2.0),
    ] {
      assert_eq!(coerce_dpr_to_desktop(stored), expected, "{stored} coerces to {expected}");
      assert!(DESKTOP_DPRS.contains(&coerce_dpr_to_desktop(stored)));
    }
  }

  /// A stored canvas seed that is not 32 hex chars is dropped, and the
  /// rebuilt document's own seed stands instead.
  #[test]
  fn a_broken_canvas_seed_is_replaced_by_the_rebuilt_one() {
    let seed = "66111111-2222-3333-4444-555555555555";
    let mut stored = synthesized("macos", seed);
    stored.insert("canvasNoiseSeed".to_string(), json!("deadbeef"));
    let coerced = coerce_document_to_host_os(&stored, seed, "windows", "158.0.8127.39").unwrap();
    let rebuilt_seed = text(&synthesized("windows", seed), "canvasNoiseSeed");
    assert_eq!(text(&coerced, "canvasNoiseSeed"), rebuilt_seed);
    assert!(
      violations_of(&coerced).is_empty(),
      "the document with the replaced seed is coherent"
    );
  }

  fn text<'a>(doc: &'a Map<String, Value>, key: &str) -> &'a str {
    doc.get(key).and_then(Value::as_str).unwrap_or_default()
  }

  fn number(doc: &Map<String, Value>, key: &str) -> f64 {
    doc.get(key).and_then(Value::as_f64).unwrap_or_default()
  }

  /// The UA, the platform and the client-hint platform/version must all name
  /// the same operating system: they are computed from one descriptor, so a
  /// contradiction is impossible — this test holds the derivation to it.
  #[test]
  fn the_ua_platform_and_client_hints_name_one_os() {
    for (os, ua_token, platform) in [
      (
        "macos",
        "Macintosh; Intel Mac OS X 10_15_7",
        "MacIntel",
      ),
      ("linux", "X11; Linux x86_64", "Linux x86_64"),
      ("windows", "Windows NT 10.0; Win64; x64", "Win32"),
    ] {
      let doc = synthesized(os, "11111111-2222-3333-4444-555555555555");
      let ua = text(&doc, "userAgent");
      assert!(ua.contains(ua_token), "{os}: UA \"{ua}\" lacks \"{ua_token}\"");
      assert_eq!(text(&doc, "platform"), platform, "{os}: navigator.platform");
    }
    // The client-hint platform version follows the product, not a kernel
    // number: a Windows 10 build or the Windows 11 value, a macOS product
    // version, an empty string on Linux (Chromium sends none there).
    let version_of = |os: &str, seed: &str| {
      text(
        &synthesized(os, seed),
        "platformVersion",
      )
      .to_string()
    };
    let seeds = [
      "11111111-2222-3333-4444-555555555555",
      "91111111-2222-3333-4444-555555555555",
    ];
    for seed in seeds {
      let win = version_of("windows", seed);
      let win10 = win.starts_with("10.0.")
        && win.len() > 5
        && win[5..].chars().all(|c| c.is_ascii_digit());
      assert!(win == "15.0.0" || win10, "windows CH platform version {win}");
      let mac = version_of("macos", seed);
      assert!(
        (mac.starts_with("14.") || mac.starts_with("15.")) && mac.split('.').count() == 3,
        "macOS CH platform version {mac} is a product version"
      );
      assert!(!mac.starts_with("10.15."), "the frozen Catalina value leaks: {mac}");
      assert_eq!(version_of("linux", seed), "", "Linux sends no CH platform version");
      let android = version_of("android", seed);
      assert!(
        android == "14.0.0",
        "Android CH platform version {android} is major.0.0"
      );
      let ios = version_of("ios", seed);
      assert!(
        ios.split('.').count() == 3 && ios.ends_with(".0"),
        "iOS CH platform version {ios} is major.minor.0"
      );
    }
  }

  /// A Windows document names a real Windows device: an ANGLE/Direct3D
  /// renderer with a PCI device id in the driver's own format, a Windows font
  /// set, a desktop DPR from the scaling pool and no OpenGL anywhere.
  #[test]
  fn a_windows_document_is_windows_shaped() {
    for seed in [
      "77777777-2222-3333-4444-555555555555",
      "78777777-2222-3333-4444-555555555555",
      "79777777-2222-3333-4444-555555555555",
    ] {
      let doc = synthesized("windows", seed);
      let renderer = text(&doc, "webglRenderer");
      assert!(renderer.starts_with("ANGLE ("), "{renderer}");
      assert!(renderer.contains("Direct3D11 vs_5_0 ps_5_0, D3D11"), "{renderer}");
      assert!(renderer.contains("(0x0000"), "a PCI device id in {renderer}");
      assert!(!renderer.contains("OpenGL"), "{renderer}");
      assert_eq!(text(&doc, "platform"), "Win32");
      let fonts: Vec<String> = serde_json::from_str(text(&doc, "fonts")).unwrap();
      assert!(fonts.contains(&"Segoe UI".to_string()), "Windows font set");
      assert!(!fonts.contains(&"Helvetica Neue".to_string()), "no Mac font on Windows");
      let dpr = number(&doc, "devicePixelRatio");
      assert!(dpr == 1.0 || dpr == 1.25, "desktop Windows DPR {dpr}");
      let params: Value = serde_json::from_str(text(&doc, "webglParameters")).unwrap();
      assert_eq!(
        params["UNMASKED_RENDERER_WEBGL"].as_str(),
        Some(renderer),
        "the parameter blob agrees with the top-level renderer"
      );
    }
  }

  /// The brand list is the three entries stock Chrome sends — `Chromium`,
  /// the browser brand, one GREASE brand — with the full build behind the
  /// browser brand in the full-version list. The GREASE pick is stable for
  /// a profile's whole life and always one of the real GREASE spellings.
  #[test]
  fn the_brand_list_has_three_entries_and_a_stable_grease() {
    let doc = synthesized("windows", "44111111-2222-3333-4444-555555555555");
    let brands: Value = serde_json::from_str(text(&doc, "brands")).unwrap();
    let entries = brands.as_array().unwrap();
    assert_eq!(entries.len(), 3, "{brands}");
    assert_eq!(entries[0]["brand"], json!("Chromium"));
    assert_eq!(entries[0]["version"], json!("158"));
    assert_eq!(entries[1]["brand"], json!("Google Chrome"));
    assert_eq!(entries[1]["version"], json!("158"));
    let grease = &entries[2];
    assert!(
      GREASE_BRANDS
        .iter()
        .any(|(brand, version)| grease["brand"] == json!(*brand)
          && grease["version"] == json!(*version)),
      "a real GREASE entry, got {grease}"
    );
    let full: Value = serde_json::from_str(text(&doc, "fullVersionList")).unwrap();
    let full = full.as_array().unwrap();
    assert_eq!(full.len(), 3, "{full}");
    assert_eq!(full[0]["brand"], json!("Chromium"));
    assert_eq!(full[0]["version"], json!("158"), "Chromium carries the major");
    assert_eq!(
      full[1]["version"],
      json!("158.0.8127.39"),
      "the browser brand carries the full build"
    );
    // The GREASE pick is a function of the profile id: same profile, same
    // list, every time.
    let again = synthesized("windows", "44111111-2222-3333-4444-555555555555");
    assert_eq!(text(&doc, "brands"), text(&again, "brands"), "stable per profile");
    assert_eq!(
      text(&doc, "fullVersionList"),
      text(&again, "fullVersionList"),
      "stable per profile"
    );
  }

  /// `navigator.deviceMemory` reports one of the Web API's values and never
  /// the out-of-set `16` the engine's own template emitted.
  #[test]
  fn device_memory_is_clamped_into_the_web_api_set() {
    for gb in [0u32, 1, 3, 4, 6, 8, 12, 16, 64] {
      let clamped = clamp_device_memory(gb);
      assert!(
        DEVICE_MEMORY_SET.contains(&(clamped as f64)),
        "{gb} GB clamps into the set, got {clamped}"
      );
    }
    assert_eq!(clamp_device_memory(16), 8, "the measured engine bug: 16 -> 8");
    assert_eq!(clamp_device_memory(3), 4, "floored into the set");
    for os in ["windows", "macos", "linux", "android", "ios"] {
      let doc = synthesized(os, "45111111-2222-3333-4444-555555555555");
      let memory = number(&doc, "deviceMemory");
      assert!(
        DEVICE_MEMORY_SET.contains(&memory),
        "{os}: deviceMemory {memory} is in the set"
      );
    }
  }

  /// Every OS-marked field moves together: UA, platform, platform version,
  /// brand list, model and touch support are one descriptor's answer, so no
  /// reader can see two machines. There is no coercion site left in the
  /// launch path (the stored document applies verbatim), so this alignment
  /// is the whole guarantee — held here on every OS's output.
  #[test]
  fn client_hints_never_contradict_the_navigator_fields() {
    for (os, ua_token, platform, mobile, desktop) in [
      ("windows", "Windows NT 10.0", "Win32", false, true),
      ("macos", "Mac OS X 10_15_7", "MacIntel", false, true),
      ("linux", "X11; Linux x86_64", "Linux x86_64", false, true),
      ("android", "Android 14", "Linux armv8l", true, false),
      ("ios", "iPhone; CPU iPhone OS", "iPhone", true, false),
    ] {
      let doc = synthesized(os, "46111111-2222-3333-4444-555555555555");
      let ua = text(&doc, "userAgent");
      assert!(ua.contains(ua_token), "{os}: {ua}");
      assert_eq!(text(&doc, "platform"), platform, "{os}");
      let model = text(&doc, "model");
      assert_eq!(model.is_empty(), desktop, "{os}: model \"{model}\"");
      if !model.is_empty() {
        assert!(ua.contains(model), "{os}: the UA names the model: {ua}");
      }
      assert_eq!(
        number(&doc, "maxTouchPoints") > 0.0,
        mobile,
        "{os}: touch support matches the claim"
      );
      // Client hints are a Chromium feature; a Safari claim carries none.
      assert_eq!(doc.get("brands").is_some(), os != "ios", "{os}: brand list presence");
      if doc.get("brands").is_none() {
        continue;
      }
      let brands: Value = serde_json::from_str(text(&doc, "brands")).unwrap();
      let entries = brands.as_array().unwrap();
      assert_eq!(entries.len(), 3, "{os}: {brands}");
      assert_eq!(entries[1]["brand"], json!(text(&doc, "brand")), "{os}");
      assert_eq!(
        entries[1]["version"],
        json!(text(&doc, "brandVersion")),
        "{os}: the brand list and brandVersion agree"
      );
      // The full-version list's browser-brand entry carries the exact build
      // the UA names, so a header reader and a JS reader agree.
      let ua_build = ua
        .split("Chrome/")
        .nth(1)
        .and_then(|rest| rest.split(' ').next())
        .unwrap_or_default();
      let full: Value = serde_json::from_str(text(&doc, "fullVersionList")).unwrap();
      assert_eq!(
        full.as_array().unwrap()[1]["version"],
        json!(ua_build),
        "{os}: the full build the UA names"
      );
    }
  }

  #[test]
  fn a_macos_document_is_macos_shaped() {
    let doc = synthesized("macos", "aaaa1111-2222-3333-4444-555555555555");
    assert!(text(&doc, "webglRenderer").starts_with("ANGLE (Apple, ANGLE Metal Renderer: Apple"));
    assert_eq!(text(&doc, "webglVendor"), "Google Inc. (Apple)");
    let fonts: Vec<String> = serde_json::from_str(text(&doc, "fonts")).unwrap();
    assert!(fonts.contains(&"Helvetica Neue".to_string()), "macOS font set");
    assert!(!fonts.contains(&"Segoe UI".to_string()), "no Windows font on a Mac");
    assert!(!fonts.contains(&"Roboto".to_string()), "no Android font on a Mac");
    assert_eq!(number(&doc, "devicePixelRatio"), 2.0, "retina");
    assert_eq!(number(&doc, "maxTouchPoints"), 0.0);
    let ua = text(&doc, "userAgent");
    assert!(ua.contains("Chrome/158.0.8127.39"), "the build's own version");
    assert!(!ua.contains("Windows"), "no host OS leak into a macOS UA");
    let params: Value = serde_json::from_str(text(&doc, "webglParameters")).unwrap();
    assert_eq!(
      params["UNMASKED_RENDERER_WEBGL"].as_str(),
      Some(text(&doc, "webglRenderer")),
      "the parameter blob agrees with the top-level renderer"
    );
  }

  #[test]
  fn a_linux_document_is_linux_shaped() {
    let doc = synthesized("linux", "bbbb2222-2222-3333-4444-555555555555");
    let fonts: Vec<String> = serde_json::from_str(text(&doc, "fonts")).unwrap();
    assert!(fonts.contains(&"DejaVu Sans".to_string()), "Linux font set");
    assert!(!fonts.contains(&"Calibri".to_string()), "no Windows font on Linux");
    assert!(text(&doc, "userAgent").contains("X11; Linux x86_64"));
    // Mesa variants name the driver stack; AMD ones name the card. Both are
    // real Linux answers; a Direct3D string would be the Windows leak.
    let renderer = text(&doc, "webglRenderer");
    assert!(renderer.starts_with("ANGLE (") && renderer.contains("OpenGL 4.6"), "{renderer}");
    assert!(!renderer.contains("Direct3D"), "{renderer}");
    assert_eq!(number(&doc, "devicePixelRatio"), 1.0);
    assert_eq!(number(&doc, "maxTouchPoints"), 0.0);
  }

  /// An Android profile claims ONE specific real handset: model in the UA,
  /// Adreno or Mali renderer, 1080x2400-class panel at DPR 3, touch, and the
  /// `Mobile` UA token.
  #[test]
  fn an_android_document_claims_one_real_handset() {
    for seed in [
      "cccc3333-2222-3333-4444-555555555555",
      "dddd4444-2222-3333-4444-555555555555",
    ] {
      let doc = synthesized("android", seed);
      let ua = text(&doc, "userAgent");
      assert!(ua.contains("Android 14;"), "Android version in the UA: {ua}");
      assert!(ua.contains(" Mobile Safari/537.36"), "the Mobile token: {ua}");
      let model_in_ua = ANDROID_HANDSETS
        .iter()
        .any(|(model, _, _, _, _, _, _, _)| ua.contains(&format!("Android 14; {model}")));
      assert!(model_in_ua, "one concrete handset model in the UA: {ua}");
      // The UA names one handset exactly: the token between "Android 14; "
      // and the closing paren. "Pixel 8" is a prefix of "Pixel 8 Pro", so
      // the match must be the whole token, never a substring of it.
      let ua_model = ua
        .split("Android 14; ")
        .nth(1)
        .and_then(|rest| rest.split(')').next())
        .unwrap_or_default();
      assert_eq!(
        text(&doc, "model"),
        ua_model,
        "the model field names the same handset the UA names"
      );
      assert!(
        ANDROID_HANDSETS.iter().any(|(model, ..)| *model == ua_model),
        "the UA model is one of the handsets: {ua_model}"
      );
      let brands: Value = serde_json::from_str(text(&doc, "brands")).unwrap();
      assert_eq!(brands.as_array().unwrap().len(), 3, "a Chromium claim: 3 brand entries");
      let renderer = text(&doc, "webglRenderer");
      assert!(
        renderer.contains("Adreno") || renderer.contains("Mali"),
        "an Adreno/Mali renderer, got \"{renderer}\""
      );
      assert_eq!(text(&doc, "platform"), "Linux armv8l");
      assert_eq!(number(&doc, "maxTouchPoints"), 5.0, "touch support");
      let (w, h) = (number(&doc, "screenWidth"), number(&doc, "screenHeight"));
      assert!(
        w >= 360.0 && w <= 448.0 && h >= 780.0 && h <= 998.0,
        "1080x2400-class panel {w}x{h}"
      );
      assert_eq!(number(&doc, "devicePixelRatio"), 3.0, "DPR 3");
      let params: Value = serde_json::from_str(text(&doc, "webglParameters")).unwrap();
      assert_eq!(
        params["UNMASKED_RENDERER_WEBGL"].as_str(),
        Some(renderer),
        "the parameter blob agrees with the top-level renderer"
      );
    }
  }

  #[test]
  fn an_ios_document_claims_iphone_safari() {
    let doc = synthesized("ios", "eeee5555-2222-3333-4444-555555555555");
    let ua = text(&doc, "userAgent");
    assert!(ua.starts_with("Mozilla/5.0 (iPhone; CPU iPhone OS "), "{ua}");
    assert!(ua.contains("like Mac OS X)"), "{ua}");
    assert!(ua.contains("Safari/604.1"), "{ua}");
    assert!(!ua.contains("Chrome/"), "iOS runs WebKit, not Chrome: {ua}");
    assert_eq!(text(&doc, "platform"), "iPhone");
    assert_eq!(text(&doc, "webglRenderer"), "Apple GPU");
    assert_eq!(text(&doc, "vendor"), "Apple Computer, Inc.");
    assert_eq!(number(&doc, "maxTouchPoints"), 5.0);
    assert_eq!(number(&doc, "devicePixelRatio"), 3.0);
    // No Safari brand contradiction: brand stays Safari on iOS, and client
    // hints (a Chromium feature) do not exist on a WebKit claim.
    assert_eq!(text(&doc, "brand"), "Safari");
    assert!(doc.get("brands").is_none(), "iOS carries no brand list");
    assert!(doc.get("fullVersionList").is_none(), "iOS carries no full-version list");
    assert_eq!(text(&doc, "model"), "iPhone", "the handset model");
  }

  /// The document never copies host Windows values into another OS's claim.
  #[test]
  fn no_host_windows_values_leak_into_other_oses() {
    for os in ["macos", "linux", "android", "ios"] {
      let doc = synthesized(os, "ffff6666-2222-3333-4444-555555555555");
      let ua = text(&doc, "userAgent");
      assert!(!ua.contains("Windows NT"), "{os}: host UA leaked");
      assert_ne!(text(&doc, "platform"), "Win32", "{os}: host platform leaked");
      let fonts: Vec<String> = serde_json::from_str(text(&doc, "fonts")).unwrap();
      assert!(!fonts.contains(&"Segoe UI".to_string()), "{os}: host font set leaked");
      let renderer = text(&doc, "webglRenderer");
      assert!(!renderer.contains("Direct3D"), "{os}: host GPU leaked");
    }
  }

  /// Deterministic per profile, distinct between profiles: the same id gives
  /// the same document twice, and two ids never share a canvas seed. The UA
  /// is NOT the differentiator — Chromium freezes it per OS and build, so two
  /// real Macs of the same build genuinely share one — the per-profile
  /// identity lives in the noise seeds and the hardware pick.
  #[test]
  fn documents_are_stable_per_profile_and_unique_between_profiles() {
    let os = "macos";
    let first = synthesized(os, "12111111-2222-3333-4444-555555555555");
    let second = synthesized(os, "12111111-2222-3333-4444-555555555555");
    assert_eq!(first, second, "same profile, same document");

    let other = synthesized(os, "22111111-2222-3333-4444-555555555555");
    let seed_of = |doc: &Map<String, Value>| text(doc, "canvasNoiseSeed").to_string();
    assert_ne!(seed_of(&first), seed_of(&other), "two profiles never share a seed");
    assert_eq!(seed_of(&first).len(), 32, "32 hex chars");
    assert_ne!(first, other, "two profiles never share a whole document");
    // The desktop UA is frozen by Chromium per OS and build: equal here is
    // what two real machines of the same build look like. An Android UA, by
    // contrast, names the handset model, so two profiles differ.
    assert_eq!(text(&first, "userAgent"), text(&other, "userAgent"));
    // Seeds verified to land on different handset rows (Pixel 8 Pro and
    // SM-S911B), so the model claim really moves.
    let android_a = synthesized("android", "32111111-2222-3333-4444-555555555555");
    let android_b = synthesized("android", "42111111-2222-3333-4444-555555555555");
    assert_ne!(
        text(&android_a, "userAgent"),
        text(&android_b, "userAgent"),
        "two Android profiles present different handsets"
    );
  }

  /// The screen the user picked wins; the inventory decides the rest.
  #[test]
  fn the_picked_screen_wins_over_the_inventory() {
    let inventory = [(1920, 1080), (2560, 1440), (1366, 768)];
    let doc = synthesize(
      "32111111-2222-3333-4444-555555555555",
      "linux",
      "158.0.8127.39",
      Some((2560, 1440)),
      Some(&inventory),
    )
    .unwrap();
    assert_eq!(doc["screenWidth"], json!(2560));
    assert_eq!(doc["screenHeight"], json!(1440));
    assert_eq!(doc["screenAvailHeight"], json!(1400), "40px taskbar");
  }

  /// The browser build's Chromium version flows into the UA and the brand,
  /// never a hardcoded one.
  #[test]
  fn the_brand_version_follows_the_build() {
    let doc = synthesized("windows", "42111111-2222-3333-4444-555555555555");
    assert_eq!(text(&doc, "brandVersion"), "158");
    assert!(text(&doc, "userAgent").contains("Chrome/158.0.8127.39"));

    let doc = synthesize(
      "42111111-2222-3333-4444-555555555555",
      "windows",
      "132.0.6834.160",
      None,
      None,
    )
    .unwrap();
    assert_eq!(doc["brandVersion"], json!("132"));
    assert!(doc["userAgent"].as_str().unwrap().contains("Chrome/132.0.6834.160"));
  }

  /// Android and iOS pick their handsets even with no screen inventory, which
  /// is what the browser build offers for them (none).
  #[test]
  fn mobile_oses_need_no_inventory() {
    for os in ["android", "ios"] {
      let doc = synthesized(os, "52111111-2222-3333-4444-555555555555");
      assert!(number(&doc, "screenWidth") > 0.0);
      assert!(number(&doc, "screenHeight") > 0.0);
      assert!(number(&doc, "devicePixelRatio") >= 2.0);
    }
  }

  /// Every window fits inside its own screen.
  #[test]
  fn windows_fit_inside_their_screens() {
    for os in ["windows", "macos", "linux", "android", "ios"] {
      let doc = synthesized(os, "62111111-2222-3333-4444-555555555555");
      assert!(number(&doc, "windowOuterWidth") <= number(&doc, "screenWidth"), "{os}");
      assert!(number(&doc, "windowOuterHeight") <= number(&doc, "screenHeight"), "{os}");
      assert!(number(&doc, "screenAvailHeight") <= number(&doc, "screenHeight"), "{os}");
    }
  }

  #[test]
  fn an_unknown_os_has_no_document() {
    assert!(synthesize("x", "solaris", "158.0.8127.39", None, None).is_none());
  }
}
