// Surface probe — paste into the DevTools console of any profile window
// (Wayfern, a reference Chromium, or any other browser) and it prints one
// JSON object capturing the whole anti-detect-relevant surface:
//
//   - WebGL unmasked vendor/renderer + the parameters that carry them
//   - screen metrics (CSS pixels, DPR, colour depth, window frame)
//   - client hints: navigator.userAgentData.brands + getHighEntropyValues
//   - the 16 FingerprintJS-style Math probes (5 of them are where the
//     Wayfern engine's global perturbation shows)
//   - the FingerprintJS audio fingerprint (OfflineAudioContext sum)
//   - raw RGBA canvas data URLs for the two FingerprintJS canvases
//     (geometry 122x110, text 240x60), so a pixel diff can be run offline
//
// Compare the output across two profiles of one engine: values that are
// byte-identical while the profiles differ (Math, audio) are engine-global
// linkability; values that differ (renderer, screen, canvas) come from the
// profile document. See docs/evidence/build7/global-noise.json for the
// measured example.
//
// The script is read-only: it creates detached canvases and an offline audio
// context, sends nothing anywhere, and writes nothing to storage.

(async () => {
  "use strict";

  const round = (value) => Number(value.toPrecision(17));

  // --- 1. Math: the 16 FingerprintJS-style probes ---------------------------
  const M = Math;
  const mathProbes = {
    "Math.acos(asin(0.123))": round(M.acos(M.asin(0.123))),
    "Math.asin(0.123)": round(M.asin(0.123)),
    "Math.atan(tan(-1e30))": round(M.atan(M.tan(-1e30))),
    "Math.cos(1e3)": round(M.cos(1e3)),
    "Math.sin(1e3)": round(M.sin(1e3)),
    "Math.tan(-1e3)": round(M.tan(-1e3)),
    "Math.acosh(1e6)": round(M.acosh(1e6)),
    "Math.asinh(1)": round(M.asinh(1)),
    "Math.atanh(0.5)": round(M.atanh(0.5)),
    "Math.cosh(1)": round(M.cosh(1)),
    "Math.exp(1)": round(M.exp(1)),
    "Math.expm1(1)": round(M.expm1(1)),
    "Math.log1p(10)": round(M.log1p(10)),
    "powPI(-100)": round(M.pow(M.PI, -100)),
    "Math.sinh(1)": round(M.sinh(1)),
    "Math.tanh(1)": round(M.tanh(1)),
  };

  // --- 2. Audio: the FingerprintJS OfflineAudioContext sum ------------------
  async function audioFingerprint() {
    try {
      const context = new OfflineAudioContext(1, 44100, 44100);
      const oscillator = context.createOscillator();
      oscillator.type = "triangle";
      oscillator.frequency.value = 10000;
      const compressor = context.createDynamicsCompressor();
      compressor.threshold.value = -50;
      compressor.knee.value = 40;
      compressor.ratio.value = 12;
      compressor.attack.value = 0;
      compressor.release.value = 0.25;
      oscillator.connect(compressor);
      compressor.connect(context.destination);
      oscillator.start(0);
      const buffer = await context.startRendering();
      const data = buffer.getChannelData(0);
      let sum = 0;
      for (let i = 4500; i < 5000; i++) {
        sum += Math.abs(data[i]);
      }
      return round(sum);
    } catch (error) {
      return `unavailable: ${error}`;
    }
  }

  // --- 3. Canvas: the two FingerprintJS draws, as raw RGBA PNGs -------------
  function canvasGeometryDataUrl() {
    const canvas = document.createElement("canvas");
    canvas.width = 122;
    canvas.height = 110;
    const ctx = canvas.getContext("2d");
    ctx.globalAlpha = 0.867;
    // The canonical FingerprintJS fill colours; nothing colour-perturbed.
    ctx.fillStyle = "#f60";
    ctx.beginPath();
    ctx.arc(61, 55, 40, 0, Math.PI * 2, true);
    ctx.fill();
    ctx.fillStyle = "rgb(255,34,255)";
    ctx.beginPath();
    ctx.arc(48, 50, 30, 0, Math.PI * 2, true);
    ctx.fill();
    ctx.fillStyle = "rgb(106,255,0)";
    ctx.beginPath();
    ctx.arc(74, 60, 30, 0, Math.PI * 2, true);
    ctx.fill();
    return canvas.toDataURL("image/png");
  }

  function canvasTextDataUrl() {
    const canvas = document.createElement("canvas");
    canvas.width = 240;
    canvas.height = 60;
    const ctx = canvas.getContext("2d");
    ctx.textBaseline = "alphabetic";
    ctx.fillStyle = "#f60";
    ctx.fillRect(100, 1, 62, 20);
    ctx.fillStyle = "#069";
    ctx.font = "11pt 'Times New Roman'";
    ctx.fillText("Cwm fjordbank glyphs vext quiz, \u{1F603}", 2, 15);
    ctx.fillStyle = "rgba(102,204,0,0.7)";
    ctx.font = "18pt 'Arial'";
    ctx.fillText("Cwm fjordbank glyphs vext quiz, \u{1F603}", 4, 45);
    return canvas.toDataURL("image/png");
  }

  // --- 4. WebGL: the strings and the parameter blobs ------------------------
  function webglReport() {
    const canvas = document.createElement("canvas");
    const gl =
      canvas.getContext("webgl") || canvas.getContext("experimental-webgl");
    if (!gl) {
      return { available: false };
    }
    const report = { available: true };
    // The debug-renderer extension is the only legal route to the unmasked
    // strings; both parameters are read defensively.
    const ext = gl.getExtension("WEBGL_debug_renderer_info");
    report.unmaskedVendor = ext
      ? gl.getParameter(ext.UNMASKED_VENDOR_WEBGL)
      : null;
    report.unmaskedRenderer = ext
      ? gl.getParameter(ext.UNMASKED_RENDERER_WEBGL)
      : null;
    report.vendor = gl.getParameter(gl.VENDOR);
    report.renderer = gl.getParameter(gl.RENDERER);
    report.version = gl.getParameter(gl.VERSION);
    report.shadingLanguageVersion = gl.getParameter(gl.SHADING_LANGUAGE_VERSION);
    report.maxTextureSize = gl.getParameter(gl.MAX_TEXTURE_SIZE);
    report.maxVertexUniformVectors = gl.getParameter(
      gl.MAX_VERTEX_UNIFORM_VECTORS,
    );
    report.maxViewportDims = Array.from(gl.getParameter(gl.MAX_VIEWPORT_DIMS));
    return report;
  }

  // --- 5. Screen and window metrics -----------------------------------------
  function screenReport() {
    return {
      screenResolution: [screen.width, screen.height],
      screenAvail: [screen.availWidth, screen.availHeight],
      screenFrame: [
        screen.availLeft,
        screen.availTop,
        screen.width - screen.availWidth,
        screen.height - screen.availHeight,
      ],
      devicePixelRatio: window.devicePixelRatio,
      colorDepth: screen.colorDepth,
      pixelDepth: screen.pixelDepth,
      windowOuter: [window.outerWidth, window.outerHeight],
      windowInner: [window.innerWidth, window.innerHeight],
      colorGamut:
        matchMedia("(dynamic-range: high)").matches
          ? "hdr"
          : matchMedia("(color-gamut: p3)").matches
            ? "p3"
            : "srgb",
      hardwareConcurrency: navigator.hardwareConcurrency,
      deviceMemory: navigator.deviceMemory,
      maxTouchPoints: navigator.maxTouchPoints,
    };
  }

  // --- 6. Client hints -------------------------------------------------------
  async function clientHintsReport() {
    const report = {
      userAgent: navigator.userAgent,
      platform: navigator.platform,
      vendor: navigator.vendor,
      productSub: navigator.productSub,
      pdfViewerEnabled: navigator.pdfViewerEnabled,
    };
    const uad = navigator.userAgentData;
    if (!uad) {
      report.userAgentData = "unavailable (no userAgentData)";
      return report;
    }
    report.brands = uad.brands;
    try {
      report.highEntropy = await uad.getHighEntropyValues([
        "architecture",
        "bitness",
        "brands",
        "fullVersionList",
        "mobile",
        "model",
        "platform",
        "platformVersion",
        "uaFullVersion",
        "wow64",
      ]);
    } catch (error) {
      report.highEntropy = `unavailable: ${error}`;
    }
    return report;
  }

  // --- 7. Fonts and voices (the platform sets) -------------------------------
  function voicesReport() {
    try {
      return speechSynthesis.getVoices().map((voice) => voice.name);
    } catch (error) {
      return `unavailable: ${error}`;
    }
  }

  const [
    audio,
    geometry,
    text,
    hints,
  ] = await Promise.all([
    audioFingerprint(),
    Promise.resolve(canvasGeometryDataUrl()),
    Promise.resolve(canvasTextDataUrl()),
    clientHintsReport(),
  ]);

  const report = {
    capturedAt: new Date().toISOString(),
    clientHints: hints,
    screen: screenReport(),
    webgl: webglReport(),
    math: mathProbes,
    audioFingerprint: audio,
    voices: voicesReport(),
    canvas: {
      geometry122x110: geometry,
      text240x60: text,
      "$comment":
        "Raw RGBA PNG data URLs. Diff them offline (decode, compare per channel); 0 differing pixels in the non-transparent shape mask means the same drawing, and any difference lives in anti-aliasing coverage.",
    },
  };

  const printed = JSON.stringify(report, null, 2);
  console.log(printed);
  try {
    // Best effort only: a console copy handle, never a network send.
    window.__surfaceProbeReport = printed;
    console.info(
      "Full report also stored on window.__surfaceProbeReport — copy it from there.",
    );
  } catch {
    /* console-only environment */
  }
})();
