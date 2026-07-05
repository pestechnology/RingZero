// anti_evasion.js — OBSERVE the tells a sample uses to fingerprint the sandbox, and (only on request) SPOOF
// them so a detect-then-exit sample keeps running and actually detonates.
//
// Two jobs, deliberately split so the SAFE half is always on and the RISKY half is opt-in:
//   1) OBSERVE (always-on): intercept the high-signal emulator / root / debugger probes and REPORT each one
//      as a recon event (category=recon, attack_hint T1633). Observing returns the REAL value, so it never
//      changes what the app sees and can't perturb behaviour — the normalizer treats any recon event as
//      emulator_detection_fired -> "possible_sandbox_evasion".
//   2) SPOOF (gated, DEFAULT OFF): return a "real device" answer for those probes so the sample runs on.
//      Every spoof is behind a CONFIG flag the ENGINE enables per-sample via a `hook_config` message (see
//      analyzer._negotiate_hook_config). Until then nothing is spoofed — so a cooperative banking/DRM app
//      (and packed samples like the ICICI trojan) are never tripped into dormancy by an unrequested Build.*
//      rewrite, and the proven net_urls C2 capture keeps working. That regression is exactly why this hook
//      was pulled from the default set; gating the spoofs makes it safe to load every run.
//
// HONESTY: emulator/root/debugger detection is an EVASION INDICATOR (T1633), not automatic malice —
// banking/anti-cheat apps legitimately harden. We RECORD each probe as suspicion and, when the engine asks,
// spoof to raise coverage; every applied bypass is logged as an auditable stimulus step. The deterministic
// scorer, never this hook, decides what any of it means.

'use strict';

// ── runtime bypass config: EVERY spoof defaults OFF (the observers below run regardless) ────────────────
// The engine flips these on per-sample via recv('hook_config'); keys match KNOWN_BYPASSES in analyzer.py.
var CONFIG = {
  emulator_props: false,   // spoof SystemProperties / Build / qemu-file / operator emulator tells
  root: false,             // hide su / Magisk root indicators
  debugger: false,         // Debug.isDebuggerConnected -> false
  cert_unpinning: false    // neutralise TLS pinning (OkHttp / Conscrypt) so passive capture sees plaintext
};

// emulator-fingerprint props we SPOOF (return a real-device value) once emulator_props is enabled.
var SPOOF_PROPS = {
  'ro.kernel.qemu': '0', 'ro.boot.qemu': '0', 'ro.hardware': 'qcom',
  'ro.product.model': 'Pixel 5', 'ro.product.manufacturer': 'Google', 'ro.product.brand': 'google',
  'ro.build.fingerprint': 'google/redfin/redfin:11/RD1A.201105.003/1:user/release-keys',
  'ro.bootloader': 'unknown', 'ro.serialno': 'PADDHA0001'
};
// High-signal, emulator-ONLY prop keys — reading one IS an anti-analysis probe, so we always report it.
// (ro.product.* above are read by the framework/benign apps too, so we spoof but never REPORT those, to
//  avoid falsely flagging a cooperative app as evasive.)
var PROBE_PROP_KEYS = ['ro.kernel.qemu', 'ro.boot.qemu', 'ro.kernel.qemu.gles',
                       'ro.kernel.android.qemud', 'qemu.hw.mainkeys', 'qemu.sf.fake_camera'];
// device files whose mere existence screams "emulator" (gated by emulator_props) / "rooted" (gated by root).
var QEMU_PATHS = ['/dev/qemu_pipe', '/dev/socket/qemud', '/system/lib/libc_malloc_debug_qemu.so',
                  '/sys/qemu_trace', '/system/bin/qemu-props', '/dev/goldfish_pipe'];
var ROOT_PATHS = ['/system/bin/su', '/system/xbin/su', '/sbin/su', '/su/bin/su', '/data/local/tmp/su',
                  '/system/app/Superuser.apk', '/system/xbin/daemonsu', '/system/bin/magisk',
                  '/sbin/magisk', '/data/adb/magisk', '/data/adb/modules'];

function inList(list, v) { return list.indexOf(v) !== -1; }

// A sample PROBE we observed (always safe to report — the return value is unchanged unless a spoof fired).
// `spoofedTo` is passed only when a spoof actually replaced the answer; otherwise it stays undefined.
function reportProbe(api, key, spoofedTo) {
  send({
    hook: 'anti_evasion', category: 'recon', api: api,
    summary: 'sandbox probe: ' + key + (spoofedTo !== undefined ? ' (spoofed -> ' + spoofedTo + ')' : ''),
    args: { key: key, spoofed_to: spoofedTo === undefined ? null : spoofedTo, action: 'probe_detected' },
    attack_hint: ['T1633']
  });
}

// An OUR-side bypass we APPLIED — a stimulus WE performed, NOT the sample's behaviour. category=stimulus so
// it is auditable in the timeline without falsely counting as the sample fingerprinting the sandbox (a recon
// event would flip emulator_detection_fired; a bypass we applied must not).
function reportBypass(api, detail) {
  send({
    hook: 'anti_evasion', source: 'stimulus', category: 'stimulus', api: api,
    summary: 'bypass applied: ' + detail,
    args: { detail: detail, action: 'bypass_applied' }
  });
}

// ── negotiation: the engine posts the enabled-bypass set AFTER load (analyzer._negotiate_hook_config) ──
function applyConfig(msg) {
  try {
    var list = (msg && msg.bypasses) || [];
    var enabled = [];
    for (var i = 0; i < list.length; i++) {
      if (Object.prototype.hasOwnProperty.call(CONFIG, list[i])) {
        CONFIG[list[i]] = true;
        enabled.push(list[i]);
      }
    }
    if (inList(enabled, 'emulator_props')) { spoofBuildFields(); }   // Build.* are static — apply on enable
    reportBypass('bypass.configure', enabled.length ? enabled.join(', ') : '(none — observe only)');
  } catch (e) { /* a malformed config must never crash the hook */ }
}
if (typeof recv === 'function') {
  recv('hook_config', function onConfig(msg) {
    applyConfig(msg);
    recv('hook_config', onConfig);   // re-arm so a later re-negotiation still lands
  });
}

// ── observers (always-on) + gated spoofs ────────────────────────────────────────────────────────────────
function hookSystemProperties() {
  try {
    var SP = Java.use('android.os.SystemProperties');
    var get = SP.get.overload('java.lang.String');
    get.implementation = function (key) {
      var willSpoof = CONFIG.emulator_props && Object.prototype.hasOwnProperty.call(SPOOF_PROPS, key);
      if (inList(PROBE_PROP_KEYS, key)) {
        reportProbe('SystemProperties.get', key, willSpoof ? SPOOF_PROPS[key] : undefined);
      }
      return willSpoof ? SPOOF_PROPS[key] : get.call(this, key);   // .call(this, …) invokes the ORIGINAL
    };
  } catch (e) { /* SystemProperties absent on this API level */ }
}

// Build.* are STATIC fields (no method call to intercept) — overwrite them only when emulator_props is
// enabled, driven from applyConfig, never at load. Wrapped in Java.perform so it is safe from the recv thread.
function spoofBuildFields() {
  Java.perform(function () {
    try {
      var Build = Java.use('android.os.Build');
      Build.FINGERPRINT.value = SPOOF_PROPS['ro.build.fingerprint'];
      Build.MODEL.value = SPOOF_PROPS['ro.product.model'];
      Build.MANUFACTURER.value = SPOOF_PROPS['ro.product.manufacturer'];
      Build.BRAND.value = SPOOF_PROPS['ro.product.brand'];
      Build.PRODUCT.value = 'redfin';
      Build.DEVICE.value = 'redfin';
      Build.HARDWARE.value = 'qcom';
      reportBypass('Build.<static>', 'Build FINGERPRINT/MODEL/BRAND/MANUFACTURER -> Pixel 5 profile');
    } catch (e) { /* Build shape differs on this API level — skip */ }
  });
}

function hookFileExists() {
  try {
    var File = Java.use('java.io.File');
    var exists = File.exists;
    exists.implementation = function () {
      var path = this.getAbsolutePath();
      if (inList(QEMU_PATHS, path)) {
        reportProbe('File.exists', path, CONFIG.emulator_props ? false : undefined);
        if (CONFIG.emulator_props) { return false; }
      } else if (inList(ROOT_PATHS, path)) {
        reportProbe('File.exists', path, CONFIG.root ? false : undefined);
        if (CONFIG.root) { return false; }
      }
      return exists.call(this);   // original for every non-indicator path (and when the spoof is OFF)
    };
  } catch (e) { /* ignore */ }
}

function hookTelephonyDefaults() {
  try {
    var Tm = Java.use('android.telephony.TelephonyManager');
    // The emulator's default operator ('Android' / MCCMNC 310260) is a classic tell. Benign apps read the
    // operator name legitimately, so we do NOT report it as recon — we only spoof (and audit) when asked.
    var op = Tm.getNetworkOperatorName;
    op.implementation = function () {
      if (CONFIG.emulator_props) {
        reportBypass('TelephonyManager.getNetworkOperatorName', "operator -> 'Airtel'");
        return 'Airtel';
      }
      return op.call(this);
    };
  } catch (e) { /* ignore */ }
}

function hookDebugger() {
  try {
    var Debug = Java.use('android.os.Debug');
    var isDbg = Debug.isDebuggerConnected;
    isDbg.implementation = function () {
      reportProbe('Debug.isDebuggerConnected', 'debugger_check', CONFIG.debugger ? false : undefined);
      return CONFIG.debugger ? false : isDbg.call(this);
    };
  } catch (e) { /* ignore */ }
}

// ── cert unpinning (gated: cert_unpinning) ──────────────────────────────────────────────────────────────
// Droppers/banking apps pin TLS, which defeats PASSIVE capture (our native ssl_write pre-encryption hook
// still wins, but the net_urls / mitm / pcap side needs the pin gone). We neutralise the common Java pinners
// ONLY when the engine enables cert_unpinning, logging each neutralised check as an auditable bypass step.
// Install is always-on; with the flag OFF every hook passes straight through (zero change for a cooperative
// app). HONEST GAP: native pinning (BoringSSL below this layer) and DoH are not covered here.
function hookCertPinning() {
  // OkHttp CertificatePinner.check(host, peerCerts) — returning without throwing == pin accepted.
  try {
    var CP = Java.use('okhttp3.CertificatePinner');
    CP.check.overloads.forEach(function (ov) {
      ov.implementation = function () {
        if (CONFIG.cert_unpinning) {
          var host = arguments.length ? ('' + arguments[0]) : '(host)';
          reportBypass('okhttp3.CertificatePinner.check', 'OkHttp pin skipped for ' + host);
          return;
        }
        return ov.apply(this, arguments);
      };
    });
  } catch (e) { /* OkHttp not present */ }

  // Conscrypt TrustManagerImpl.checkTrustedRecursive(...) — return an empty chain instead of validating.
  try {
    var TM = Java.use('com.android.org.conscrypt.TrustManagerImpl');
    if (TM.checkTrustedRecursive) {
      TM.checkTrustedRecursive.overloads.forEach(function (ov) {
        ov.implementation = function () {
          if (CONFIG.cert_unpinning) {
            reportBypass('conscrypt.TrustManagerImpl.checkTrustedRecursive', 'system-CA chain check bypassed');
            return Java.use('java.util.ArrayList').$new();
          }
          return ov.apply(this, arguments);
        };
      });
    }
  } catch (e) { /* Conscrypt shape differs on this API level */ }
}

var _jt = 0;
function _hookWhenJavaReady() {   // spawn-gated: the VM may be down at LOAD — retry until it comes up
  if (typeof Java === 'undefined' || !Java.available) {
    if (++_jt > 600) { return; }  // ~30s cap: give up (native-only process)
    setTimeout(_hookWhenJavaReady, 50);
    return;
  }
  Java.perform(function () {
    hookSystemProperties();
    hookFileExists();
    hookTelephonyDefaults();
    hookDebugger();
    hookCertPinning();
    // Build.* spoofing is applied on demand from applyConfig (static fields), never at load.
  });
}
_hookWhenJavaReady();
