// dexload.js — recover the second-stage payload a packer/dropper materialises at RUNTIME.
//
// Packed droppers (e.g. the fake e-Challan sample: libnpdcc packer + a 4 MB encrypted asset behind an
// obfuscated path) ship the real code ENCRYPTED and only decrypt it into memory when they run. Static
// can LOCATE that blob but not read it. This hook watches the Java code-loading surface — DexClassLoader
// / InMemoryDexClassLoader / PathClassLoader / DexFile.loadDex — so the instant the unpacker hands a
// decrypted dex to the runtime, we capture WHERE it came from (a dropped file path, or an in-memory
// ByteBuffer), its size, and its dex magic. That is the authoritative "stage-2 recovered" event, mapped
// by normalizer.py (hook 'dexload' -> category code_load, T1407 Download/Load New Code at Runtime).
//
// HONEST COVERAGE GAPS (documented, not hidden): a packer that runs entirely in native code and never
// routes the decrypted dex through the Java ClassLoader (executes it via a private JNI path) will NOT
// surface here — that stage-2 is recovered by native-unpacking the packer lib (Ghidra/IDA) instead. We
// emit only what we observe and never infer "no second stage" from silence (that would be a degradation).

'use strict';

var MAGIC_BYTES = 16; // enough to confirm the dex magic ('dex\n035\0') without shipping the payload back

function magicOf(arr) {
  try {
    var out = [];
    for (var i = 0; i < Math.min(MAGIC_BYTES, arr.length); i++) {
      out.push(('0' + (arr[i] & 0xff).toString(16)).slice(-2));
    }
    return out.join('');
  } catch (e) { return ''; }
}

function report(api, source, size, magic, extra) {
  var s = { hook: 'dexload', category: 'code_load', api: api, pid: Process.id,
            summary: 'runtime code load via ' + api + ' <- ' + source +
                     (size ? ' (' + size + ' bytes' + (magic ? ', magic ' + magic.slice(0, 8) : '') + ')' : ''),
            args: { source: source, size: size || null, magic: magic || null },
            attack_hint: ['T1407'] };
  if (extra) { for (var k in extra) { s.args[k] = extra[k]; } }
  send(s);
}

// best-effort read of a java.nio.ByteBuffer's backing bytes (the decrypted in-memory dex)
function inspectByteBuffer(bb) {
  try {
    if (bb.hasArray && bb.hasArray()) {
      var arr = bb.array();
      return { size: arr.length, magic: magicOf(arr) };
    }
    return { size: (bb.remaining ? bb.remaining() : 0), magic: '' };
  } catch (e) { return { size: 0, magic: '' }; }
}

var _jt = 0;
function install() {
  if (typeof Java === 'undefined' || !Java.available) {
    if (++_jt > 600) {   // ~30s cap: genuinely no Java runtime (native-only process)
      send({ hook: 'dexload', category: 'crash', api: 'hook.error',
             summary: 'Java runtime unavailable after 30s — dexload hook not installed (coverage gap)' });
      return;
    }
    setTimeout(install, 50);   // spawn-gated: the VM isn't up yet — retry, don't give up
    return;
  }
  Java.perform(function () {
    // file/path-backed loaders — capture the dex/apk/jar path the unpacker just dropped to disk
    ['dalvik.system.DexClassLoader', 'dalvik.system.PathClassLoader',
     'dalvik.system.BaseDexClassLoader'].forEach(function (cn) {
      try {
        var C = Java.use(cn);
        C.$init.overloads.forEach(function (ov) {
          ov.implementation = function () {
            try {
              var src = arguments.length ? ('' + arguments[0]) : '(unknown)';
              report(cn.split('.').pop() + '.<init>', src, 0, '', { dex_path: src });
            } catch (e) { /* keep the app running even if reporting fails */ }
            return ov.apply(this, arguments);
          };
        });
      } catch (e) { /* class absent on this API level */ }
    });

    // in-memory loader — THIS is the packer's DECRYPTED stage-2 (never touches disk)
    try {
      var IM = Java.use('dalvik.system.InMemoryDexClassLoader');
      IM.$init.overloads.forEach(function (ov) {
        ov.implementation = function () {
          try {
            var info = { size: 0, magic: '' };
            if (arguments.length && arguments[0]) {
              var a0 = arguments[0];
              info = inspectByteBuffer(a0.remaining ? a0 : (a0.length ? a0[0] : a0));
            }
            report('InMemoryDexClassLoader.<init>', 'in-memory ByteBuffer', info.size, info.magic,
                   { in_memory: true, recover: 'dump this buffer — decrypted stage-2' });
          } catch (e) {}
          return ov.apply(this, arguments);
        };
      });
    } catch (e) { /* InMemoryDexClassLoader is API 26+ */ }

    // DexFile.loadDex — older path-based load
    try {
      var DF = Java.use('dalvik.system.DexFile');
      if (DF.loadDex) {
        DF.loadDex.overloads.forEach(function (ov) {
          ov.implementation = function () {
            try { report('DexFile.loadDex', '' + arguments[0], 0, '', { dex_path: '' + arguments[0] }); } catch (e) {}
            return ov.apply(this, arguments);
          };
        });
      }
    } catch (e) {}
  });
}

install();
