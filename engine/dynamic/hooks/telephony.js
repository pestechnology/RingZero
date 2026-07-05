// telephony.js — device-identity reads and SMS sends (the SMS-stealer / premium-SMS surface).
//
// Hooks TelephonyManager identity getters (IMEI/IMSI/line number/SIM serial) and SmsManager sends.
// Identity reads map to behavior.v1 category "device_id" (attack_hint T1426); SMS sends map to
// category "sms_send" (T1582) — the normalizer switches on the api name. Only the seeded FAKE PII is
// ever present on the device, so anything captured here is non-sensitive by construction.

'use strict';

function emitId(api, value, hint) {
  send({
    hook: 'telephony', category: 'device_id', api: api,
    summary: 'read device identifier via ' + api,
    args: { value: value === undefined ? null : String(value) },
    attack_hint: [hint || 'T1426']
  });
}

function emitSms(api, dest, body) {
  send({
    hook: 'telephony', category: 'sms_send', api: api,
    summary: 'sent SMS to ' + dest,
    args: { dest: String(dest), body_preview: body ? String(body).slice(0, 160) : null },
    attack_hint: ['T1582']
  });
}

function hookIdentity() {
  var Tm;
  try { Tm = Java.use('android.telephony.TelephonyManager'); } catch (e) { return; }
  var getters = [
    ['getDeviceId', 'T1426'], ['getImei', 'T1426'], ['getMeid', 'T1426'],
    ['getSubscriberId', 'T1426'], ['getSimSerialNumber', 'T1426'], ['getLine1Number', 'T1582']
  ];
  getters.forEach(function (g) {
    try {
      Tm[g[0]].overloads.forEach(function (ov) {
        ov.implementation = function () {
          var ret = ov.apply(this, arguments);
          try { emitId('TelephonyManager.' + g[0], ret, g[1]); } catch (e) {}
          return ret;
        };
      });
    } catch (e) { /* getter absent on this API level / requires perms we granted */ }
  });
}

function hookSmsManager() {
  try {
    var Sms = Java.use('android.telephony.SmsManager');
    Sms.sendTextMessage.overload(
      'java.lang.String', 'java.lang.String', 'java.lang.String',
      'android.app.PendingIntent', 'android.app.PendingIntent'
    ).implementation = function (dest, sc, text, sent, delivered) {
      try { emitSms('SmsManager.sendTextMessage', dest, text); } catch (e) {}
      return this.sendTextMessage(dest, sc, text, sent, delivered);
    };
  } catch (e) { /* ignore */ }
}

var _jt = 0;
function _hookWhenJavaReady() {   // spawn-gated: the VM may be down at LOAD — retry until it comes up
  if (typeof Java === 'undefined' || !Java.available) {
    if (++_jt > 600) { return; }  // ~30s cap: give up (native-only process)
    setTimeout(_hookWhenJavaReady, 50);
    return;
  }
  Java.perform(function () {
    hookIdentity();
    hookSmsManager();
  });
}
_hookWhenJavaReady();
