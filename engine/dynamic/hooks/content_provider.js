// content_provider.js — content-provider harvests (contacts / SMS inbox / call log).
//
// Hooks ContentResolver.query so we see WHICH provider URI the app read — the collection half of the
// PII-exfil story (the exfil half is ssl_write.js / net_urls.js). Maps to behavior.v1 category
// "provider_read"; the normalizer + scorer pair a contacts/SMS/call-log read with a subsequent
// outbound flow to raise the brand-independent behaviour-level PII-exfil signal.
//
// Only seeded FAKE contacts/SMS exist on the analysis device, so a "harvest" here is non-sensitive.

'use strict';

// well-known content:// authorities worth flagging, with the ATT&CK sub-technique for each
var WATCHED = [
  { needle: 'contacts',    hint: 'T1636.003', label: 'contacts' },
  { needle: 'com.android.contacts', hint: 'T1636.003', label: 'contacts' },
  { needle: 'sms',         hint: 'T1636.004', label: 'SMS' },
  { needle: 'mms',         hint: 'T1636.004', label: 'MMS' },
  { needle: 'call_log',    hint: 'T1636.002', label: 'call log' },
  { needle: 'calls',       hint: 'T1636.002', label: 'call log' },
  { needle: 'calendar',    hint: 'T1636.001', label: 'calendar' }
];

function classify(uri) {
  var low = (uri || '').toLowerCase();
  for (var i = 0; i < WATCHED.length; i++) {
    if (low.indexOf(WATCHED[i].needle) !== -1) return WATCHED[i];
  }
  return null;
}

function emit(uri, match, count) {
  send({
    hook: 'content_provider', category: 'provider_read', api: 'ContentResolver.query',
    summary: 'read ' + match.label + ' via content provider (' + uri + ')',
    args: { uri: uri, rows: count === undefined ? null : count },
    attack_hint: [match.hint]
  });
}

function hookQuery() {
  var Resolver;
  try { Resolver = Java.use('android.content.ContentResolver'); } catch (e) { return; }
  Resolver.query.overloads.forEach(function (ov) {
    ov.implementation = function () {
      var cursor = ov.apply(this, arguments);
      try {
        var uri = arguments[0] ? arguments[0].toString() : '';
        var match = classify(uri);
        if (match) {
          var count = null;
          try { count = cursor ? cursor.getCount() : null; } catch (e) { count = null; }
          emit(uri, match, count);
        }
      } catch (e) { /* never let instrumentation break the app's own query */ }
      return cursor;
    };
  });
}

var _jt = 0;
function _hookWhenJavaReady() {   // spawn-gated: the VM may be down at LOAD — retry until it comes up
  if (typeof Java === 'undefined' || !Java.available) {
    if (++_jt > 600) { return; }  // ~30s cap: give up (native-only process)
    setTimeout(_hookWhenJavaReady, 50);
    return;
  }
  Java.perform(function () {
    hookQuery();
  });
}
_hookWhenJavaReady();
