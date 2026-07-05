// net_urls.js — capture request targets at the Java layer, BEFORE the TLS stack.
//
// Hooks java.net.URL / HttpURLConnection / OkHttp so we recover the host + URI (and any decoded,
// runtime-built endpoint) even when the destination is assembled from obfuscated pieces at runtime.
// This is the pre-encryption URL capture; it complements ssl_write.js (which has the decrypted BODY
// but not always a clean host string) — together they give host + uri + plaintext body.
//
// The normalizer maps these to behavior.v1 network events with net.decrypted = false (a URL target is
// not, by itself, proof we decrypted a body — that claim belongs only to ssl_write.js).

'use strict';

function emitUrl(api, urlString, method) {
  send({
    hook: 'net_urls', category: 'network', api: api,
    summary: (method ? method + ' ' : '') + urlString,
    args: { url: urlString, method: method || null },
    attack_hint: ['T1071']
  });
}

function hookJavaUrl() {
  try {
    var URL = Java.use('java.net.URL');
    URL.openConnection.overload().implementation = function () {
      try { emitUrl('URL.openConnection', this.toString(), null); } catch (e) {}
      return this.openConnection();
    };
  } catch (e) { /* ignore */ }
}

function hookHttpUrlConnection() {
  try {
    var Conn = Java.use('java.net.HttpURLConnection');
    Conn.setRequestMethod.implementation = function (m) {
      try { emitUrl('HttpURLConnection.setRequestMethod', this.getURL().toString(), m); } catch (e) {}
      return this.setRequestMethod(m);
    };
  } catch (e) { /* ignore */ }
}

function hookOkHttp() {
  // OkHttp's Request builder holds the final resolved HttpUrl — the cleanest host/uri source.
  try {
    var Builder = Java.use('okhttp3.Request$Builder');
    Builder.build.implementation = function () {
      var req = this.build();
      try { emitUrl('okhttp3.Request', req.url().toString(), req.method()); } catch (e) {}
      return req;
    };
  } catch (e) { /* app doesn't bundle OkHttp, or it's R8-renamed */ }
}

var _jt = 0;
function _hookWhenJavaReady() {   // spawn-gated: the VM may be down at LOAD — retry until it comes up
  if (typeof Java === 'undefined' || !Java.available) {
    if (++_jt > 600) { return; }  // ~30s cap: give up (native-only process)
    setTimeout(_hookWhenJavaReady, 50);
    return;
  }
  Java.perform(function () {
    hookJavaUrl();
    hookHttpUrlConnection();
    hookOkHttp();
  });
}
_hookWhenJavaReady();
