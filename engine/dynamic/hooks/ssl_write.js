// ssl_write.js — ⭐ THE DIFFERENTIATOR: read plaintext BEFORE encryption.
//
// Hooks the native SSL_write / SSL_read exports in libssl.so / BoringSSL. Because we read the buffer
// on its way INTO the TLS stack (and out of it), we sidestep certificate pinning, TLS 1.3, and ECH
// entirely — the plaintext is right there in args[1]. Resolving SSL_get_fd(ssl) -> getpeername(fd)
// binds (pid, fd, dst_ip, dst_port, plaintext) AUTHORITATIVELY in a single shot, which is the primary
// correlation key in normalizer.py (packet-timing correlation is only the fallback).
//
// Emits, per call, a raw event the Python on_message handler stamps with host_ts and the normalizer
// maps 1:1 to a behavior.v1 network event with net.decrypted = true and api = "SSL_write"/"SSL_read".
//
// HONEST COVERAGE GAPS (documented, not hidden): a statically-linked BoringSSL with stripped symbols
// (common in Flutter) exposes no SSL_write export to hook; native certificate pinning below this layer
// and DoH are separate gaps. When we cannot resolve the export we say so (a hook-load degradation),
// never "no traffic".

'use strict';

var PREVIEW_MAX = 2048; // cap plaintext preview so we never ship a whole payload back over the bridge
var SSL_LIBS = ['libssl.so', 'libboringssl.so', 'libssl_conscrypt.so'];

function resolveExport(name) {
  for (var i = 0; i < SSL_LIBS.length; i++) {
    try {
      var p = Module.findExportByName(SSL_LIBS[i], name);
      if (p) return p;
    } catch (e) { /* keep trying the next candidate lib */ }
  }
  // fall back to a global scan (some builds export from the main image)
  try { return Module.findExportByName(null, name); } catch (e) { return null; }
}

// Resolve the remote peer (dst ip/port) from the SSL* by way of its fd.
function peerFromSsl(ssl) {
  try {
    var getFd = resolveExport('SSL_get_fd');
    if (!getFd || ssl.isNull()) return null;
    var fd = new NativeFunction(getFd, 'int', ['pointer'])(ssl);
    if (fd < 0) return null;
    return peerFromFd(fd);
  } catch (e) { return null; }
}

function peerFromFd(fd) {
  try {
    var getpeername = new NativeFunction(resolveExport('getpeername'), 'int', ['int', 'pointer', 'pointer']);
    var addr = Memory.alloc(28);          // sockaddr_in6 is the larger of the two
    var len = Memory.alloc(4);
    len.writeU32(28);
    if (getpeername(fd, addr, len) !== 0) return { fd: fd };
    var family = addr.readU16();
    if (family === 2) {                    // AF_INET
      var port = (addr.add(2).readU8() << 8) | addr.add(3).readU8();
      var ip = [addr.add(4).readU8(), addr.add(5).readU8(), addr.add(6).readU8(), addr.add(7).readU8()].join('.');
      return { fd: fd, dst_ip: ip, dst_port: port };
    }
    return { fd: fd };                     // AF_INET6 left to the pcap side for brevity
  } catch (e) { return { fd: fd }; }
}

function previewBytes(buf, num) {
  try {
    var n = Math.min(num, PREVIEW_MAX);
    var bytes = Memory.readByteArray(buf, n);
    // best-effort UTF-8 preview; binary bodies still show their shape (contacts=/imei= etc.)
    return { text: bufToUtf8(bytes), truncated: num > PREVIEW_MAX };
  } catch (e) { return { text: '', truncated: false }; }
}

function bufToUtf8(bytes) {
  var u8 = new Uint8Array(bytes), out = '';
  for (var i = 0; i < u8.length; i++) {
    var c = u8[i];
    out += (c >= 0x20 && c < 0x7f) ? String.fromCharCode(c) : '.';
  }
  return out;
}

function emit(direction, ssl, buf, num) {
  var peer = peerFromSsl(ssl) || {};
  var body = previewBytes(buf, num);
  send({
    hook: 'ssl_write',
    direction: direction,                 // 'write' (plaintext out) | 'read' (plaintext in)
    api: direction === 'read' ? 'SSL_read' : 'SSL_write',
    category: 'network',
    pid: Process.id,
    summary: (direction === 'read' ? 'decrypted SSL_read' : 'plaintext SSL_write') +
             ' (' + num + ' bytes)' + (peer.dst_ip ? ' -> ' + peer.dst_ip + ':' + peer.dst_port : ''),
    args: { fd: peer.fd, len: num, direction: direction, body_preview: body.text, truncated: body.truncated },
    net: {
      host: null, dst_ip: peer.dst_ip || null, dst_port: peer.dst_port || null,
      sni: null, decrypted: true, http: null
    },
    attack_hint: ['T1071']
  });
}

function install() {
  var wrote = resolveExport('SSL_write');
  var read = resolveExport('SSL_read');
  if (!wrote && !read) {
    send({ hook: 'ssl_write', category: 'crash', api: 'hook.error',
           summary: 'no SSL_write/SSL_read export found (statically-linked/stripped BoringSSL?) — coverage gap' });
    return;
  }
  if (wrote) {
    Interceptor.attach(wrote, {
      onEnter: function (a) { try { emit('write', a[0], a[1], a[2].toInt32()); } catch (e) {} }
    });
  }
  if (read) {
    // for reads the plaintext is only valid AFTER the call returns (buffer is filled on the way out)
    Interceptor.attach(read, {
      onEnter: function (a) { this.ssl = a[0]; this.buf = a[1]; },
      onLeave: function (ret) {
        try { var n = ret.toInt32(); if (n > 0) emit('read', this.ssl, this.buf, n); } catch (e) {}
      }
    });
  }
}

install();
