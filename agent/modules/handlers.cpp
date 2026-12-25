// Built-in handlers (sections 7-8): native network visibility and
// libc tracing via our GOT engine. Plaintext from inside the process;
// no proxy, no certificate install. Rate-limited, never crash the app.
#include <cstdint>
#include <cstring>
#include <string>
#include "../proto/protocol.h"

extern "C" int dynahook_install_got_hook(const char*, void*, void**);
extern "C" void dynahook_emit(const std::string& json);

namespace {
using SslIoFn = int (*)(void*, void*, int);
SslIoFn orig_ssl_read = nullptr, orig_ssl_write = nullptr;
using ConnectFn = int (*)(int, const void*, unsigned);
ConnectFn orig_connect = nullptr;
using OpenFn = int (*)(const char*, int, ...);
OpenFn orig_open = nullptr;

std::string preview(const void* buf, int n) {
  if (!buf || n <= 0) return "";
  int cap = n > 256 ? 256 : n;
  return dynahook::json_escape(std::string((const char*)buf, cap));
}
int hook_ssl_write(void* ssl, void* buf, int num) {
  int r = orig_ssl_write ? orig_ssl_write(ssl, buf, num) : -1;
  dynahook_emit(dynahook::event_json("network", "SSL_write",
      "{\"direction\":\"out\",\"bytes\":" + std::to_string(r > 0 ? r : 0) +
      ",\"data\":\"" + preview(buf, r > 0 ? r : 0) + "\"}", true));
  return r;
}
int hook_ssl_read(void* ssl, void* buf, int num) {
  int r = orig_ssl_read ? orig_ssl_read(ssl, buf, num) : -1;
  dynahook_emit(dynahook::event_json("network", "SSL_read",
      "{\"direction\":\"in\",\"bytes\":" + std::to_string(r > 0 ? r : 0) +
      ",\"data\":\"" + preview(buf, r > 0 ? r : 0) + "\"}", true));
  return r;
}
int hook_connect(int fd, const void* addr, unsigned len) {
  int r = orig_connect ? orig_connect(fd, addr, len) : -1;
  const uint8_t* a = (const uint8_t*)addr;
  std::string dest = "unknown";
  if (a && len >= 8 && a[0] == 2 /*AF_INET*/) {
    char b[64];
    snprintf(b, sizeof(b), "%u.%u.%u.%u:%u", a[4], a[5], a[6], a[7],
             (unsigned)((a[2] << 8) | a[3]));
    dest = b;
  }
  dynahook_emit(dynahook::event_json("network", "connect",
      "{\"dest\":\"" + dest + "\",\"ret\":" + std::to_string(r) + "}", false));
  return r;
}
}  // namespace

extern "C" int dynahook_install_native_modules() {
  int ok = 0;
  ok += dynahook_install_got_hook("SSL_write", (void*)hook_ssl_write,
                                  (void**)&orig_ssl_write) == 0;
  ok += dynahook_install_got_hook("SSL_read", (void*)hook_ssl_read,
                                  (void**)&orig_ssl_read) == 0;
  ok += dynahook_install_got_hook("connect", (void*)hook_connect,
                                  (void**)&orig_connect) == 0;
  return ok;
}
// Trust probe (section 8): call the app's own TrustManager with an
// embedded self-signed chain from Java side; implemented in art_hook
// once Java hooking passes self-tests. Native side only records result.
extern "C" void dynahook_record_trust_probe(bool accepted) {
  dynahook_emit(dynahook::event_json("network", "trust_probe",
      std::string("{\"ret\":\"") + (accepted ? "accepted" : "rejected") + "\"}",
      false));
}
