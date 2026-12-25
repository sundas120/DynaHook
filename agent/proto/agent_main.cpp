// DynaHook agent entry: constructor -> listen on abstract Unix socket
// "dynahook_agent" -> accept host (via adb forward) -> hello -> event pump.
// Written by us; no third-party instrumentation code.
#include <android/log.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <sys/un.h>
#include <unistd.h>
#include <atomic>
#include <cstring>
#include <string>
#include <thread>
#include "../ringbuf/ringbuf.h"
#include "protocol.h"

#define DH_LOG(...) __android_log_print(ANDROID_LOG_INFO, "DynaHook", __VA_ARGS__)

static RingBuf g_ring;
extern "C" void dynahook_emit(const std::string& j){ g_ring.push(j); }
static std::atomic<int> g_faults{0};

static bool send_all(int fd, const std::string& s) {
  uint32_t n = htonl((uint32_t)s.size());
  if (write(fd, &n, 4) != 4) return false;
  return write(fd, s.data(), s.size()) == (ssize_t)s.size();
}

static std::string hello_json() {
  return "{\"type\":\"hello\",\"agent_version\":\"0.1.0\","
      "\"abi\":\""
#if defined(__x86_64__)
      "x86_64"
#elif defined(__aarch64__)
      "arm64-v8a"
#else
      "unknown"
#endif
      "\",\"pid\":" + std::to_string((long)getpid()) +
      ",\"self_tests\":{\"art_layout\":\"pending_p3\","
      "\"got_walker\":\"pending_p2\"}}";
}

static void agent_thread() {
  // Agent LISTENS on abstract-namespace Unix socket; host connects via
  // `adb forward tcp:27183 localabstract:dynahook_agent`.
  int srv = socket(AF_UNIX, SOCK_STREAM, 0);
  if (srv < 0) { DH_LOG("socket() failed"); return; }
  sockaddr_un addr{}; addr.sun_family = AF_UNIX;
  const char* name = "dynahook_agent";
  addr.sun_path[0] = '\0';
  memcpy(addr.sun_path + 1, name, strlen(name));
  socklen_t len = offsetof(sockaddr_un, sun_path) + 1 + strlen(name);
  if (bind(srv, (sockaddr*)&addr, len) != 0) {
    DH_LOG("bind(dynahook_agent) failed");
    close(srv);
    return;
  }
  if (listen(srv, 4) != 0) {
    DH_LOG("listen(dynahook_agent) failed");
    close(srv);
    return;
  }
  DH_LOG("listening on abstract socket dynahook_agent pid=%ld", (long)getpid());
  while (g_faults.load() < 5) {
    int fd = accept(srv, nullptr, nullptr);
    if (fd < 0) { usleep(100 * 1000); continue; }
    DH_LOG("host connected, sending hello");
    if (!send_all(fd, hello_json())) {
      DH_LOG("hello send failed");
      g_faults.fetch_add(1);
      close(fd);
      continue;
    }
    DH_LOG("hello sent");
    // Event pump + watchdog: detach after repeated internal faults.
    std::string msg;
    while (g_faults.load() < 5) {
      if (g_ring.pop(&msg)) { if (!send_all(fd, msg)) break; }
      else usleep(10 * 1000);
    }
    close(fd);
    DH_LOG("host disconnected");
  }
  close(srv);
}

__attribute__((constructor)) static void dynahook_init() {
  DH_LOG("agent constructor init pid=%ld", (long)getpid());
  std::thread(agent_thread).detach();
}
