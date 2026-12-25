// DynaHook agent entry: constructor -> Unix socket -> hello -> config.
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

static RingBuf g_ring;
extern "C" void dynahook_emit(const std::string& j){ g_ring.push(j); }
static std::atomic<int> g_faults{0};

static bool send_all(int fd, const std::string& s) {
  uint32_t n = htonl((uint32_t)s.size());
  if (write(fd, &n, 4) != 4) return false;
  return write(fd, s.data(), s.size()) == (ssize_t)s.size();
}

static void agent_thread() {
  // Abstract-namespace Unix socket, forwarded by host via adb forward.
  int fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0) return;
  sockaddr_un addr{}; addr.sun_family = AF_UNIX;
  const char* name = "dynahook_agent";
  addr.sun_path[0] = '\0';
  memcpy(addr.sun_path + 1, name, strlen(name));
  socklen_t len = offsetof(sockaddr_un, sun_path) + 1 + strlen(name);
  for (int i = 0; i < 50 && connect(fd, (sockaddr*)&addr, len) != 0; i++)
    usleep(200 * 1000);
  std::string hello =
      "{\"type\":\"hello\",\"agent_version\":\"0.1.0\","
      "\"abi\":\"" 
#if defined(__x86_64__)
      "x86_64"
#elif defined(__aarch64__)
      "arm64-v8a"
#else
      "unknown"
#endif
      "\",\"self_tests\":{\"art_layout\":\"pending_p3\","
      "\"got_walker\":\"pending_p2\"}}";
  if (!send_all(fd, hello)) { close(fd); return; }
  // Event pump + watchdog: detach after repeated internal faults.
  std::string msg;
  while (g_faults.load() < 5) {
    if (g_ring.pop(&msg)) { if (!send_all(fd, msg)) break; }
    else usleep(10 * 1000);
  }
  close(fd);
}

__attribute__((constructor)) static void dynahook_init() {
  std::thread(agent_thread).detach();
}
