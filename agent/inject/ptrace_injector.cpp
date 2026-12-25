// Late-attach ptrace injector (ours), x86_64 first (section 3.1).
// Attach, save regs, resolve dlopen in target via /proc/PID/maps +
// our own ELF symbol parsing of libdl/libc, remote-call dlopen with
// the agent path written on the target stack, restore, detach.
// MUST be verified on Android 11 emulator (P1) before claiming works.
#include <sys/ptrace.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <elf.h>
#include <fcntl.h>
#include <unistd.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

static bool read_mem(pid_t pid, uintptr_t addr, void* out, size_t n) {
  char path[64]; snprintf(path, sizeof(path), "/proc/%d/mem", pid);
  int fd = open(path, O_RDWR);
  if (fd < 0) return false;
  bool ok = pread(fd, out, n, (off_t)addr) == (ssize_t)n;
  close(fd); return ok;
}
static bool write_mem(pid_t pid, uintptr_t addr, const void* in, size_t n) {
  char path[64]; snprintf(path, sizeof(path), "/proc/%d/mem", pid);
  int fd = open(path, O_RDWR);
  if (fd < 0) return false;
  bool ok = pwrite(fd, in, n, (off_t)addr) == (ssize_t)n;
  close(fd); return ok;
}
// Find base address of a library in target maps.
static uintptr_t lib_base(pid_t pid, const char* needle) {
  char path[64]; snprintf(path, sizeof(path), "/proc/%d/maps", pid);
  FILE* f = fopen(path, "r"); if (!f) return 0;
  char line[512]; uintptr_t base = 0;
  while (fgets(line, sizeof(line), f)) {
    if (strstr(line, needle)) {
      uintptr_t start = strtoull(line, nullptr, 16);
      // offset field: find third token
      char* p = line;
      for (int i = 0; i < 2 && p; i++) p = strchr(p, ' ') ? strchr(p, ' ') + 1 : nullptr;
      uintptr_t off = p ? strtoull(p, nullptr, 16) : 0;
      if (off == 0) { base = start; break; }
      if (!base) base = start - off;
    }
  }
  fclose(f); return base;
}
// Resolve an exported symbol offset from an ELF file on disk (ours).
static uintptr_t symbol_offset(const char* path, const char* sym) {
  int fd = open(path, O_RDONLY); if (fd < 0) return 0;
  Elf64_Ehdr eh; if (pread(fd, &eh, sizeof(eh), 0) != sizeof(eh)) { close(fd); return 0; }
  std::vector<Elf64_Shdr> sh(eh.e_shnum);
  pread(fd, sh.data(), sh.size()*sizeof(Elf64_Shdr), eh.e_shoff);
  uintptr_t result = 0;
  for (auto& s : sh) {
    if (s.sh_type != SHT_DYNSYM) continue;
    std::vector<Elf64_Sym> syms(s.sh_size / sizeof(Elf64_Sym));
    pread(fd, syms.data(), s.sh_size, s.sh_offset);
    const Elf64_Shdr& strsh = sh[s.sh_link];
    std::vector<char> strs(strsh.sh_size);
    pread(fd, strs.data(), strsh.sh_size, strsh.sh_offset);
    for (auto& sy : syms) {
      if (sy.st_name && strcmp(strs.data() + sy.st_name, sym) == 0 && sy.st_value) {
        result = sy.st_value; break;
      }
    }
  }
  close(fd); return result;
}

int main(int argc, char** argv) {
  if (argc != 3) { fprintf(stderr, "usage: dynahook_inject <pid> <agent.so>\n"); return 2; }
  pid_t pid = atoi(argv[1]);
  const char* agent = argv[2];
#if !defined(__x86_64__)
  fprintf(stderr, "arm64 injector: second priority, not yet implemented\n");
  return 3;
#else
  if (ptrace(PTRACE_ATTACH, pid, nullptr, nullptr) != 0) { perror("attach"); return 1; }
  int status; waitpid(pid, &status, 0);
  user_regs_struct regs{}, saved{};
  ptrace(PTRACE_GETREGS, pid, nullptr, &regs);
  saved = regs;
  uintptr_t base = lib_base(pid, "libdl.so");
  uintptr_t off = symbol_offset("/system/lib64/libdl.so", "dlopen");
  if (!base || !off) {
    fprintf(stderr, "dlopen not resolved (base=%lx off=%lx)\n", base, off);
    ptrace(PTRACE_DETACH, pid, nullptr, nullptr); return 1;
  }
  uintptr_t dlopen_addr = base + off;
  // Write agent path below stack pointer, set up call: rdi=path, rsi=RTLD_NOW(2)
  uintptr_t stack = (regs.rsp - 512) & ~15ULL;
  write_mem(pid, stack, agent, strlen(agent) + 1);
  uint64_t ret_addr = 0;  // return to 0 -> SIGSEGV we intercept
  write_mem(pid, stack - 8, &ret_addr, 8);
  regs.rsp = stack - 8;
  regs.rdi = stack;
  regs.rsi = 2;  // RTLD_NOW
  regs.rip = dlopen_addr;
  ptrace(PTRACE_SETREGS, pid, nullptr, &regs);
  ptrace(PTRACE_CONT, pid, nullptr, nullptr);
  waitpid(pid, &status, 0);  // expect SIGSEGV at return address 0
  user_regs_struct after{};
  ptrace(PTRACE_GETREGS, pid, nullptr, &after);
  uintptr_t handle = after.rax;
  ptrace(PTRACE_SETREGS, pid, nullptr, &saved);
  ptrace(PTRACE_DETACH, pid, nullptr, nullptr);
  if (!handle) { fprintf(stderr, "dlopen returned NULL\n"); return 1; }
  printf("injected: handle=%lx\n", handle);
  return 0;
#endif
}
