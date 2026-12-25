// Inline hook engine, x86_64 first (section 3.3), written by us.
// Patch prologue with a 5-byte relative jump (or 14-byte absolute jump
// when out of range), build a trampoline with relocated instructions.
// Refuses prologues it cannot relocate safely ("unsafe prologue"):
// RIP-relative operands, relative branches/calls, unknown opcodes.
#include <sys/mman.h>
#include <unistd.h>
#include <cstdint>
#include <cstring>

namespace {
// Length decoder for the common prologue instruction subset.
// Returns instruction length, or 0 = unsafe/unknown.
int insn_len(const uint8_t* p) {
  int i = 0;
  bool rex_w = false;
  if (p[i] == 0xF3) i++;                       // endbr64 prefix part
  if (p[i] == 0x0F && p[i+1] == 0x1E) return i + 4;  // endbr64/fa
  if (p[i] >= 0x40 && p[i] <= 0x4F) { rex_w = p[i] & 8; i++; }
  uint8_t op = p[i];
  if (op >= 0x50 && op <= 0x5F) return i + 1;          // push/pop reg
  if (op == 0x55 || op == 0x53 || op == 0x56 || op == 0x57) return i + 1;
  if (op == 0x89 || op == 0x8B) {                      // mov r/m, reg
    uint8_t modrm = p[i+1];
    if ((modrm & 0xC7) == 0x05) return 0;              // RIP-relative: unsafe
    if ((modrm >> 6) == 3) return i + 2;
    if ((modrm & 7) == 4) return 0;                    // SIB: refuse (conservative)
    if ((modrm >> 6) == 1) return i + 3;               // disp8
    if ((modrm >> 6) == 2) return i + 6;               // disp32 (non-RIP mod=2 rm!=5)
    return i + 2;
  }
  if (op == 0x83) {                                    // add/sub rsp, imm8
    uint8_t modrm = p[i+1];
    if ((modrm >> 6) != 3) return 0;
    return i + 3;
  }
  if (op == 0x81) {                                    // add/sub rsp, imm32
    uint8_t modrm = p[i+1];
    if ((modrm >> 6) != 3) return 0;
    return i + 6;
  }
  if (op == 0x31 || op == 0x33 || op == 0x85) {        // xor/test reg,reg
    if ((p[i+1] >> 6) != 3) return 0;
    return i + 2;
  }
  if (op == 0xE8 || op == 0xE9 || (op >= 0x70 && op <= 0x7F) ||
      op == 0xEB || op == 0x0F)
    return 0;                                          // relative branch: unsafe
  (void)rex_w;
  return 0;                                            // unknown: refuse
}
}  // namespace

extern "C" int dynahook_prologue_safe(const void* fn, int need) {
  const uint8_t* p = (const uint8_t*)fn;
  int total = 0;
  while (total < need) {
    int n = insn_len(p + total);
    if (n == 0) return -1;  // unsafe prologue
    total += n;
  }
  return total;
}

extern "C" int dynahook_install_inline_hook(void* target, void* replacement,
                                            void** original) {
#if defined(__x86_64__)
  int stolen = dynahook_prologue_safe(target, 5);
  if (stolen < 0) return -1;  // report 'unsafe prologue', never guess
  uint8_t* tramp = (uint8_t*)mmap(nullptr, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (tramp == MAP_FAILED) return -2;
  memcpy(tramp, target, stolen);
  // jmp back to target+stolen (absolute indirect)
  uint8_t* q = tramp + stolen;
  q[0] = 0xFF; q[1] = 0x25; memset(q + 2, 0, 4);
  *(uint64_t*)(q + 6) = (uint64_t)((uint8_t*)target + stolen);
  __builtin___clear_cache((char*)tramp, (char*)q + 14);
  long page = sysconf(_SC_PAGESIZE);
  void* base = (void*)((uintptr_t)target & ~(page - 1));
  if (mprotect(base, page, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) return -3;
  int64_t rel = (int64_t)((uint8_t*)replacement - ((uint8_t*)target + 5));
  uint8_t patch[14];
  int patch_len;
  if (rel >= INT32_MIN && rel <= INT32_MAX) {
    patch[0] = 0xE9; *(int32_t*)(patch + 1) = (int32_t)rel; patch_len = 5;
  } else {
    if (dynahook_prologue_safe(target, 14) < 0) return -1;
    patch[0] = 0xFF; patch[1] = 0x25; memset(patch + 2, 0, 4);
    *(uint64_t*)(patch + 6) = (uint64_t)replacement; patch_len = 14;
    stolen = dynahook_prologue_safe(target, 14);
    memcpy(tramp, target, stolen);
    q = tramp + stolen;
    q[0] = 0xFF; q[1] = 0x25; memset(q + 2, 0, 4);
    *(uint64_t*)(q + 6) = (uint64_t)((uint8_t*)target + stolen);
  }
  for (int i = patch_len; i < stolen; i++) patch[i] = 0x90;  // nop pad
  memcpy(target, patch, stolen);
  __builtin___clear_cache((char*)target, (char*)target + stolen);
  mprotect(base, page, PROT_READ | PROT_EXEC);
  if (original) *original = tramp;
  return 0;
#else
  (void)target; (void)replacement; (void)original;
  return -4;  // arm64 inline hooking: second priority, refuse for now
#endif
}
