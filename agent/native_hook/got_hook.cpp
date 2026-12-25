// PLT/GOT hook engine (ours): walk loaded libraries with
// dl_iterate_phdr, parse ELF dynamic sections, patch GOT entries for
// matching symbols after mprotect for RELRO. P2 acceptance: trace
// libc.so!open and libc.so!connect on a test app, no crash.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <elf.h>
#include <link.h>
#include <sys/mman.h>
#include <unistd.h>
#include <cstring>
#include <string>
#include <vector>

struct GotTarget { std::string symbol; void* replacement; void** original; };

static std::vector<GotTarget> g_targets;

static int phdr_cb(struct dl_phdr_info* info, size_t, void*) {
  const ElfW(Dyn)* dyn = nullptr;
  for (int i = 0; i < info->dlpi_phnum; i++)
    if (info->dlpi_phdr[i].p_type == PT_DYNAMIC)
      dyn = (const ElfW(Dyn)*)(info->dlpi_addr + info->dlpi_phdr[i].p_vaddr);
  if (!dyn) return 0;
  const ElfW(Sym)* symtab = nullptr; const char* strtab = nullptr;
  const ElfW(Rela)* rela = nullptr; size_t rela_sz = 0;
  const ElfW(Rela)* jmprel = nullptr; size_t pltrel_sz = 0;
  for (const ElfW(Dyn)* d = dyn; d->d_tag != DT_NULL; d++) {
    switch (d->d_tag) {
      case DT_SYMTAB: symtab = (const ElfW(Sym)*)d->d_un.d_ptr; break;
      case DT_STRTAB: strtab = (const char*)d->d_un.d_ptr; break;
      case DT_RELA: rela = (const ElfW(Rela)*)d->d_un.d_ptr; break;
      case DT_RELASZ: rela_sz = d->d_un.d_val; break;
      case DT_JMPREL: jmprel = (const ElfW(Rela)*)d->d_un.d_ptr; break;
      case DT_PLTRELSZ: pltrel_sz = d->d_un.d_val; break;
    }
  }
  if (!symtab || !strtab) return 0;
  auto patch = [&](const ElfW(Rela)* rel, size_t bytes) {
    for (size_t i = 0; i < bytes / sizeof(ElfW(Rela)); i++) {
      const char* name = strtab + symtab[ELF64_R_SYM(rel[i].r_info)].st_name;
      for (auto& t : g_targets) {
        if (t.symbol != name) continue;
        void** got = (void**)(info->dlpi_addr + rel[i].r_offset);
        long page = sysconf(_SC_PAGESIZE);
        void* base = (void*)((uintptr_t)got & ~(page - 1));
        if (mprotect(base, page, PROT_READ | PROT_WRITE) != 0) continue;
        if (t.original && !*t.original) *t.original = *got;
        *got = t.replacement;
        mprotect(base, page, PROT_READ);
      }
    }
  };
  if (rela) patch(rela, rela_sz);
  if (jmprel) patch(jmprel, pltrel_sz);
  return 0;
}

extern "C" int dynahook_install_got_hook(const char* symbol,
                                        void* replacement, void** original) {
  g_targets.push_back({symbol, replacement, original});
  dl_iterate_phdr(phdr_cb, nullptr);
  return 0;
}
