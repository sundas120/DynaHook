# DynaHook Architecture
Host (Python stdlib): CLI, doctor, adb wrapper, injector plans,
collector (length-prefixed JSON), hook-spec compiler, trigger plans,
UI explorer logic, evidence/coverage/guard engines, SQLite+JSONL
store, HTML report, dashboard+ingest (stdlib HTTP).
Agent (C++17, NDK): constructor hello over abstract Unix socket,
ring buffer with drop counters, GOT hook engine (dl_iterate_phdr +
ELF dynamic parsing + RELRO mprotect), x86_64 inline hook engine with
unsafe-prologue refusal, native handlers (SSL_read/write, connect),
ART hook engine behind runtime self-tests (refuses until canary pass).
Injector: early wrap.PKG+LD_PRELOAD (primary), ptrace late attach
(x86_64). Protocol: hello/config/hook results/event batches/heartbeat/
control. No third-party instrumentation code anywhere.
