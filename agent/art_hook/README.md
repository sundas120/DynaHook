# ART Java hook engine (P3 decision gate)
Design per master prompt 3.4: JNI_GetCreatedJavaVMs from libart.so,
ArtMethod entry-point replacement with backup, x86_64 closure stubs,
runtime self-tests discovering ArtMethod offsets from a canary class.
If self-tests fail: Java hooking disabled, report says why.
If not stable by end of P3: switch to static-instrumentation fallback
(own dex/manifest parsers) and document why. No code claimed working
until Cipher.getInstance/doFinal hook correctly on 3 ART builds.
