# Lab verification steps (P1-P3 acceptance, Android 11 emulator)
1. Install Android Studio/SDK, NDK r26 (pinned), CMake.
2. Create AVD: API 30, x86_64, Google APIs (userdebug), -writable-system.
3. python -m dynahook doctor --fix   (adb root, setenforce 0 lab-only,
   compile filter verify)
4. Build agent: cmake -S agent -B agent/build
   -DCMAKE_TOOLCHAIN_FILE=$ANDROID_NDK_HOME/build/cmake/android.toolchain.cmake
   -DANDROID_ABI=x86_64 -DANDROID_PLATFORM=android-30 && cmake --build agent/build
5. P1: dynahook spawn -f <test pkg> -> host must log agent hello.
6. P2: dynahook trace -i 'libc.so!open*' on test app -> correct args, no crash.
7. P3: hook Cipher.getInstance/doFinal on 3 ART patch levels; canary
   self-test must pass or Java hooking stays disabled (decision gate).
Record results in docs/PHASES.md honestly; blocked is a valid result.
