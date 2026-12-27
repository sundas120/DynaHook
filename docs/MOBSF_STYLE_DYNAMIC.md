# MobSF-style Dynamic Workflow — DynaHook apne tools se

MobSF dynamic analysis Frida + Genymotion/Android Studio se karta hai.
DynaHook **same workflow, apne tools** se karta hai — koi Frida nahi,
koi ML nahi:

| Step | MobSF | DynaHook (apna) |
|---|---|---|
| 1 Connect | Genymotion/Android Studio emulator | Apna Emulator Console, Pixel 5 Android 11 (`dynahook emulator`) |
| 2 Install | adb install | adb install (console Install button) |
| 3 Instrument | Frida server + scripts | Apna agent `libdynahook.so`, wrap.<pkg>/LD_PRELOAD early injection, hello protocol |
| 4 Activity Tester | Exported activities launch | Apna AXML parser se exported activities, `am start` + screenshot har activity |
| 5 API Monitor | Frida hooks (crypto/network/storage/webview) | Live events table, module filter, source-tagged (agent-hook vs adb-observed) |
| 6 Explore | Manual + auto | Auto Explore (monkey) + manual tap/swipe/text, blocked par manual handoff |
| 7 Report | HTML/PDF export | Export Report HTML/JSON console se, screenshots gallery sath |

## Chalao

```bash
dynahook emulator --apk app.apk     # console http://127.0.0.1:8765
# console mein: Install -> Inject Agent + Hello -> Activity Tester
# -> API Monitor filter -> Auto/Manual Explore -> Export Report

dynahook activity-test --apk app.apk --list-only   # exported activities
dynahook activity-test --apk app.apk               # launch + screenshots
```

## Sach / honest limits

- Agent hello on-device proven hai (P1, AndroGoat/allsafe matrix).
- Native GOT/SSL hooks (P2) aur Java ART hooks (P3) abhi on-device
  proven nahi; crypto/network/storage/webview hook specs tayyar hain
  (`hooks/*.yml`) lekin API Monitor events abhi zyada tar
  adb-observed/user/trigger/activity-tester hain — har event par
  source likha hota hai. **Frida parity claim nahi hai.**
- Evidence L1 hello par; L2/L3 sirf asal runtime evidence par.
- AMASA Index findings score honay tak N/A, zero nahi.


## Run All — saaray tests auto (aik aik nahi)

Console par **▶ Run All Tests** aik button hai, ya CLI:

```bash
dynahook emulator --apk app.apk --run-all   # boot + console + saaray tests auto
dynahook run-all --apk app.apk              # chal rahe emulator par saaray tests
```

Sequence: Connect check → Install → Inject Agent + Hello → Activity
Tester (exported) → Auto Explore → API Monitor collect → Screenshot →
Report export. Har step ka tick console par live aata hai. **Stop**
kabhi bhi; beech mein manual tap/key karoge to auto **pause** ho jayega
(manual takeover), **Resume Auto** se aage chalega. Connect/Install
fail ho to baqi steps skip with wajah; summary mein evidence (L1 sirf
agent hello par) aur AMASA Index N/A (findings score nahi huay) sach
likha aata hai. Events source-tagged rehte hain.

## Rule-match screenshot evidence

Screenshot tab liya jata hai jab vulnerability/rule match ho — har
event par nahi. API Monitor event deterministic patterns se AM-xxx
rules se match hota hai (maslan DES/ECB -> AM-002/AM-003, cleartext
http:// -> AM-019, token in URL -> AM-028, WebView SSL proceed ->
AM-065, sensitive log -> AM-032), ya evidence level barhe. Match par
screenshot khud capture hokar finding ke sath attach hota hai:
rule id, title/category, evidence level, source, timestamp, activity
aur Roman Urdu explanation caption ke sath. Gallery mein
"Rule-match screenshots" filter hai; Activity Tester screenshots alag
labelled hain. Same rule + same activity par 60s cooldown hai taake
duplicate screenshots gallery na bhar dein (finding phir bhi record
hota hai, note ke sath). Report HTML/JSON mein
"Findings — rule-match screenshot evidence" section har finding ko
uske screenshot ke sath dikhata hai.

Sach: pattern match candidate finding hai, confirmed vulnerability
nahi — status mein likha hota hai ("runtime-observed" sirf asal
agent-hook event par, warna "candidate — analyst verification
needed"). Secret values event/finding text mein redact hoti hain.
