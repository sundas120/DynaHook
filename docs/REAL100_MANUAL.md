# Real-100 Manual Test (user-style, local)

Generated 2026-12-27T09:34:40+00:00 from `benchmarks/real100/manual100_results.jsonl` (runner: `benchmarks/real100/run_manual100.py`, resume-capable). Catalog: `benchmarks/real100/catalog.json` — 100 real APKs, official F-Droid URLs only.

Per APK, like a user would: (1) download the official F-Droid APK and verify SHA-256 against the catalog, (2) DynaHook preflight `inspect_apk`, (3) DynaHook Activity Tester **list-only** (own AXML parser, exported activities; no device, nothing launched), (4) AMASA static scan `analyze_apk` + Risk Engine.

**Honest limits.** This VM has no KVM/emulator, so no dynamic install/agent-hello is claimed here — that proof is the GitHub Actions run in `docs/REAL100.md`. JADX/Apktool binaries are not installed on this VM, so those engines are `NOT_EVALUATED` for every APK; only AMASA's built-in Androguard slot (DEX/manifest string analysis, androguard package not installed) was evaluated. Findings are pattern indicators needing analyst verification, not confirmed vulnerabilities — mature F-Droid apps still collect many (known noise floor), so finding counts/risk below measure scanner behaviour, not app insecurity.

## Aggregate

| Metric | Value |
|---|---|
| Catalog APKs | 100 |
| Recorded in JSONL | 100 |
| **Pass (all 4 stages)** | **100** |
| Fail | 0 |
| Not run yet | 0 |
| Stage OK: Download + SHA-256 verify | 100/100 |
| Stage OK: DynaHook preflight inspect_apk | 100/100 |
| Stage OK: Activity Tester list-only | 100/100 |
| Stage OK: AMASA built-in slot scan | 100/100 |
| Downloads (cached/downloaded/failed) | 1/99/0 |
| Preflight warnings (non-blocking) | 0 APKs |
| AMASA findings/APK (built-in slot) | mean 20.78, median 21.0, min 12, max 30 |
| Severity totals (all findings) | CRITICAL 155, HIGH 702, MEDIUM 1030, LOW 191, INFO 0 |
| Job risk score /100 | mean 79.08, median 79.9, min 69.4, max 82.6 |
| Exported activities | total 182, mean 1.82/APK, max 9, zero-exported APKs 0 |
| Package-name mismatch: AMASA heuristic vs catalog | 3/100 (known heuristic bug; manifest parser below is the reliable source) |
| Package-name mismatch: DynaHook AXML manifest vs catalog | 0/100 |
| Sum of per-APK wall time | 4350.6s (parallel workers, so elapsed run time is lower) |

Most frequent finding rules (built-in slot): `AMASA-AUTH-004` ×98, `AMASA-STORAGE-008` ×97, `AMASA-STORAGE-014` ×96, `AMASA-RESILIENCE-002` ×96, `AMASA-RESILIENCE-003` ×96, `AMASA-RESILIENCE-008` ×94, `AMASA-STORAGE-001` ×92, `AMASA-NETWORK-001` ×91, `AMASA-NETWORK-003` ×89, `AMASA-RESILIENCE-005` ×85.

Pass = download+SHA ok, preflight ok (warnings allowed), exported-activity list produced, and AMASA built-in slot evaluated rules. JADX/Apktool `NOT_EVALUATED` (binaries absent locally) does not fail an APK; it is recorded per APK in the JSONL.

## Per-APK results

| # | App | Package | Pass | Findings (C/H) | Risk | Exported/Total activities | Preflight | Errors |
|---|---|---|---|---|---|---|---|---|
| 1 | UntrackMe | `app.fedilab.nitterizeme` | PASS | 20 (1/7) | 79.5 | 3/12 | ok | – |
| 2 | Brix | `app.brix` | PASS | 28 (4/9) | 81.2 | 1/1 | ok | – |
| 3 | Keel | `com.arceusvault.keel` | PASS | 18 (1/4) | 79.0 | 1/1 | ok | – |
| 4 | EnforceDoze | `com.akylas.enforcedoze` | PASS | 17 (1/4) | 78.4 | 1/14 | ok | – |
| 5 | StudyDesk | `com.StudyDesk.app` | PASS | 14 (1/5) | 79.8 | 1/2 | ok | – |
| 6 | BRouter | `btools.routingapp` | PASS | 18 (1/7) | 80.1 | 4/4 | ok | – |
| 7 | Key Mapper | `io.github.sds100.keymapper` | PASS | 26 (4/11) | 82.6 | 5/7 | ok | – |
| 8 | BoxingClock | `com.antoinelabpixel.boxingclock` | PASS | 16 (0/1) | 69.4 | 1/1 | ok | – |
| 9 | Shizako | `com.churan.shizako` | PASS | 20 (3/8) | 81.5 | 7/18 | ok | – |
| 10 | Daybook Puzzles: Daily Sudoku | `com.joebywan.daybook` | PASS | 14 (1/2) | 78.0 | 1/1 | ok | – |
| 11 | Palimpsest | `app.palimpsest` | PASS | 20 (1/6) | 79.1 | 1/1 | ok | – |
| 12 | Rocinante | `com.ferlagod.rocinante` | PASS | 23 (3/8) | 81.2 | 1/2 | ok | – |
| 13 | Veto | `com.quantum_prof.vtscansuite` | PASS | 14 (1/3) | 79.3 | 1/1 | ok | – |
| 14 | Tally | `app.tally.expenses` | PASS | 20 (2/4) | 78.8 | 1/3 | ok | – |
| 15 | FPS Meter | `com.rdevzph.fpsmeter` | PASS | 19 (0/5) | 73.2 | 1/2 | ok | – |
| 16 | Slate | `com.braniik.slate` | PASS | 15 (0/2) | 71.7 | 1/1 | ok | – |
| 17 | Since Us | `app.sinceus` | PASS | 21 (1/6) | 79.1 | 1/4 | ok | – |
| 18 | Libre SMS Backup | `com.ashkanrafiee.libresmsbackup` | PASS | 16 (0/4) | 71.8 | 1/2 | ok | – |
| 19 | Booming Music | `com.mardous.booming` | PASS | 22 (2/8) | 81.2 | 5/13 | ok | – |
| 20 | Tokn - MFA / 2FA authenticator | `me.diamondforge.tokn` | PASS | 26 (2/13) | 82.4 | 1/1 | ok | – |
| 21 | Tirailleur | `com.bupkis.tirailleur` | PASS | 20 (0/6) | 73.5 | 1/1 | ok | – |
| 22 | Chequeen: Chess Logic Puzzle | `com.sidhant.chequeen` | PASS | 18 (1/3) | 77.4 | 1/2 | ok | – |
| 23 | PiPixiv | `com.mrl.pixiv` | PASS | 30 (5/12) | 82.5 | 1/1 | ok | – |
| 24 | Life Dashboard | `com.owen282000.lifedashboard` | PASS | 21 (3/8) | 81.9 | 3/5 | ok | – |
| 25 | Universal Installer | `app.pwhs.universalinstaller` | PASS | 30 (3/14) | 82.4 | 6/37 | ok | – |
| 26 | HyleX (Entropy / Hyle 7) | `de.jepfa.hyle_x` | PASS | 21 (1/7) | 79.3 | 1/3 | ok | – |
| 27 | Matrix Rain Live Wallpaper | `app.matrixrain` | PASS | 15 (0/3) | 70.9 | 2/2 | ok | – |
| 28 | Petals: Cannabis Use Tracker | `br.com.colman.petals` | PASS | 21 (1/6) | 78.9 | 1/3 | ok | – |
| 29 | GeoTag Camera | `com.geotagcamera.geotagginglocationonphoto` | PASS | 23 (2/10) | 81.6 | 1/1 | ok | – |
| 30 | Dacit | `org.kristbaum.dacit` | PASS | 17 (0/2) | 71.8 | 2/4 | ok | – |
| 31 | Cyclic Alarms | `com.beemasfincon.cyclicalarms` | PASS | 16 (0/5) | 74.1 | 1/1 | ok | – |
| 32 | TabGreater | `com.neatcode.tabgreater` | PASS | 24 (3/8) | 80.8 | 2/4 | ok | – |
| 33 | ownCloud | `com.owncloud.android` | PASS | 25 (2/11) | 81.6 | 3/22 | ok | – |
| 34 | Agendula: Tasks | `de.jeanlucmakiola.agendula` | PASS | 20 (2/6) | 80.4 | 4/8 | ok | – |
| 35 | Scrubby: Robot Vacuum | `app.scrubby.scrubby` | PASS | 16 (1/3) | 78.0 | 1/1 | ok | – |
| 36 | LinkLift | `com.rjnsdev.linklift.app` | PASS | 21 (1/7) | 79.9 | 1/2 | ok | – |
| 37 | BeeCount Knitting Counter | `com.knirirr.beecount` | PASS | 22 (1/9) | 79.7 | 1/9 | ok | – |
| 38 | 40C3 Schedule | `info.metadude.android.congress.schedule` | PASS | 16 (2/6) | 81.5 | 1/8 | ok | – |
| 39 | Jotdown | `br.com.jotdown` | PASS | 27 (3/12) | 82.2 | 1/2 | ok | – |
| 40 | Nudge | `dev.astraedus.nudge` | PASS | 18 (1/6) | 79.3 | 1/8 | ok | – |
| 41 | Coppelia | `com.matelsky.coppelia` | PASS | 19 (1/5) | 78.5 | 1/2 | ok | – |
| 42 | KyuubiMask - Privacy First | `com.rtneg.kyuubimask` | PASS | 16 (0/3) | 70.8 | 1/4 | ok | – |
| 43 | Dispensa: Pantry & Expiry | `eu.frigo.dispensa` | PASS | 21 (2/10) | 82.0 | 2/12 | ok | – |
| 44 | SecondsClock | `uk.co.yahoo.p1rpp.secondsclock` | PASS | 18 (1/5) | 78.7 | 1/6 | ok | – |
| 45 | Guandan 掼蛋 | `page.codeberg.lanticy.guandan` | PASS | 15 (0/2) | 69.8 | 1/1 | ok | – |
| 46 | Where | `net.af0.where` | PASS | 25 (3/10) | 81.6 | 1/3 | ok | – |
| 47 | PageDrop | `app.pagedrop` | PASS | 23 (3/9) | 81.6 | 1/1 | ok | – |
| 48 | Discuz Hub | `com.kidozh.discuzhub.fdroid` | PASS | 23 (2/12) | 82.1 | 2/26 | ok | – |
| 49 | OTG Master | `app.fayaz.otgmaster` | PASS | 24 (2/8) | 79.9 | 1/3 | ok | – |
| 50 | Cobalt | `com.hanan_bhatti.cobalt` | PASS | 23 (3/9) | 82.1 | 4/6 | ok | – |
| 51 | RepoStore | `com.samyak.repostore` | PASS | 23 (2/11) | 81.8 | 1/1 | ok | – |
| 52 | Runny: Pixel Endless Runner | `com.sidhant.runny` | PASS | 19 (1/3) | 77.4 | 1/2 | ok | – |
| 53 | Working Time Account | `askanimus.arbeitszeiterfassung2` | PASS | 21 (1/9) | 80.3 | 3/10 | ok | – |
| 54 | Voice Keyboard | `com.tyraen.voicekeyboard` | PASS | 19 (1/8) | 81.1 | 3/7 | ok | – |
| 55 | Elite Memo Pro | `com.deepanjanxyz.notepad` | PASS | 25 (2/9) | 79.9 | 2/2 | ok | – |
| 56 | Hermes Mobile | `com.m57.hermescontrol` | PASS | 25 (3/10) | 82.4 | 9/12 | ok | – |
| 57 | Droidrops | `com.droidrops.app` | PASS | 23 (3/8) | 81.3 | 2/3 | ok | – |
| 58 | Gridlink Mail | `app.gridlink` | PASS | 29 (2/14) | 81.8 | 5/6 | ok | – |
| 59 | Tuner | `de.moekadu.tuner` | PASS | 21 (1/7) | 79.1 | 1/1 | ok | – |
| 60 | Starting Line — 5K & 10K Runs | `com.hackerapps.c2k` | PASS | 21 (0/6) | 73.5 | 1/1 | ok | – |
| 61 | Unciv | `com.unciv.app` | PASS | 28 (2/10) | 80.8 | 2/2 | ok | – |
| 62 | Nightblast | `com.hazelhope.dubster.nightblast` | PASS | 23 (1/9) | 79.9 | 1/2 | ok | – |
| 63 | Randomix - Decision Maker | `com.minar.randomix` | PASS | 16 (1/4) | 78.7 | 1/2 | ok | – |
| 64 | MetroVault | `com.gorunjinian.metrovault` | PASS | 23 (2/6) | 79.1 | 1/2 | ok | – |
| 65 | Crate | `com.megamaced.crate` | PASS | 22 (3/7) | 81.1 | 1/3 | ok | – |
| 66 | Zazen Meditation Timer | `at.priv.graf.zazentimer` | PASS | 22 (1/8) | 79.4 | 1/2 | ok | – |
| 67 | Battery Monitor | `codes.swistak.batterymonitor` | PASS | 20 (1/7) | 79.6 | 2/7 | ok | – |
| 68 | Pinyin Web & EPUB and topolects | `org.ucam.ssb22.pinyinfdroid` | PASS | 22 (1/5) | 77.9 | 1/1 | ok | – |
| 69 | Forkyz | `app.crossword.yourealwaysbe.forkyz` | PASS | 23 (1/9) | 79.9 | 2/2 | ok | – |
| 70 | Skysparkle DNS | `cc.skysparkle.sparkledns` | PASS | 22 (2/5) | 79.4 | 1/1 | ok | – |
| 71 | MedTimer: Med & Pill Reminder | `com.futsch1.medtimer` | PASS | 22 (2/8) | 80.2 | 2/4 | ok | – |
| 72 | OctoLab | `com.secninjaz.octolab` | PASS | 26 (4/10) | 81.8 | 2/67 | ok | – |
| 73 | OnePlus Flash Control | `com.bartixxx.opflashcontrol` | PASS | 17 (1/5) | 79.4 | 5/5 | ok | – |
| 74 | Arcticons Day & Night | `com.donnnno.arcticons.daynight` | PASS | 20 (2/10) | 82.4 | 1/3 | ok | – |
| 75 | ImgEdt | `com.imgedt.app` | PASS | 18 (0/6) | 74.2 | 2/5 | ok | – |
| 76 | Shopping List Calculator | `io.github.buildsbyben.shoppinglistcalc` | PASS | 16 (0/2) | 69.9 | 1/2 | ok | – |
| 77 | Open Secret Santa | `com.bombfork.opensecretsanta` | PASS | 17 (1/6) | 79.1 | 1/1 | ok | – |
| 78 | Storii - audiobookshelf client | `com.likhithpraveenk.storii` | PASS | 19 (1/6) | 79.7 | 1/2 | ok | – |
| 79 | Rush: Lyrics, Karaoke & Cards | `com.shub39.rush` | PASS | 22 (1/7) | 80.0 | 1/1 | ok | – |
| 80 | VolumeLockr | `com.klee.volumelockr` | PASS | 18 (2/7) | 80.3 | 1/2 | ok | – |
| 81 | DPIMech | `io.github.halilkhrmn.dpimech` | PASS | 18 (1/4) | 78.1 | 3/4 | ok | – |
| 82 | Drift // Audio | `io.github.probably_oxy.drift` | PASS | 22 (1/9) | 80.1 | 1/1 | ok | – |
| 83 | Muajjin | `org.muslimtechnician.muajjin` | PASS | 22 (2/9) | 80.7 | 1/1 | ok | – |
| 84 | SyncRecord | `app.mcevoy.syncrecordapp` | PASS | 20 (1/6) | 79.7 | 1/2 | ok | – |
| 85 | Lampan | `com.egron.lampan` | PASS | 22 (1/8) | 79.5 | 1/1 | ok | – |
| 86 | FossWallet | `nz.eloque.foss_wallet` | PASS | 23 (2/11) | 82.1 | 1/2 | ok | – |
| 87 | Fluffy | `app.fluffy` | PASS | 25 (3/11) | 82.2 | 7/7 | ok | – |
| 88 | BombVault | `bombvault.halleluja.design` | PASS | 18 (2/5) | 80.9 | 1/1 | ok | – |
| 89 | Bondwidth | `com.phonepvr.friends` | PASS | 26 (2/14) | 82.3 | 1/4 | ok | – |
| 90 | Shattered Pixel Dungeon | `com.shatteredpixel.shatteredpixeldungeon` | PASS | 15 (0/3) | 73.3 | 1/2 | ok | – |
| 91 | Daily You | `com.demizo.daily_you` | PASS | 23 (1/10) | 80.8 | 1/2 | ok | – |
| 92 | MeteoCompare | `com.meteocompare.app` | PASS | 24 (2/8) | 80.3 | 2/5 | ok | – |
| 93 | J2ME Loader | `ru.playsoftware.j2meloader` | PASS | 22 (3/9) | 82.2 | 2/12 | ok | – |
| 94 | Ricochlime | `com.adilhanney.ricochlime` | PASS | 18 (1/3) | 77.9 | 1/1 | ok | – |
| 95 | Acutis: Parental Control | `com.acutis.firewall` | PASS | 19 (2/4) | 78.8 | 1/3 | ok | – |
| 96 | Freqcast | `com.freqcast` | PASS | 25 (2/9) | 81.1 | 3/10 | ok | – |
| 97 | CloudSound - SoundCloud facilitator for Podcini.A | `ac.amalfi.cloudsound` | PASS | 12 (1/3) | 79.8 | 1/1 | ok | – |
| 98 | openCook | `com.food.opencook` | PASS | 24 (2/7) | 80.5 | 1/1 | ok | – |
| 99 | Kalimory | `io.github.wildebeast2521.kalimory` | PASS | 21 (0/6) | 73.6 | 1/1 | ok | – |
| 100 | Supertonic TTS | `com.brahmadeo.supertonic.tts` | PASS | 22 (3/7) | 80.3 | 4/11 | ok | – |

## Failures

None — every catalog APK passed all four stages.

APK cache: `benchmarks/real100/cache/` (gitignored, SHA-verified; delete to reclaim disk — the runner re-downloads).
