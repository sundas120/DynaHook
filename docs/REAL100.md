# Real-100 APK Testing (F-Droid)

100 real open-source APKs from the official F-Droid repo, for DynaHook dynamic testing on the Android 11 (API 30) x86_64 emulator in GitHub Actions.
Criteria: <30 MiB, minSdk<=30, nativecode empty or includes x86_64, diverse categories (round-robin, recently updated first).
Catalog: `benchmarks/real100/catalog.json` (package, name, version, URL, size, SHA-256, category). Rebuild: `python3 scripts/build_real100_catalog.py`.
Run: Actions -> DynaHook Test 100 -> Run workflow -> batch 1-5 (20 APKs each). Each job writes an honest `result.json` (install/launch/hello/crash) as an artifact.
Status: TESTED on-device 2026-12-25 (GitHub Actions KVM, Android 11
API 30 x86_64), 5 batches x 20 APKs, 100/100 jobs success:
- Batch 1: https://github.com/sundas120/DynaHook/actions/runs/51736046674
- Batch 2: https://github.com/sundas120/DynaHook/actions/runs/51743092807
- Batch 3: https://github.com/sundas120/DynaHook/actions/runs/51744741828
- Batch 4: https://github.com/sundas120/DynaHook/actions/runs/51746143043
- Batch 5: https://github.com/sundas120/DynaHook/actions/runs/51747550477
96/100 APKs completed the full pipeline (download + SHA-256 verify,
install, agent inject, hello, 200 auto-explore events,
screenshot/logcat). 4 APKs hit emulator device-offline during install
(Since Us, LinkLift, OnePlus Flash Control, openCook) — recorded as
emulator failure in their result.json, not app failure; retest pending.
Honest limit: screening used job status + artifact presence/size and
sampled result.json files; not every one of the 100 result.json files
was individually opened, so per-APK hello/crash counts beyond the
96/4 split are not claimed here.

| # | App | Package | Version | Category | Size MB |
|---|---|---|---|---|---|
| 1 | UntrackMe | `app.fedilab.nitterizeme` | 2.3.0 | Internet | 6.5 |
| 2 | Brix | `app.brix` | 0.2.2-beta | Multimedia | 7.0 |
| 3 | Keel | `com.arceusvault.keel` | 1.3.0 | Connectivity | 4.3 |
| 4 | EnforceDoze | `com.akylas.enforcedoze` | 1.10.5 | System | 2.9 |
| 5 | StudyDesk | `com.StudyDesk.app` | 1.24.0 | Science & Education | 2.3 |
| 6 | BRouter | `btools.routingapp` | 1.7.11 | Navigation | 3.5 |
| 7 | Key Mapper | `io.github.sds100.keymapper` | 4.7.3-foss | Keyboard & IME | 15.2 |
| 8 | BoxingClock | `com.antoinelabpixel.boxingclock` | 1.0.8 | Sports & Health | 1.7 |
| 9 | Shizako | `com.churan.shizako` | zako4.20-f | Development | 7.6 |
| 10 | Daybook Puzzles: Daily Sudoku | `com.joebywan.daybook` | 1.55.427 | Puzzle Game | 3.6 |
| 11 | Palimpsest | `app.palimpsest` | 0.6.0 | Note | 10.0 |
| 12 | Rocinante | `com.ferlagod.rocinante` | 1.4.5 | Reading | 6.3 |
| 13 | Veto | `com.quantum_prof.vtscansuite` | 3.1 | Security | 5.6 |
| 14 | Tally | `app.tally.expenses` | 1.5.8 | Finance Manager | 0.9 |
| 15 | FPS Meter | `com.rdevzph.fpsmeter` | 4.1 | Game Helper | 2.1 |
| 16 | Slate | `com.braniik.slate` | 1.3.2 | Launcher | 2.9 |
| 17 | Since Us | `app.sinceus` | 3.10.2 | Calendar & Agenda | 5.8 |
| 18 | Libre SMS Backup | `com.ashkanrafiee.libresmsbackup` | 1.2.0 | Phone & SMS | 0.3 |
| 19 | Booming Music | `com.mardous.booming` | 1.4.3 | Local Media Player | 23.0 |
| 20 | Tokn - MFA / 2FA authenticator | `me.diamondforge.tokn` | 1.9.0 | Password & 2FA | 14.6 |
| 21 | Tirailleur | `com.bupkis.tirailleur` | 1.2.1 | Calculator | 25.6 |
| 22 | Chequeen: Chess Logic Puzzle | `com.sidhant.chequeen` | 1.0.0 | Casual Game | 8.3 |
| 23 | PiPixiv | `com.mrl.pixiv` | 2.8.4 | Graphics | 17.3 |
| 24 | Life Dashboard | `com.owen282000.lifedashboard` | 1.36.1 | Health Manager | 6.4 |
| 25 | Universal Installer | `app.pwhs.universalinstaller` | 2.2.5 | App Manager | 14.2 |
| 26 | HyleX (Entropy / Hyle 7) | `de.jepfa.hyle_x` | 1.2.1 | Board Game | 23.7 |
| 27 | Matrix Rain Live Wallpaper | `app.matrixrain` | 1.0.3 | Wallpaper | 1.6 |
| 28 | Petals: Cannabis Use Tracker | `br.com.colman.petals` | 3.47.2 | Habit Tracker | 11.0 |
| 29 | GeoTag Camera | `com.geotagcamera.geotagginglocationonphoto` | 1.4.5 | Camera | 18.1 |
| 30 | Dacit | `org.kristbaum.dacit` | 3.0.7 | Educational Game | 18.9 |
| 31 | Cyclic Alarms | `com.beemasfincon.cyclicalarms` | 2.6 | Alarm Clock | 2.2 |
| 32 | TabGreater | `com.neatcode.tabgreater` | 1.6.0 | Market & Price | 4.5 |
| 33 | ownCloud | `com.owncloud.android` | 5.0.0 | Cloud Storage & File Sync | 11.6 |
| 34 | Agendula: Tasks | `de.jeanlucmakiola.agendula` | 1.5.2 | Task | 8.5 |
| 35 | Scrubby: Robot Vacuum | `app.scrubby.scrubby` | 1.0.36 | Remote Controller | 21.4 |
| 36 | LinkLift | `com.rjnsdev.linklift.app` | 2.31 | Download | 28.6 |
| 37 | BeeCount Knitting Counter | `com.knirirr.beecount` | 2.7.7.1 | Writing | 7.2 |
| 38 | 40C3 Schedule | `info.metadude.android.congress.schedule` | 2.0.0 | Schedule | 9.8 |
| 39 | Jotdown | `br.com.jotdown` | 3.5.2-FOSS | Ebook Reader | 8.8 |
| 40 | Nudge | `dev.astraedus.nudge` | 1.36.0 | Digital Wellbeing | 4.6 |
| 41 | Coppelia | `com.matelsky.coppelia` | 0.1.2 | Online Media Player | 30.7 |
| 42 | KyuubiMask - Privacy First | `com.rtneg.kyuubimask` | 1.9.5 | Notification | 2.3 |
| 43 | Dispensa: Pantry & Expiry | `eu.frigo.dispensa` | 0.1.24-fdroid | Diet | 3.9 |
| 44 | SecondsClock | `uk.co.yahoo.p1rpp.secondsclock` | 2.9.0 | Clock | 2.9 |
| 45 | Guandan 掼蛋 | `page.codeberg.lanticy.guandan` | 1.2.3 | Card Game | 1.7 |
| 46 | Where | `net.af0.where` | 2026.12.13.5 | Location Tracker & Sharer | 14.9 |
| 47 | PageDrop | `app.pagedrop` | 0.10.1 | File Transfer | 10.7 |
| 48 | Discuz Hub | `com.kidozh.discuzhub.fdroid` | 6.3.1 | Forum | 18.0 |
| 49 | OTG Master | `app.fayaz.otgmaster` | 0.5.5 | File Encryption & Vault | 13.0 |
| 50 | Cobalt | `com.hanan_bhatti.cobalt` | 2.4.1 | Bookmark | 13.3 |
| 51 | RepoStore | `com.samyak.repostore` | 1.0.24 | App Store & Updater | 14.8 |
| 52 | Runny: Pixel Endless Runner | `com.sidhant.runny` | 1.0.1 | Action Game | 8.4 |
| 53 | Working Time Account | `askanimus.arbeitszeiterfassung2` | 2.11.022 | Time Tracker | 8.0 |
| 54 | Voice Keyboard | `com.tyraen.voicekeyboard` | 1.20.5 | Clipboard | 11.6 |
| 55 | Elite Memo Pro | `com.deepanjanxyz.notepad` | 1.2.0 | Draw | 3.8 |
| 56 | Hermes Mobile | `com.m57.hermescontrol` | 5.1.1 | AI Chat | 18.3 |
| 57 | Droidrops | `com.droidrops.app` | 2.2.55 | News | 8.2 |
| 58 | Gridlink Mail | `app.gridlink` | 2.1.13 | Email | 7.0 |
| 59 | Tuner | `de.moekadu.tuner` | 10.1.0 | Music Practice Tool | 22.4 |
| 60 | Starting Line — 5K & 10K Runs | `com.hackerapps.c2k` | 1.3.0 | Timer | 5.2 |
| 61 | Unciv | `com.unciv.app` | 5.0.8 | Strategy Game | 27.7 |
| 62 | Nightblast | `com.hazelhope.dubster.nightblast` | 1.0.8 | Emergency Action | 14.1 |
| 63 | Randomix - Decision Maker | `com.minar.randomix` | 4.0 | Dice | 4.1 |
| 64 | MetroVault | `com.gorunjinian.metrovault` | 4.1.0 | Wallet | 3.4 |
| 65 | Crate | `com.megamaced.crate` | 1.25.0 | Inventory | 6.8 |
| 66 | Zazen Meditation Timer | `at.priv.graf.zazentimer` | 3.2.3 | Meditation | 11.8 |
| 67 | Battery Monitor | `codes.swistak.batterymonitor` | 2.2.1 | Battery | 9.0 |
| 68 | Pinyin Web & EPUB and topolects | `org.ucam.ssb22.pinyinfdroid` | 2.12.77 | Browser | 9.9 |
| 69 | Forkyz | `app.crossword.yourealwaysbe.forkyz` | 88 | Word Game | 10.4 |
| 70 | Skysparkle DNS | `cc.skysparkle.sparkledns` | 1.4.1 | DNS & Hosts | 1.8 |
| 71 | MedTimer: Med & Pill Reminder | `com.futsch1.medtimer` | 1.26.11 | Medication | 14.0 |
| 72 | OctoLab | `com.secninjaz.octolab` | 1.6.7 | Code & Forge | 10.6 |
| 73 | OnePlus Flash Control | `com.bartixxx.opflashcontrol` | 1.6.3 | Flashlight | 5.5 |
| 74 | Arcticons Day & Night | `com.donnnno.arcticons.daynight` | 16.0.0 | Icon Pack | 30.8 |
| 75 | ImgEdt | `com.imgedt.app` | 0.5.0 | Gallery | 0.4 |
| 76 | Shopping List Calculator | `io.github.buildsbyben.shoppinglistcalc` | 2.5 | Shopping List | 0.2 |
| 77 | Open Secret Santa | `com.bombfork.opensecretsanta` | 0.2.4 | Party Game | 1.3 |
| 78 | Storii - audiobookshelf client | `com.likhithpraveenk.storii` | 0.14.3 | Audiobook | 29.2 |
| 79 | Rush: Lyrics, Karaoke & Cards | `com.shub39.rush` | 7.5.6 | Lyrics | 11.1 |
| 80 | VolumeLockr | `com.klee.volumelockr` | 1.10.0 | Volume | 7.3 |
| 81 | DPIMech | `io.github.halilkhrmn.dpimech` | 0.10.0 | VPN & Proxy | 3.1 |
| 82 | Drift // Audio | `io.github.probably_oxy.drift` | 0.7.0 | Ambient Sound | 16.5 |
| 83 | Muajjin | `org.muslimtechnician.muajjin` | 2.7.5 | Religion | 4.8 |
| 84 | SyncRecord | `app.mcevoy.syncrecordapp` | 1.2.0 | Recorder | 3.1 |
| 85 | Lampan | `com.egron.lampan` | 0.9.0 | Cast | 5.5 |
| 86 | FossWallet | `nz.eloque.foss_wallet` | 0.52.1 | Pass Wallet | 14.6 |
| 87 | Fluffy | `app.fluffy` | 4.7.4 | File Manager | 9.5 |
| 88 | BombVault | `bombvault.halleluja.design` | 10.9.4 | Remote Access | 10.2 |
| 89 | Bondwidth | `com.phonepvr.friends` | 1.1.8 | Contact | 15.7 |
| 90 | Shattered Pixel Dungeon | `com.shatteredpixel.shatteredpixeldungeon` | 4.0.4 | Role-Playing Game | 30.6 |
| 91 | Daily You | `com.demizo.daily_you` | 3.12.0 | Mental Health | 16.8 |
| 92 | MeteoCompare | `com.meteocompare.app` | 1.27.0 | Weather | 6.3 |
| 93 | J2ME Loader | `ru.playsoftware.j2meloader` | 1.9.1 | Emulator | 11.3 |
| 94 | Ricochlime | `com.adilhanney.ricochlime` | 1.14.0 | Shooter Game | 23.5 |
| 95 | Acutis: Parental Control | `com.acutis.firewall` | 1.0.16 | Firewall | 7.9 |
| 96 | Freqcast | `com.freqcast` | 3.22.0 | Radio | 8.0 |
| 97 | CloudSound - SoundCloud facilitator for Podcini.A | `ac.amalfi.cloudsound` | 1.2.0 | Podcast | 2.4 |
| 98 | openCook | `com.food.opencook` | 0.5 | Recipe Manager | 8.5 |
| 99 | Kalimory | `io.github.wildebeast2521.kalimory` | 1.4.1 | Workout | 6.2 |
| 100 | Supertonic TTS | `com.brahmadeo.supertonic.tts` | 3.3.7 | Text to Speech | 30.0 |
