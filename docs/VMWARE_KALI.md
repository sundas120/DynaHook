# DynaHook VMware Kali par chalana / Running DynaHook in VMware Kali

Masla aksar ye hota hai: Kali VMware ke andar hai, aur Android emulator ko
nested virtualization (KVM) chahiye. Agar VMware mein VT-x/AMD-V virtualize
off hai to `/dev/kvm` nahi banta aur emulator boot nahi hota.

## 1. VMware settings (sirf tum kar sakte ho)

1. Kali VM ko **Shut Down** karo (suspend nahi, proper shutdown).
2. VMware mein VM select karo → **VM → Settings**.
3. **Processors**: Number of processors ≥ 2, cores ≥ 4 total.
   **"Virtualize Intel VT-x/EPT or AMD-V/RVI"** par tick lagao.
   (Screenshot description: Processors page ke neechay "Virtualization
   engine" section mein ye checkbox hota hai.)
4. **Memory**: kam az kam **8 GB** (8192 MB) do.
5. **Display**: "Accelerate 3D graphics" on kar do (optional).
6. OK → VM dobara start karo.

Agar checkbox grey/disabled hai: host PC ke BIOS mein VT-x/AMD-V on karo,
aur Windows par Hyper-V / Core Isolation (Memory Integrity) off karo,
warna VMware nested virtualization nahi de sakta.

## 2. Kali ke andar commands

```bash
git clone https://github.com/sundas120/DynaHook.git
cd DynaHook
./install.sh --with-emulator
sudo modprobe kvm_intel    # AMD CPU ho to: sudo modprobe kvm_amd
sudo usermod -aG kvm $USER
# log out, dobara log in (group ke liye lazmi)
ls -l /dev/kvm
dynahook emulator --doctor
dynahook emulator --apk app.apk
# browser: http://127.0.0.1:8765
```

Doctor mein `virtualization (vmware)`, `kvm OK`, `cpu-vmx-svm OK` aana chahiye.

## 3. Agar KVM phir bhi na mile — software mode

```bash
dynahook emulator --software --apk app.apk
```

Ye `-accel off -gpu swiftshader_indirect` ke sath software emulation hai:
boot 5–15 minute lag sakta hai, UI slow hoga, lekin chalega. KVM na ho to
`dynahook emulator` khud bhi software mode par chala jata hai, hard fail nahi karta.

## 3b. Emulator RAM / processors setup (minimum 3 GB + 2 cores)

Setup ke doran (`./install.sh --with-emulator` ya pehli dafa
`dynahook emulator`) host ki RAM/cores dikha kar poocha jata hai emulator
ko kitni RAM aur kitne processors dein. Choice
`~/.dynahook/config.json` mein save hoti hai, AVD `config.ini` mein
`hw.ramSize` / `hw.cpu.ncore` set hota hai, aur boot par
`-memory` / `-cores` flags lagte hain. Console ke Session status panel
mein allocated RAM/cores dikhte hain.

| Cheez | Minimum | Recommended |
|---|---|---|
| Emulator RAM | **3 GB** (3072 MB) | 4 GB |
| Emulator processors/cores | **2** | 4 |
| Kali VMware VM RAM | 5 GB | **8 GB** |
| Kali VMware VM processors | 3 cores | **4 cores** |

VM ko kam az kam **8 GB RAM + 4 processors** do taake emulator ko
3 GB + 2 cores mil sakein. Doctor (`dynahook emulator --doctor`) host
RAM/cores check karke exact fix batata hai agar kam hon.

```bash
dynahook emulator --setup                 # RAM/cores dobara choose karo
dynahook emulator --ram 4096 --cores 4    # MB mein
dynahook emulator --ram 4GB --cores 4     # GB mein bhi chalega
```

3 GB / 2 cores se kam doge to minimum set ho jayega warning ke sath;
host se zyada doge to host ke liye 2 GB / 1 core reserve karke had lag
jayegi. Emulator pehle se chal raha ho to nayi RAM/cores aglay boot par
apply honge.

## 4. Common errors aur fix

| Error | Wajah | Fix |
|---|---|---|
| `x86_64 emulation currently requires hardware acceleration` | Nested virt off, /dev/kvm nahi | Step 1 VMware tick + restart, ya `--software` |
| `Failed to open /dev/kvm: Permission denied` | User kvm group mein nahi | `sudo usermod -aG kvm $USER`, log out/in |
| `PANIC: Cannot find AVD system path` / `Unknown AVD name` | AVD/image missing | `./install.sh --with-emulator` dobara chalao |
| Emulator window black / slow | GPU accel nahi | Software mode, ya console page use karo `--headless` |
| `adb: device offline` | Emulator abhi boot ho raha | 2–5 min wait, `adb devices` check karo |
| Java/sdkmanager error | JDK missing | `sudo apt install default-jre-headless` |

## 5. Check list

```bash
systemd-detect-virt        # vmware aana chahiye
grep -E 'vmx|svm' /proc/cpuinfo | head -1
ls -l /dev/kvm
free -h                    # RAM >= 8GB VM ko di ho
dynahook emulator --doctor
```
