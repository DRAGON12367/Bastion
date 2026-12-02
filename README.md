<p align="center">
  <img src="docs/hero.svg" alt="Bastion: your PC's own defence grid" width="100%">
</p>

<p align="center">
  <a href="https://github.com/DRAGON12367/Bastion/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/DRAGON12367/Bastion?style=for-the-badge&color=0a6f8f&labelColor=06141c&label=release"></a>
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/license-MIT-3fd8ff?style=for-the-badge&labelColor=06141c"></a>
  <img alt="Windows 10 and 11" src="https://img.shields.io/badge/Windows-10%20%7C%2011-3fd8ff?style=for-the-badge&labelColor=06141c">
  <img alt="Android 6 and newer" src="https://img.shields.io/badge/Android-6%2B%20%C2%B7%20TV-7cf0c8?style=for-the-badge&labelColor=06141c">
  <img alt="No telemetry" src="https://img.shields.io/badge/telemetry-none-7cf0c8?style=for-the-badge&labelColor=06141c">
</p>

<p align="center">
  <a href="https://github.com/DRAGON12367/Bastion/releases/latest/download/Bastion-Setup.exe"><img alt="Download for Windows" src="docs/download-windows.svg" width="340"></a>
  &nbsp;
  <a href="https://github.com/DRAGON12367/Bastion/releases/latest/download/Bastion-Android.apk"><img alt="Download for Android" src="docs/download-android.svg" width="340"></a>
</p>
<p align="center"><b>Free forever</b> · no account · no ads · <a href="https://github.com/DRAGON12367/Bastion/releases/latest">checksums for every file</a></p>

---

## Antivirus asks one question. Bastion asks the next one.

Most antivirus asks **"is this file known to be bad?"** Bastion asks that too, with its own engine. But new malware is, by definition, not known yet.

So Bastion also watches for the things malware has to **do** to work, whether anyone has seen it before or not:

> 🧊 **It froze before it could act.** A program launched from Downloads is paused the instant it starts and only released once it checks out.<br>
> 📡 **It phoned home like a clock.** A hidden program contacting the same server every 60 seconds looks like a remote-control trojan, so Bastion flags it.<br>
> 🪤 **It touched the bait.** Ransomware has to encrypt files. Bastion hides decoy files in your folders and notices within seconds when one is changed.<br>
> 🎥 **It turned on the camera.** An unsigned program using your webcam or microphone is flagged straight away.<br>
> 🧩 **It hid in plain sight.** A program that isn't in the process list, a driver with known holes, a fake Windows DLL next to an honest program.

When it acts, it **freezes rather than kills**: nothing is lost, and **you** decide whether to resume or end it.

<p align="center"><img src="docs/attack.svg" alt="Timeline: a fake game hack is frozen on launch, taken apart, scanned in memory, caught checking in, and cut off from the network" width="100%"></p>

## See it

<table>
  <tr>
    <td width="50%"><img src="docs/screen-protection.png" alt="Protection dashboard with a frozen program"><br><sub><b>Protection.</b> 16 guards, live telemetry, a threat radar and a frozen program waiting for your decision.</sub></td>
    <td width="50%"><img src="docs/screen-scan.png" alt="Full scan results with plain-language reasons"><br><sub><b>Scan.</b> Its own multi-threaded engine. Every verdict says why in plain words, and "unconfirmed" means unconfirmed.</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/screen-ai.png" alt="Local AI explaining an alert"><br><sub><b>AI, on your PC.</b> Optional local model explains alerts. It can raise an alarm, but it can never switch protection off.</sub></td>
    <td width="50%"><img src="docs/screen-hardening.png" alt="Hardening page"><br><sub><b>Hardening.</b> Optional: switches on Windows' own protections that ship turned off. One click on, one click to undo.</sub></td>
  </tr>
</table>
<p align="center"><sub>Screenshots use made-up demo data.</sub></p>

## One program, every layer

Bastion is its own protection with its own engine. It doesn't need another antivirus, and it doesn't fight one if you have it.

| Layer | What it catches |
|---|---|
| 🔎 **Known-malware engine** | Public malware hash lists, 5,000+ YARA signatures, archives opened in memory, documents with macros, scripts, shortcuts, disc images, hidden file streams |
| 🧊 **Freeze on launch** | Programs started from Downloads or Temp are paused the instant they start and only released once checked |
| 🧠 **Memory scan** | Packed malware that only shows itself once running: new unsigned programs are scanned in memory 8 s after launch |
| 🪤 **Ransomware tripwires** | Hidden bait files and mass file changes; the program writing hardest is frozen |
| 📡 **Command-and-control hunting** | Hidden programs calling home like a clock (beacons), random-domain hunting (DGA), miners, worm-like network sweeps |
| 🎥 **Spy watch** | Unsigned programs using your webcam or microphone, hidden programs talking to the internet |
| 🧩 **Rootkit and driver checks** | Processes hidden from Windows, drivers with known holes (LOLDrivers), fake Windows DLLs next to honest programs |
| 🔥 **Firewall cut-off** | A caught program is blocked in and out within seconds (optional helper, add-only) |
| 🎣 **Phishing guard** | Known phishing sites you open in Edge, Chrome, Brave or Firefox, and links you paste to check |
| 🔒 **Self-protection** | Other programs can't end, freeze or inject into Bastion; changed settings are put back within 5 s |
| ✨ **Local AI (optional)** | Explains alerts in plain words; it can raise an alarm, never switch protection off |

**Works with whatever you have.** Windows' built-in antivirus, another antivirus, or none: all of Bastion's guards run the same. If Windows' built-in protections are there, Bastion can also switch on their stronger layers (attack-surface rules, network protection, strict cloud blocking) and use them as a second opinion. That's optional, never required.

<details>
<summary><b>All 16 guards, and what each one watches</b></summary>

| Guard | Watches | When |
|---|---|---|
| **Files** | New downloads and documents: hash lists, signatures, archives opened in memory | As they land |
| **Programs** | Every new process; fake CAPTCHA "press Win+R" attacks, DLL side-loading, memory signatures | 4× a second |
| **Ransomware** | Hidden bait files and mass file changes; freezes the fastest writer | Every 2 s |
| **Startup** | Run keys, scheduled tasks, services, start-up folders against a baseline | Every 45 s |
| **Network** | Connections to known malware servers | Every 10 s |
| **USB drives** | Autorun tricks and malware on plugged-in drives | Within 3 s of plugging in |
| **Built-in AV** | Windows' own antivirus as an optional extra layer: its state, its scans | Every 10 min |
| **RAT** | Hidden programs talking out, odd ports, webcam and microphone use | Every 15 s |
| **Rootkit** | Hidden processes, vulnerable drivers (LOLDrivers list) | Every minute |
| **Firewall** | Firewall switched off, new allow rules, DNS hijacks, beacons, miners, worm-like sweeps | Every 3 s |
| **DNS** | Which program looks up which site; known-bad domains; random-name (DGA) hunting | Every 5 s (with the firewall helper) |
| **Self-protection** | Bastion's own settings and process: put back if anything else changes them | Every 5 s |
| **AI** | Explains alerts with a local model (optional) | When there is an alert |
| **Scanner** | Daily scan with Bastion's own engine; locked files go to Windows' built-in scanner when it's there | Daily, when idle |
| **Web** | Pages opened in your browsers against phishing lists | Every 30 s |
| **Updates** | New Bastion versions, verified by checksum, cleans up old installers | Daily |

</details>

## Private by design

- **No account, no ads, no tracking.** Nothing about you, your files or your browsing leaves your PC or phone.
- **No listening ports.** Bastion never opens a door for anyone to connect in.
- **It downloads only public block lists** (malware hashes, phishing sites, YARA signatures) and asks GitHub whether a newer Bastion exists.
- **Its AI runs on your own machine** (via [Ollama](https://ollama.com)), and is built so a malicious file can't talk it into trusting anything: it can only *raise* alerts.
- **Open source, MIT license.** Every line is here to read. See [PRIVACY.md](PRIVACY.md).

## Install in 3 steps

**Windows**
1. Click **Download for Windows** above.
2. Open `Bastion-Setup.exe`. If Windows shows *"Windows protected your PC"*, click **More info**, then **Run anyway** (the installer isn't code-signed yet; see [SECURITY.md](SECURITY.md)).
3. Click **Install**. Bastion starts by itself and shows a shield in the system tray, next to the clock.

**Android phone or tablet** (Android 6.0 or newer)
1. On your phone, tap **Download for Android** above.
2. Open `Bastion-Android.apk`. When asked, allow your browser to *install unknown apps*, then tap **Install**.
3. Open Bastion. It checks your phone straight away and again every 30 minutes.

**Fire TV / Android TV / Google TV**
1. Install the free **Downloader** app from your TV's app store.
2. In Downloader, enter `https://github.com/DRAGON12367/Bastion/releases/latest/download/Bastion-Android.apk` and choose **Install**. On Fire TV, allow Downloader under *Settings > My Fire TV > Developer options > Install unknown apps*.
3. Bastion appears with your apps. Use the remote's arrows and the select button.

Already have Bastion? It tells you when a new version is out and updates itself (Windows: **Update now**; Android 1.9.1+: **Update now** downloads it and opens the installer). Old installers are deleted afterwards.

## Bastion for Android

Spyware and stalkerware don't need to break into your phone. Someone only has to install them. Bastion looks for exactly that:

- 🕵️ **Stalkerware check** against the public list kept by the [Echap association](https://github.com/AssoEchap/stalkerware-indicators): hundreds of known spy apps and their signing certificates.
- 🔑 **Powerful-access audit:** which apps can see your screen, control your phone, read texts, use the microphone or track your location, with extra warnings for banking-trojan and spyware combinations.
- 🛡️ **DNS firewall (optional):** blocks known phishing sites in every app, on the phone itself. Nothing is routed anywhere else.
- 🔗 **Link checker:** share any link to Bastion to check it before you open it.
- 📋 **Phone health:** screen lock, encryption, security-patch age, USB debugging, Private DNS.
- ⏱️ **24/7:** re-checks every 30 minutes and notifies you when something new looks wrong.

Android doesn't let any app read other apps' data or remove apps by itself, so Bastion shows you what to look at and opens the right settings page.

<details>
<summary><b>Works on: full device list</b></summary>

| Device | Supported | Notes |
|---|---|---|
| **Windows 11** (64-bit) | ✅ Yes | Fully supported. |
| **Windows 10** (64-bit) | ✅ Yes | Fully supported. |
| Windows 11 on ARM (Surface Pro X, Snapdragon laptops) | ⚠️ Untested | Should run through Windows' built-in x64 emulation. |
| Windows 7, 8, 8.1 or 32-bit Windows | ❌ No | Too old for the Python and Qt versions Bastion uses. |
| **Android 6.0 to 15 phones** | ✅ Yes | Samsung Galaxy (S7 and newer, Note, A, M, Z Fold/Flip), Google Pixel (all) and Nexus 5X/6P, Motorola (Moto G4 and newer, Edge, Razr), OnePlus, Xiaomi / Redmi / POCO, OPPO, realme, vivo, Nothing, Nokia (HMD), Sony Xperia, LG, ASUS, Fairphone, TCL, and Android Go phones. |
| Huawei and Honor phones | ✅ Yes | EMUI, Magic UI and HarmonyOS 2 to 4. **Not** HarmonyOS NEXT / 5 (it no longer runs Android apps). |
| **Android tablets** | ✅ Yes | Samsung Galaxy Tab, Lenovo Tab, Xiaomi Pad, OnePlus Pad, Pixel Tablet and others on Android 6.0+. |
| **Amazon Fire tablets** | ✅ Yes | Fire OS 6, 7 and 8 (Fire 7, HD 8 and HD 10 from 2017 on). Not Fire OS 5 (2015-2016 models). |
| **Android TV / Google TV** | ✅ Yes | Android TV 6.0+: Chromecast with Google TV, Google TV Streamer, NVIDIA Shield, and Sony, TCL, Hisense, Philips and Sharp TVs. |
| **Amazon Fire TV** | ✅ Yes | Fire OS 6, 7 and 8: Fire TV Stick (2nd gen and newer), Stick 4K / 4K Max, Fire TV Cube, and Fire TV Edition TVs. **Not** Fire TV devices on Vega OS (they don't run Android apps). |
| Chromebooks | ⚠️ Advanced | Chromebooks with Google Play run it, but Chrome OS only installs APKs from outside Play in developer mode or with ADB from the Linux terminal. |
| Android 5.1 and older | ❌ No | Missing the security checks Bastion needs. |
| iPhone and iPad | ❌ No | Apple only allows apps from the App Store, and iOS apps can't inspect other apps. |
| Mac and Linux | ❌ No | Not available. |
| Wear OS watches | ❌ No | Not supported. |

What the Android app checks depends on the Android version. Phones on Android 9 or newer also get the Private DNS (dangerous-site blocking) check. On a TV, the screen-lock and Private DNS checks may show as "could be safer": TVs often have no such setting, so you can ignore them.

</details>

## Honest limits

A security tool that claims to catch everything is lying. Here is exactly where Bastion stops:

- **No kernel driver.** That needs a Microsoft-signed driver and Microsoft's approval as an antivirus maker. So Bastion checks files as they land and programs as they start, where a driver-based antivirus can also block a file the instant it's opened, and a deep enough rootkit can hide from it. The **Rootkit check** button scans before Windows loads, where rootkits can't hide. Keeping Windows' built-in antivirus on adds open-time blocking for free.
- **It sees a new program a fraction of a second after it starts.** Programs from Downloads or Temp are frozen at that moment until checked; programs elsewhere are checked while they run. Strict mode on the Hardening page (Windows' built-in antivirus) blocks new, rare programs *before* they start.
- **Signed programs already on the PC** are checked by hash unless you choose the thorough scan. Signed programs downloaded from the internet get the full check.
- **Signatures can be wrong.** A match is shown to you. Only exact known-malware hashes are quarantined automatically, and that can be undone.
- **It isn't a Windows service.** Other programs running as you can't end, freeze or inject into it, and changed settings are put back within 5 seconds, but malware with administrator rights can still get past it.
- **Some Windows files need administrator rights to read.** A full scan passes those to Windows' built-in scanner, which runs as SYSTEM, when it's there.
- **Android can't do what Windows can.** No app may read other apps' data or remove them, so the phone app shows and explains; it doesn't delete.

Keep Windows updated and keep backups. Bastion reminds you about both.

## Checking the download

Every [release](https://github.com/DRAGON12367/Bastion/releases/latest) lists each file's SHA-256 checksum, and GitHub shows its own checksum next to every file.
**[VirusTotal scan of v1.0.0](https://www.virustotal.com/gui/file/8e27244b60c6e50984f0615e1ba06ae623418aa486f37b80517ede8acd3f234e)**: 3 of ~70 engines flag it with generic/heuristic detections, which is normal for an unsigned installer built with PyInstaller. See [SECURITY.md](SECURITY.md).

## Code signing

Bastion has applied to the free open-source code-signing program of the [SignPath Foundation](https://signpath.org/). Until signing is live, releases are unsigned and carry published SHA-256 checksums instead. See [SIGNING.md](SIGNING.md).

---

<p align="center"><sub>Made in the open · MIT license · <a href="CHANGELOG.md">changelog</a> · <a href="PRIVACY.md">privacy</a> · <a href="SECURITY.md">report a security issue</a></sub></p>
