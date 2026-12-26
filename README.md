> [!CAUTION]
> ## Back up your data first. Use this app at your own risk.
>
> ### This is a personal project and has had no independent security audit.
>
> **It has been tested on several drives, with several terabytes read and written. Even so, I can't take responsibility for any data loss.**
>
> **Keep a backup of anything you can't replace, especially before you allow writing.**

<div align="center">

<img src="docs/images/icon.png" width="128" alt="BitLocker Mounter icon">

# BitLocker Mounter

**Open your BitLocker drives on a Mac.**<br>
Unlock them with a password, recovery key or key file, then browse them in Finder like any other drive.

![macOS 15 or later](https://img.shields.io/badge/macOS-15%20or%20later-000000?logo=apple&logoColor=white)
![Apple silicon](https://img.shields.io/badge/Apple%20silicon-native-0A84FF)
![NTFS read-only](https://img.shields.io/badge/NTFS-read--only-FF9F0A)
![Languages: 8](https://img.shields.io/badge/languages-8-34C759)
![License: GPL-2.0-or-later](https://img.shields.io/badge/license-GPL--2.0--or--later-8E8E93)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/main-dark.png">
  <img src="docs/images/main.png" width="860" alt="The main window: a sidebar with three drives, and an unlocked 2 TB drive opened read-only">
</picture>

</div>

> [!IMPORTANT]
> **BitLocker Mounter is not an NTFS writer.** Most BitLocker drives are formatted in NTFS, which macOS can read but not write.
> This app unlocks the encryption; it doesn't add NTFS writing to your Mac. **Expect NTFS drives to be read-only.**
>
> Adding, changing or deleting files on an NTFS drive requires a **separate driver app**, such as Paragon NTFS or Tuxera NTFS.
> They are made and sold by other companies, and are not included here.

## What you can do with your drive

| Format inside BitLocker | Read | Write |
|:--|:--:|:--|
| **NTFS** (most Windows drives) | ✅ | ❌ Not without a separate NTFS driver app |
| **exFAT** | ✅ | ✅ When you turn on *Allow writing* |
| **FAT32** | ✅ | ✅ When you turn on *Allow writing* |

Not sure which one you have? **Drive Info** shows it once the drive is unlocked.

## Features

### 🔓 Unlock it your way

<img src="docs/images/unlock.png" width="440" align="right" alt="The unlock window, with tabs for password, recovery key, key file and no key">

- **Password**, **48-digit recovery key** or **startup key file** (`.BEK`)
- No key needed when protection is suspended in Windows
- **BitLocker To Go** drives and disk images too
- **Show Key ID** tells you which recovery key belongs to the drive
- **Remember in Keychain**, and optionally unlock when the drive is plugged in
- Drives open **read-only** unless you allow writing

<br clear="all">

### 👋 Clear from the first launch

<img src="docs/images/welcome.png" width="400" align="right" alt="The welcome screen, explaining that NTFS is read-only without a driver">

The welcome screen explains what works on your Mac before you plug anything in, and tells you whether an NTFS driver is installed.

If there isn't one, the unlock window reminds you that an NTFS drive will open read-only, whatever you choose.

<br clear="all">

### 🔌 Spot a slow connection

<img src="docs/images/usb2.png" width="480" align="right" alt="A drive connected through USB 2, shown in red with an exclamation mark">

See which port or dock a drive is plugged into, and how fast the connection is.

Green is good. **Red means USB 2**: a different cable or port could make the drive much faster.

<br clear="all">

### ✅ Copy, then prove it

<img src="docs/images/copy.png" width="460" align="right" alt="Copy and Verify, reading files back from the drive to check them">

**Copy & Verify** reads every file back from the drive and compares it with the original (SHA-256).

- An interrupted copy continues where it stopped
- Nothing is replaced unless you ask
- Every copy leaves a report

Copying *to* a drive needs a format your Mac can write: see the [table above](#what-you-can-do-with-your-drive).

<br clear="all">

### 📈 Follow its speed and health

<img src="docs/images/health.png" width="400" align="right" alt="Speed and Health: a live graph, speed test results and a surface scan">

- **Live graph** of reading and writing
- **Speed test**, compared with the drive's own earlier results
- **Surface scan** that looks for areas the drive can no longer read, without ever writing to it
- **History** of past sessions, kept only on your Mac

<br clear="all">

### 🔍 Know everything about it

<img src="docs/images/info.png" width="400" align="right" alt="Drive Info, listing encryption, volume, drive and connection details">

**Drive Info** gathers the encryption type, ways to unlock, file system, partition, hardware and connection in one place. Copy it or save it as a report.

<br clear="all">

### And also

- **Shortcuts** actions: Unlock Drive, Eject Drive, Eject All Drives, Copy and Verify
- **Automatic locking** when the Mac sleeps, the screen locks or the drive hasn't been used for a while
- **Menu bar** access to your drives
- **Unlock header backup**, in case that part of the drive gets damaged
- **8 languages**: English, French, German, Spanish, Italian, Portuguese (Brazil), Japanese and Simplified Chinese
- **No macFUSE and no kernel extension** to install

## Install

You need a Mac with **Apple silicon** and **macOS 15 or later**.

1. **[Download the latest version](https://github.com/avalon-biskup/bitlocker-mounter/releases/latest)** (the `.zip` file) and open it.
2. Move **BitLocker Mounter** to your Applications folder, then open it.
3. macOS says it can't verify the app: click **Done**.
4. Go to **System Settings › Privacy & Security**, scroll down and click **Open Anyway**. You only need to do this once per version.

> [!NOTE]
> The warning appears because the app isn't signed with a paid Apple Developer account, so Apple hasn't checked it. If you prefer, build it yourself from the source code.

<details>
<summary><b>Build it yourself</b></summary>
<br>

You also need **Xcode**. In the folder of this project, run:

```bash
./build.sh
```

The app is built and placed in the `Applications` folder of your home folder. To update it, eject your drives and quit the app first, then run the same command again.

</details>

## Use it

1. Plug in the drive and open **BitLocker Mounter**.
2. Select the drive, click **Unlock…** and enter its password or recovery key.
3. macOS asks for an administrator password: this allows the app to read the drive.
4. Find your files in Finder.
5. **Eject before unplugging**, so that everything is saved and the drive is locked again.

## Security

- **Nothing runs as root.** Real drives are opened by Apple's own `authopen`, with your permission each time.
- **The unlocking tool is sandboxed**, and uses the encryption built into macOS.
- **Your keys stay on your Mac**, in the login keychain, and only if you ask.
- **No network access needed.** Decrypted data goes through a private connection that never leaves your Mac.

## Under the hood

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/how-it-works-dark.svg">
  <img src="docs/images/how-it-works.svg" width="100%" alt="The BitLocker drive is decrypted by blserve, then opened by macOS (NTFS read-only, exFAT and FAT32 read and write) or by a separate NTFS driver if you install one, and appears in Finder">
</picture>

<details>
<summary><b>Project layout</b></summary>
<br>

| Path | What it is |
|:--|:--|
| `app/` | The SwiftUI app: `main` (drives, menus), `home` (main window), `welcome` (first launch), `keys` (unlocking), `copy` (Copy & Verify), `health` (Speed & Health), `info` (Drive Info), `saved` (keychain), `intents` (Shortcuts) |
| `helper/blserve.c` | Unlocks the volume and serves it, sandboxed, to macOS only |
| `helper/blctl` | Mounts, ejects and locks, plus a watcher that cleans up after an eject or unplug |
| `languages/` | One text file per language, managed with `./language.py` |
| `vendor/dislocker` | dislocker 0.7.4, with fixes marked `LOCAL PATCH`; AES and SHA-256 come from macOS instead of OpenSSL |
| `tests/mkbl.c` | Makes throwaway BitLocker test volumes (needs Homebrew `openssl@4`) |
| `build.sh` | Builds and installs the app. Its first lines explain Developer ID signing and notarization |

</details>

<details>
<summary><b>How drives are protected from mistakes</b></summary>
<br>

- If Windows or macOS didn't close a drive properly last time, the app asks before writing to it. Automatic unlocking opens it read-only.
- A drive you lock by hand stays locked until it is plugged in again.
- Copied files appear under their real name only when complete. A copy that differs from the original is made again once, then removed and reported.
- The surface scan never writes, and reports unreadable areas to the nearest 256 KB. On a drive open for writing, the speed test writes a temporary file and removes it.
- Reports, copy journals and the drive history are in `~/Library/Application Support/BitLocker Mounter`.

</details>

<details>
<summary><b>On a Mac with several accounts</b></summary>
<br>

The decrypted volume is served only to macOS itself, through a random handle given out once. The mount command, with a one-time token, is briefly visible to other accounts in `ps`. If another program ever wins the race for that handle, the helper stops at once and the unlock fails, rather than serve the drive to it. An image can be open in one session only, even under another name.

After the app is rebuilt, macOS asks once whether it may use the saved passwords.

</details>

<details>
<summary><b>Restoring a backed-up unlock header</b></summary>
<br>

Only if a drive stops unlocking because its BitLocker header is damaged. **This overwrites that header**, and you still need the password or recovery key that was valid when the backup was made. With the drive plugged in and locked:

```bash
"$HOME/Applications/BitLocker Mounter.app/Contents/Resources/blctl" restore-header /dev/diskXsY "my drive.blheader"
```

It refuses a damaged backup, or one from another drive. If no intact header is left to compare with, it asks you to add `force`: check with `diskutil list` that you have the right drive first.

</details>

## Add your language

For example, for Polish:

1. `./language.py add pl` creates `languages/pl.strings`, with every text and, where they exist, the words macOS itself uses.
2. Fill in the right-hand side in any text editor. Texts left empty stay in English.
3. `./language.py check pl` lists what is missing and any mistake.
4. `./build.sh` includes it. Without Xcode, `./language.py install pl` puts it straight into the installed app (quit it first).

New texts in the app go in `languages/en.strings`; `./build.sh` tells you when one is missing.

## Credits and license

Built on [dislocker](https://github.com/Aorimn/dislocker) by Romain Coltel and its contributors. Licensed under [GPL-2.0-or-later](LICENSE), like dislocker. The dislocker files changed here say so, with the date, on their first line.

App icon by avalon-biskup.

BitLocker and Windows are trademarks of Microsoft. This project is not affiliated with Microsoft, Apple, Paragon Software or Tuxera.

<sub>The screenshots show made-up drives.</sub>
