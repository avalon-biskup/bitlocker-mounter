# BitLocker Mounter

Opens BitLocker drives on Apple silicon Macs (macOS 15+), read-only or read/write. No macFUSE or kernel extension of its own.

    drive → blserve (dislocker + private local NFS server) → decrypted disk image → macOS / Paragon NTFS → Finder

- `app/` – the SwiftUI app: `main` (drives, menus), `home` (main window), `welcome` (first launch), `keys` (unlocking), `copy` (Copy & Verify), `health` (history, speed,
  surface scan), `info` (Drive Info), `saved` (keychain), `intents` (Shortcuts)
- `languages/` – one text file per language, managed with `./language.py`
- `helper/blserve.c` – unlocks the volume and serves it, sandboxed, to macOS only
  (real drives are opened with Apple's `authopen`, so nothing runs as root)
- `helper/blctl` – mount / eject / lock, plus a watcher that cleans up after an eject or unplug
- `vendor/dislocker` – dislocker 0.7.4 with small fixes marked `LOCAL PATCH`; AES and SHA-256 come from macOS, not OpenSSL
- `tests/mkbl.c` – makes throwaway BitLocker test volumes from a plain NTFS image (this one needs Homebrew `openssl@4`)
- `./build.sh` – rebuild and install in `~/Applications` (needs only Xcode). Eject drives and quit the app first.

Writing to NTFS needs an NTFS driver with write support (Paragon NTFS for Mac here). Without one, drives open read-only.

On a Mac with several accounts: the decrypted volume is served only to the kernel's NFS client, through a random
handle given out once. The mount command line (with a one-time token) is briefly visible to other accounts in `ps`.
If another program ever wins the race for that handle, blserve stops at once and the unlock fails, rather than serve
the drive to it. An image can be open in one session only, even under another name.

## Unlocking

With the password, the 48-digit recovery key (typed, or read from the file Windows saved), a startup key file (.BEK), or
no key if protection is suspended. **Show Key ID…** tells which recovery key belongs to the drive. BitLocker To Go
drives work too. If Windows or macOS didn't close the drive properly last time, the app asks before writing to it;
automatic unlocking then opens it read-only.

## Copy & Verify

Copies files, tells macOS and the helper to forget what they hold in memory, reads every copy back from the drive and
compares its SHA-256 with the original. A copy that differs is made again once, then removed and reported. Files appear
under their real name only when complete, and nothing is replaced unless you choose it. A stopped or interrupted copy
continues where it was. Reports, journals and the drive history are in `~/Library/Application Support/BitLocker Mounter`.

## Speed & Health

Live graph, past sessions, a speed test compared with the drive's own earlier results, and a surface scan that reads
the whole drive and lists areas it can't read (to the nearest 256 KB). The scan never writes; the speed test writes a
temporary file and removes it.

## Shortcuts

Unlock Drive (with its saved key), Eject Drive, Eject All Drives, Copy and Verify.

## Languages, and sharing the app

English, French, German, Spanish, Italian, Portuguese (Brazil), Japanese and Simplified Chinese, following the Mac's
language (or System Settings › General › Language & Region › Applications).

To add one, for example Polish:

1. `./language.py add pl` creates `languages/pl.strings`, with every text and, where they exist, the words macOS itself uses.
2. Fill in the right-hand side in any text editor. Texts left empty stay in English, so you can stop and continue at any time.
3. `./language.py check pl` lists what is missing and any mistake.
4. `./build.sh` includes every language in `languages/`. Without Xcode, `./language.py install pl` puts it straight into the
   installed app instead (quit it first).

A new text in the app goes in `languages/en.strings`; `./build.sh` says when one is missing there.

See the top of `build.sh` for Developer ID signing and notarization.
There is no automatic update: it needs that signature and a place to host the files.

## Saved passwords and automatic unlocking

Turn on **Remember in Keychain** when unlocking a drive to keep its password or recovery key in your login
keychain. With **Unlock automatically when connected**, the drive unlocks by itself each time it is plugged in
(and when the app starts). macOS still asks for an administrator password before a real drive is opened. A drive
you lock by hand stays locked until it is plugged in again. Manage saved passwords in Settings, or from the
drive's ⋯ menu. After the app is rebuilt, macOS asks once whether it may use the saved passwords.

## Drive Info

**Drive Info…** (⋯ menu, right-click, or the Drive menu) shows the BitLocker details, volume, partition,
drive and connection, and can copy or save them as a report.

## Restoring a backed-up unlock header

Only if a drive stops unlocking because its BitLocker header is damaged. It overwrites that header, and you still
need the password or recovery key that was valid when the backup was made. With the drive plugged in and locked:

    "$HOME/Applications/BitLocker Mounter.app/Contents/Resources/blctl" restore-header /dev/diskXsY "my drive.blheader"

It refuses a damaged backup or one from another drive. If no intact header is left to compare with, it asks you to
add `force`: check with `diskutil list` that you have the right drive first.

License: GPL-2.0-or-later, like dislocker.
