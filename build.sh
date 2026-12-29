#!/bin/bash
# BitLocker Mounter. Copyright (C) 2026 avalon-biskup
# SPDX-License-Identifier: GPL-2.0-or-later
# Builds "BitLocker Mounter.app" and installs it in ~/Applications (INSTALL_DIR=<folder> to put it elsewhere).
#
# To make a copy that opens on other Macs without a warning, you need a paid Apple Developer account:
#   SIGN_ID="Developer ID Application: …" NOTARY=<profile> ./build.sh
# SIGN_ID is a certificate in your keychain; NOTARY a profile saved with "xcrun notarytool store-credentials"
# (optional: sends the app to Apple for notarization). Also writes a zip to build/. Without them, the app is signed for this Mac only.
set -euo pipefail; cd "$(dirname "$0")"
# the helper only changes when its own sources do
if [ ! -x build/blserve ] || [ -n "$(find helper vendor build-helper.sh -newer build/blserve -type f | head -1)" ]; then ./build-helper.sh; fi
A="BitLocker Mounter.app"; TO="${INSTALL_DIR:-$HOME/Applications}"
case "$(ps -axo comm=)" in *"$TO/$A/Contents/"*) echo "Eject your drives and quit BitLocker Mounter first."; exit 1 ;; esac
rm -rf "build/$A"; mkdir -p "build/$A/Contents/MacOS" "build/$A/Contents/Resources"
cp build/blserve helper/blctl "build/$A/Contents/Resources/"; chmod 755 "build/$A/Contents/Resources/"*
cp app/icon/AppIcon.icns "build/$A/Contents/Resources/"
cp app/Credits.rtf "build/$A/Contents/Resources/" # shown in the About window
cp vendor/dislocker/LICENSE.txt "build/$A/Contents/Resources/LICENSE.txt"
cat > "build/$A/Contents/Info.plist" <<'P'
<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>local.bitlocker-mounter</string><key>CFBundleName</key><string>BitLocker Mounter</string>
<key>CFBundleDevelopmentRegion</key><string>en</string>
<key>CFBundleIconFile</key><string>AppIcon</string><key>CFBundleExecutable</key><string>BitLockerMounter</string><key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>1.1.1</string><key>CFBundleVersion</key><string>3</string>
<key>LSMinimumSystemVersion</key><string>15.0</string><key>NSHighResolutionCapable</key><true/>
<key>NSRemovableVolumesUsageDescription</key><string>BitLocker Mounter reads your encrypted drive to unlock it.</string>
</dict></plist>
P
M=build/meta; rm -rf $M; mkdir -p $M/strings
echo '["AppIntent","EntityQuery","AppEntity","TransientEntity","AppEnum","AppShortcutProviding","AppShortcutsProvider","AnyResolverProviding","AppIntentsPackage","DynamicOptionsProvider"]' > $M/protocols.json
swiftc -O -wmo -parse-as-library -swift-version 5 -target arm64-apple-macosx15.0 -module-name BitLockerMounter app/*.swift -o "build/$A/Contents/MacOS/BitLockerMounter" \
 -emit-localized-strings -emit-localized-strings-path $M/strings -emit-const-values-path $M/app.swiftconstvalues -Xfrontend -const-gather-protocols-file -Xfrontend $M/protocols.json
# Shortcuts finds the app's actions in this metadata
ls "$PWD"/app/*.swift > $M/sources; echo "$PWD/$M/app.swiftconstvalues" > $M/consts
"$(xcrun --find appintentsmetadataprocessor)" --output "build/$A/Contents/Resources" --toolchain-dir "$(dirname "$(dirname "$(dirname "$(xcrun --find swiftc)")")")" --module-name BitLockerMounter \
 --sdk-root "$(xcrun --show-sdk-path)" --xcode-version "$(xcodebuild -version | awk '/Build/{print $3}')" --platform-family macOS --deployment-target 15.0 --target-triple arm64-apple-macosx15.0 \
 --source-file-list $M/sources --swift-const-vals-list $M/consts --force > $M/intents.log 2>&1 || { cat $M/intents.log; exit 1; }
# Every language in languages/ (see language.py)
python3 -I language.py build "build/$A/Contents/Resources" $M/strings
# "-o runtime" stops other programs from injecting code or attaching to read the keys
S=(-f -o runtime -s "${SIGN_ID:--}"); [ -n "${SIGN_ID:-}" ] && S+=(--timestamp)
codesign "${S[@]}" "build/$A/Contents/Resources/blserve" 2>/dev/null; codesign "${S[@]}" "build/$A" 2>/dev/null; codesign --verify --strict "build/$A"
if [ -n "${SIGN_ID:-}" ]; then
  Z=build/BitLockerMounter.zip; rm -f $Z; ditto -c -k --keepParent "build/$A" $Z
  if [ -n "${NOTARY:-}" ]; then xcrun notarytool submit $Z --keychain-profile "$NOTARY" --wait; xcrun stapler staple "build/$A"; rm -f $Z; ditto -c -k --keepParent "build/$A" $Z; fi
fi
mkdir -p "$TO"; rm -rf "$TO/$A"; cp -R "build/$A" "$TO/$A"; echo "Built $TO/$A"
