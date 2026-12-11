#!/usr/bin/env bash
#
# [INPUT]: xcrun + the iPhoneOS SDK (xcrun --sdk iphoneos --show-sdk-path),
#          POC/main.swift, POC/Info.plist, POC/PoC.entitlements. Optional env:
#          APP_GROUP (app group id substituted into the entitlements),
#          BUNDLE_ID, SIGN_IDENTITY (codesign identity), TEAM_ID.
# [OUTPUT]: build/mcm-class7-poc (arm64 iOS Mach-O executable), a type-check
#           proof on stdout, build/PoC.entitlements and, when SIGN_IDENTITY is
#           set, a signed build/MCMPoC.app. Prints the exact install commands
#           when signing is not possible here. No other artifact.
# [POS]: the single build entry point of the repo. It is host-side only: it
#        never claims a device result, and it leaves the codesign + install
#        step explicit and clearly marked as the user's to perform.
# [PROTOCOL]: Update this header on change, then check CLAUDE.md
#
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD="$ROOT/build"
SRC="$ROOT/POC/main.swift"
TARGET="arm64-apple-ios17.0"
EXE="mcm-class7-poc"

APP_GROUP="${APP_GROUP:-group.example.mcmclass7poc}"
BUNDLE_ID="${BUNDLE_ID:-com.example.mcmclass7poc}"
SIGN_IDENTITY="${SIGN_IDENTITY:-}"

TYPECHECK_ONLY=0
[ "${1:-}" = "--typecheck-only" ] && TYPECHECK_ONLY=1

echo "== mcm-class7-poc build =="
SDK="$(xcrun --sdk iphoneos --show-sdk-path)"
echo "sdk        : $SDK"
echo "target     : $TARGET"
echo "app group  : $APP_GROUP"
echo "bundle id  : $BUNDLE_ID"

mkdir -p "$BUILD"

# ---- 1. type-check (always; this is the host-side proof) ------------------
echo
echo "== 1. type-check =="
echo "\$ xcrun -sdk iphoneos swiftc -typecheck -target $TARGET POC/main.swift"
xcrun -sdk iphoneos swiftc -typecheck -target "$TARGET" "$SRC"
echo "typecheck  : OK"

if [ "$TYPECHECK_ONLY" = "1" ]; then
  echo
  echo "--typecheck-only: done."
  exit 0
fi

# ---- 2. compile + link ----------------------------------------------------
echo
echo "== 2. link (arm64 iOS executable) =="
echo "\$ xcrun -sdk iphoneos swiftc -O -target $TARGET -o build/$EXE POC/main.swift"
xcrun -sdk iphoneos swiftc -O -target "$TARGET" -o "$BUILD/$EXE" "$SRC"
file "$BUILD/$EXE"

# ---- 3. entitlements from the template ------------------------------------
echo
echo "== 3. entitlements =="
sed "s/__APP_GROUP_ID__/$APP_GROUP/" "$ROOT/POC/PoC.entitlements" > "$BUILD/PoC.entitlements"
echo "wrote      : build/PoC.entitlements"
if ! plutil -lint "$BUILD/PoC.entitlements" >/dev/null; then
  echo "ERROR: generated entitlements are not a valid plist"
  exit 1
fi
plutil -lint "$ROOT/POC/Info.plist" >/dev/null && echo "Info.plist : valid"

# ---- 4. codesign + install (only with an identity) ------------------------
echo
echo "== 4. bundle + codesign =="
if [ -z "$SIGN_IDENTITY" ]; then
  cat <<EOM
SKIPPED: SIGN_IDENTITY is not set, so no .app bundle was signed.
The linked executable at build/$EXE is an unsigned arm64 iOS Mach-O.

To finish on a host with a signing identity, run:

  ASSETS="$BUILD/MCMPoC.app"
  mkdir -p "\$ASSETS"
  cp "$BUILD/$EXE" "\$ASSETS/$EXE"
  cp "$ROOT/POC/Info.plist" "\$ASSETS/Info.plist"
  sed -i '' 's/com.example.mcmclass7poc/$BUNDLE_ID/' "\$ASSETS/Info.plist"
  codesign --force --timestamp=none -s "\$SIGN_IDENTITY" \\
      --entitlements "$BUILD/PoC.entitlements" "\$ASSETS"

Install (pick one):

  # devicectl (Xcode 15+), device must be paired:
  xcrun devicectl device install app --device <UDID> "\$ASSETS"
  xcrun devicectl device process launch --device <UDID> $BUNDLE_ID --console

  # or ios-deploy:
  ios-deploy --bundle "\$ASSETS" --debug
EOM
  echo
  echo "build      : OK (unsigned; codesign + install are left to you)"
  exit 0
fi

ASSETS="$BUILD/MCMPoC.app"
rm -rf "$ASSETS"
mkdir -p "$ASSETS"
cp "$BUILD/$EXE" "$ASSETS/$EXE"
sed "s/com.example.mcmclass7poc/$BUNDLE_ID/" "$ROOT/POC/Info.plist" > "$ASSETS/Info.plist"

codesign --force --timestamp=none -s "$SIGN_IDENTITY" \
    --entitlements "$BUILD/PoC.entitlements" "$ASSETS"
codesign -d --entitlements - "$ASSETS" || true
echo "signed     : $ASSETS"

# ---- 5. install hint -----------------------------------------------------
echo
echo "== 5. install (not run by this script) =="
cat <<EOM
  xcrun devicectl device install app --device <UDID> "$ASSETS"
  xcrun devicectl device process launch --device <UDID> $BUNDLE_ID --console

The PoC takes its target from argv, so launch it with arguments, e.g.:

  xcrun devicectl device process launch --device <UDID> --console \\
      $BUNDLE_ID -- --target /private/var/mobile/Containers/Data/Application

EOM
echo "build      : OK"
