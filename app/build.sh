#!/bin/bash
# Build MacTerminal.app (menu-bar approval app) with swiftc.
# Requires Xcode Command Line Tools: xcode-select --install
set -euo pipefail
cd "$(dirname "$0")"

APP="MacTerminal.app"
BIN="$APP/Contents/MacOS/MacTerminal"

rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"

cat > "$APP/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleName</key><string>MacTerminal</string>
    <key>CFBundleDisplayName</key><string>Mac Terminal 审批</string>
    <key>CFBundleIdentifier</key><string>local.mac-terminal.approval</string>
    <key>CFBundleVersion</key><string>1.0</string>
    <key>CFBundleShortVersionString</key><string>1.0</string>
    <key>CFBundleExecutable</key><string>MacTerminal</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>LSMinimumSystemVersion</key><string>13.0</string>
    <!-- Menu-bar resident: no Dock icon, no main window. -->
    <key>LSUIElement</key><true/>
    <key>CFBundleIconFile</key><string>AppIcon</string>
    <key>CFBundleIconName</key><string>AppIcon</string>
    <key>NSUserNotificationAlertStyle</key><string>alert</string>
</dict>
</plist>
PLIST

# App icon: icon.png (1024) -> iconset -> AppIcon.icns (skip if absent).
if [ -f icon.png ]; then
    ICONSET="$(mktemp -d)/AppIcon.iconset"
    mkdir -p "$ICONSET"
    for size in 16 32 128 256 512; do
        sips -z $size $size icon.png \
            --out "$ICONSET/icon_${size}x${size}.png" >/dev/null
        sips -z $((size*2)) $((size*2)) icon.png \
            --out "$ICONSET/icon_${size}x${size}@2x.png" >/dev/null
    done
    iconutil -c icns "$ICONSET" \
        -o "$APP/Contents/Resources/AppIcon.icns"
    # Menu-bar label loads icon.png from the bundle at runtime.
    cp icon.png "$APP/Contents/Resources/icon.png"
    rm -rf "$(dirname "$ICONSET")"
    echo "Icon:  AppIcon.icns from icon.png"
else
    echo "Icon:  icon.png not found, skipping"
fi

swiftc -O -parse-as-library \
    -target arm64-apple-macos13.0 \
    -framework SwiftUI -framework UserNotifications \
    -o "$BIN" MacTerminalApp.swift 2>/dev/null || \
swiftc -O -parse-as-library \
    -framework SwiftUI -framework UserNotifications \
    -o "$BIN" MacTerminalApp.swift

# Ad-hoc signature: enough for local run + notification permission.
codesign --force --sign - "$APP"

# Refresh LaunchServices so Finder/notifications pick up the icon.
touch "$APP"
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f "$(pwd)/$APP" 2>/dev/null || true

echo "Built: $(pwd)/$APP"
echo "Run:   open $(pwd)/$APP"
