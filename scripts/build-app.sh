#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PATH="$HOME/.cargo/bin:$PATH"
OUT_DIR="${1:-$ROOT/build}"
APP="$OUT_DIR/SecoNext.app"
VERSION="0.3.0"

echo "==> 编译 seco-core 与 mock_gw 示例"
(cd "$ROOT/core" && cargo build --release --bin seco-core)
echo "==> 编译 GPUI 界面 seco-gui（runtime_shaders 模式，无需完整 Xcode）"
(cd "$ROOT/gui" && cargo build --release --bin seco-gui)

echo "==> 组装 $APP"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$ROOT/gui/target/release/seco-gui" "$APP/Contents/MacOS/SecoNext"
cp "$ROOT/core/target/release/seco-core" "$APP/Contents/MacOS/seco-core"
chmod 755 "$APP/Contents/MacOS/SecoNext" "$APP/Contents/MacOS/seco-core"

ICONSET="$OUT_DIR/AppIcon.iconset"
rm -rf "$ICONSET"
swift "$ROOT/scripts/make-icon.swift" "$ICONSET" "$OUT_DIR/icon-preview.png"
iconutil -c icns "$ICONSET" -o "$APP/Contents/Resources/AppIcon.icns"
rm -rf "$ICONSET"

cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key><string>zh_CN</string>
  <key>CFBundleExecutable</key><string>SecoNext</string>
  <key>CFBundleIdentifier</key><string>com.seco-next.vpn</string>
  <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
  <key>CFBundleName</key><string>SecoNext</string>
  <key>CFBundleDisplayName</key><string>SecoNext</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$VERSION</string>
  <key>CFBundleVersion</key><string>$VERSION</string>
  <key>CFBundleIconFile</key><string>AppIcon</string>
  <key>LSMinimumSystemVersion</key><string>14.0</string>
  <key>LSApplicationCategoryType</key><string>public.app-category.utilities</string>
  <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
PLIST

echo "==> 清理 iCloud/扩展属性并进行本地 ad-hoc 签名"
xattr -cr "$APP"
codesign --force --sign - "$APP/Contents/MacOS/seco-core"
codesign --force --sign - "$APP"
codesign --verify --verbose "$APP"
echo "==> 完成: $APP"
