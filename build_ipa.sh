#!/bin/bash
set -euo pipefail

cd "$(dirname "$0")"

PROJECT="FreeFireAimCompanion.xcodeproj"
SCHEME="FreeFireAimCompanion"
BUILD_DIR="$PWD/build"
DERIVED_DATA="$BUILD_DIR/DerivedData"

if ! command -v xcodebuild >/dev/null 2>&1; then
  echo "Нужен macOS с установленным Xcode."
  exit 1
fi

xcodebuild \
  -project "$PROJECT" \
  -scheme "$SCHEME" \
  -configuration Release \
  -sdk iphoneos \
  -derivedDataPath "$DERIVED_DATA" \
  CODE_SIGNING_ALLOWED=NO \
  CODE_SIGNING_REQUIRED=NO \
  CODE_SIGN_IDENTITY="" \
  build

APP_PATH="$DERIVED_DATA/Build/Products/Release-iphoneos/$SCHEME.app"

if [ ! -d "$APP_PATH" ]; then
  echo "Не найден собранный .app: $APP_PATH"
  exit 1
fi

rm -rf "$BUILD_DIR/Payload"
mkdir -p "$BUILD_DIR/Payload"
cp -R "$APP_PATH" "$BUILD_DIR/Payload/"

rm -f "$BUILD_DIR/$SCHEME-unsigned.ipa"
(
  cd "$BUILD_DIR"
  zip -qry "$SCHEME-unsigned.ipa" Payload
)

echo
echo "Готово: $BUILD_DIR/$SCHEME-unsigned.ipa"
echo "IPA неподписанный. Для установки подпиши его через Sideloadly / AltStore / SideStore"
echo "или открой проект в Xcode и сделай Archive с выбранной командой разработчика."
