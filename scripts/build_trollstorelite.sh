#!/bin/bash
# Rebuild the bundled TrollStore Lite package from o4tv/TrollStore (lite-ios27)
# and refresh Application/Dopamine/Resources/trollstorelite.deb.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="${O4TV_TROLLSTORE_DIR:-${TMPDIR:-/tmp}/o4tv-trollstore}"

if [ ! -d "$WORK" ]; then
  git clone --depth 1 -b lite-ios27 https://github.com/o4tv/TrollStore "$WORK"
  git -C "$WORK" submodule update --init --recursive
fi

# Theos + iPhoneOS 16.5 SDK are expected in $THEOS (see README "Building").
make -C "$WORK" make_trollstore_lite LIBARCHIVE_INCLUDE="${LIBARCHIVE_INCLUDE:-}"
cp "$WORK/TrollStoreLite/packages/com.opa334.trollstorelite_2.1.1_iphoneos-arm64.deb" \
   "$ROOT/Application/Dopamine/Resources/trollstorelite.deb"
echo "Updated $ROOT/Application/Dopamine/Resources/trollstorelite.deb"
