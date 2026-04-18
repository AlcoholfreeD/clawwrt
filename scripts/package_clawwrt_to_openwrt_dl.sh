#!/usr/bin/env bash

set -euo pipefail

SOURCE_REPO="${SOURCE_REPO:-/home/liudf/work/wifidogx/clawwrt}"
PACKAGE_MAKEFILE="${PACKAGE_MAKEFILE:-/home/liudf/packages/net/clawwrt/Makefile}"
DL_DIR="${DL_DIR:-/home/liudf/openwrt/dl}"

if [[ ! -f "$PACKAGE_MAKEFILE" ]]; then
  echo "Makefile not found: $PACKAGE_MAKEFILE" >&2
  exit 1
fi

if [[ ! -d "$SOURCE_REPO/.git" ]]; then
  echo "Git repository not found: $SOURCE_REPO" >&2
  exit 1
fi

pkg_name="$(sed -n 's/^PKG_NAME:=//p' "$PACKAGE_MAKEFILE" | head -n1)"
pkg_version="$(sed -n 's/^PKG_VERSION:=//p' "$PACKAGE_MAKEFILE" | head -n1)"

if [[ -z "$pkg_name" || -z "$pkg_version" ]]; then
  echo "Failed to parse PKG_NAME or PKG_VERSION from $PACKAGE_MAKEFILE" >&2
  exit 1
fi

archive_name="${pkg_name}-${pkg_version}.tar.gz"
prefix_dir="${pkg_name}-${pkg_version}"
tmp_archive="$(mktemp "/tmp/${pkg_name}-${pkg_version}.XXXXXX.tar.gz")"

mkdir -p "$DL_DIR"
trap 'rm -f "$tmp_archive"' EXIT

git -C "$SOURCE_REPO" archive \
  --format=tar.gz \
  --prefix="${prefix_dir}/" \
  -o "$tmp_archive" \
  HEAD

mv -f "$tmp_archive" "$DL_DIR/$archive_name"
trap - EXIT

echo "Created: $DL_DIR/$archive_name"
echo "SHA256:"
sha256sum "$DL_DIR/$archive_name"