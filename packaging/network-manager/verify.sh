#!/usr/bin/env bash
set -euo pipefail
pkg=tiredvpn-network-manager
manifest="$(dirname "$0")/$VERSION.sha256"
# Compare the entire set, not just entries that happen to be in the manifest.
(cd dist && sha256sum -- *.rpm *.deb) | diff -u "$manifest" -
for arch in amd64 arm64; do
  deb="dist/${pkg}_${VERSION}_${arch}.deb"
  test "$(dpkg-deb -f "$deb" Package)" = "$pkg"
  test "$(dpkg-deb -f "$deb" Version)" = "$VERSION"
  test "$(dpkg-deb -f "$deb" Architecture)" = "$arch"
done
for arch in x86_64 aarch64; do
  name="$pkg-$VERSION-1.$arch"
  test "$(rpm -qp --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}' "dist/$name.rpm")" = "$name"
done
