#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
pkg=tiredvpn-network-manager
# Only trust the repository key when verifying the resulting signatures.
tmp=$(mktemp -d)
gpg --output "$tmp/key.gpg" --export "${KEY:?}"
gpg --armor --output "$tmp/key.asc" --export "$KEY"
rpm --dbpath "$tmp/db" --import "$tmp/key.asc"
for arch in amd64 arm64; do
  deb="dist/${pkg}_${VERSION}_${arch}.deb"
  reprepro -b pages/apt includedeb stable "$deb"
  grep -Fx "SHA256: $(sha256sum "$deb" | cut -d' ' -f1)" \
    "pages/apt/dists/stable/main/binary-$arch/Packages"
done
gpgv --keyring "$tmp/key.gpg" pages/apt/dists/stable/InRelease

for arch in x86_64 aarch64; do
  repo="pages/rpm/$arch"
  name="$pkg-$VERSION-1.$arch.rpm"
  rpmfile="$repo/$name"
  if [[ ! -f $rpmfile ]]; then
    cp "dist/$name" "$rpmfile"
    rpmsign --define "_gpg_name $KEY" --define '__gpg /usr/bin/gpg' --addsign "$rpmfile"
  fi
  # A retry must reuse an already signed copy of the same package.
  test "$(rpm -qp --qf '%{SHA256HEADER}' "$rpmfile")" = \
       "$(rpm -qp --qf '%{SHA256HEADER}' "dist/$name")"
  rpm --dbpath "$tmp/db" -Kv "$rpmfile" | grep 'Signature.*: OK'
  # Rebuild from RPMs even when the previous runner used a newer metadata format.
  createrepo_c "$repo"
  index="$repo/repodata/repomd.xml"
  gpg --batch --yes --local-user "$KEY" --detach-sign --armor "$index"
  gpgv --keyring "$tmp/key.gpg" "$index.asc" "$index"
done
