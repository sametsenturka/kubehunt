#!/usr/bin/env bash
# Builds the release archives and their checksums in dist/.
# Usage: scripts/build-release.sh v1.2.3
set -euo pipefail

tag="${1:?usage: scripts/build-release.sh TAG}"
cd "$(dirname "$0")/.."

module=github.com/sametsenturka/kubehunt/internal/version
commit="$(git rev-parse HEAD)"
# The commit time keeps repeated builds of one commit identical.
epoch="$(git log -1 --format=%ct)"
date="$(date -u -d "@$epoch" +%Y-%m-%dT%H:%M:%SZ)"

rm -rf dist
mkdir dist
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

for platform in ${PLATFORMS:-linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64}; do
  os="${platform%/*}" arch="${platform#*/}"
  name="kubehunt_${tag#v}_${os}_${arch}"
  binary=kubehunt
  if [ "$os" = windows ]; then binary=kubehunt.exe; fi
  mkdir "$work/$name"
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath \
    -ldflags "-s -w -X $module.Version=$tag -X $module.Commit=$commit -X $module.Date=$date" \
    -o "$work/$name/$binary" ./cmd/kubehunt
  cp README.md "$work/$name/"
  touch -d "@$epoch" "$work/$name"/* "$work/$name"
  if [ "$os" = windows ]; then
    (cd "$work" && TZ=UTC zip -qrX "$OLDPWD/dist/$name.zip" "$name")
  else
    tar --sort=name --owner=0 --group=0 --numeric-owner -C "$work" -cf - "$name" | gzip -n > "dist/$name.tar.gz"
  fi
done

cd dist
sha256sum -- * > "$work/SHA256SUMS"
mv "$work/SHA256SUMS" .
