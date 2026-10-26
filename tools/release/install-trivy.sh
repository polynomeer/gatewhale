#!/bin/sh
# Installs the pinned Trivy image scanner into bin/tools (ADR026, S6-09).
# The archive's SHA-256 for each platform is pinned here from the release's
# trivy_0.76.1_checksums.txt, so a changed download is refused.
set -eu
VERSION=0.76.1
case "$(uname -s)-$(uname -m)" in
  Darwin-arm64) asset=macOS-ARM64; sum=11a9b6cd2752011b54f01ea4bd0dbfa9f0c41dc6538d5a3f9d23955f471bf4e5 ;;
  Darwin-x86_64) asset=macOS-64bit; sum=7aa762eacd582052d053b62dcf972a1ab058abe39a57ccae234ed8894945b6b7 ;;
  Linux-x86_64) asset=Linux-64bit; sum=c7cbe3137fb8a48a17574bede3dd6beb16742d1e9772929940fc90082c39d9c0 ;;
  Linux-aarch64 | Linux-arm64) asset=Linux-ARM64; sum=e174dff2a6dba5e3ae41f8d0537a6324405bd08132497340304c6b20e0f16a1f ;;
  *) echo "install-trivy: unsupported platform $(uname -s)-$(uname -m)" >&2; exit 1 ;;
esac
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -sSfL --max-time 300 -o "$tmp/trivy.tar.gz" "https://github.com/aquasecurity/trivy/releases/download/v$VERSION/trivy_${VERSION}_$asset.tar.gz"
got=$(shasum -a 256 "$tmp/trivy.tar.gz" | cut -d' ' -f1)
if [ "$got" != "$sum" ]; then
  echo "install-trivy: checksum mismatch: got $got, want $sum" >&2
  exit 1
fi
tar -xzf "$tmp/trivy.tar.gz" -C "$tmp" trivy
mkdir -p bin/tools
install -m 0755 "$tmp/trivy" bin/tools/trivy
bin/tools/trivy --version | head -1
