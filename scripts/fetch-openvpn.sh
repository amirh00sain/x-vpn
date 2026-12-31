#!/bin/sh
# Builds sidecar/openvpn-bundle.tar.gz for Linux / macOS: an `openvpn` binary plus the shared libraries it needs
# (everything except glibc), with its rpath pointed at ./lib so it runs from the unpacked folder, also under pkexec.
# Usage: fetch-openvpn.sh <output.tar.gz>
set -eu
OUT="$1"
W="$(mktemp -d)"
trap 'rm -rf "$W"' EXIT

as_root() { if [ "$(id -u)" -eq 0 ]; then "$@"; else sudo "$@"; fi; }

install_pkgs() {
  if command -v apt-get >/dev/null 2>&1; then as_root apt-get update -qq && as_root apt-get install -y -qq "$@"
  elif command -v dnf >/dev/null 2>&1; then as_root dnf install -y "$@"
  elif command -v pacman >/dev/null 2>&1; then as_root pacman -S --noconfirm "$@"
  else echo "install these packages by hand: $*" >&2; return 1; fi
}

command -v openvpn >/dev/null 2>&1 || install_pkgs openvpn
command -v patchelf >/dev/null 2>&1 || install_pkgs patchelf

BIN="$(command -v openvpn)"
mkdir -p "$W/b/lib"
cp -L "$BIN" "$W/b/openvpn"
ldd "$BIN" | awk '/=> \//{print $3}' | while read -r lib; do
  case "$(basename "$lib")" in
    libc.so*|libm.so*|libdl.so*|libpthread.so*|librt.so*|libresolv.so*|libgcc_s.so*|ld-linux*) ;;
    *) cp -L "$lib" "$W/b/lib/" ;;
  esac
done
patchelf --set-rpath '$ORIGIN/lib' "$W/b/openvpn"
for f in "$W"/b/lib/*; do [ -f "$f" ] && patchelf --set-rpath '$ORIGIN' "$f" || true; done
chmod 755 "$W/b/openvpn"
mkdir -p "$(dirname "$OUT")"
tar -C "$W/b" -czf "$OUT" .
echo "OpenVPN bundle written to $OUT"
