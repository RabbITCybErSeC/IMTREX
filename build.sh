#!/usr/bin/env bash
# IMTREX cross-platform release builder.
#
# The default mode builds one target and embeds the already-exported frontend.
# `./build.sh --release` builds and packages all supported desktop/server targets.
#
# Environment variables:
#   IMTREX_TARGET_OS=linux             One target OS in single-target mode.
#   IMTREX_TARGET_ARCH=amd64           One target arch in single-target mode.
#   IMTREX_TARGETS=linux/amd64,...     Comma-separated targets for multi-target mode.
#   IMTREX_BUILD_VERSION=v0.3.3        Version embedded in the binary and archive name.
#   IMTREX_OUTPUT=/path/to/imtrex       Explicit binary path in single-target mode.
#   IMTREX_OUTPUT_DIR=dist             Directory for default binary paths.
#   IMTREX_PACKAGE=1                   Create a zip archive for each target.
#   IMTREX_PACKAGE_DIR=dist            Directory for release archives.
#   IMTREX_COMPRESS=off                UPX mode: off, auto, or required.
#   IMTREX_UPX_ARGS="--best --lzma"    Arguments passed to UPX.
#   IMTREX_SKIP_FRONTEND=1             Reuse server/webui/dist (for CI artifact builds).
#   IMTREX_SKIP_NPM_CI=1               Skip npm ci while rebuilding the frontend.
#   IMTREX_GOSUMDB=sum.golang.org      Go checksum database.
set -euo pipefail

cd "$(cd "$(dirname "$0")" && pwd)"

info() { printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok() { printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn() { printf '\033[33m[!]\033[0m %s\n' "$*" >&2; }
die() { printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Usage:
  ./build.sh                         build for the current OS and architecture
  ./build.sh --target linux/amd64   build one specific target
  ./build.sh --release               build and package every supported target

Options:
  --release              build the amd64/arm64 targets for Linux, macOS and Windows and produce zips
  --target OS/ARCH       set a single target, e.g. windows/amd64
  --upx                  force UPX compression of the binary (may affect compatibility in some Linux environments)
  --no-compress          skip UPX; only strip via the Go linker and compress the zip
  --help                 show this help

The multi-target list can be overridden with IMTREX_TARGETS, e.g.:
  IMTREX_TARGETS=linux/amd64,windows/amd64 ./build.sh --release
EOF
}

RELEASE_TARGETS_DEFAULT="linux/amd64,linux/arm64,darwin/amd64,darwin/arm64,windows/amd64"
IMTREX_RELEASE="${IMTREX_RELEASE:-0}"
IMTREX_COMPRESS="${IMTREX_COMPRESS:-off}"
IMTREX_PACKAGE="${IMTREX_PACKAGE:-0}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --release)
      IMTREX_RELEASE=1
      IMTREX_PACKAGE=1
      shift
      ;;
    --target)
      [ "$#" -ge 2 ] || die "--target requires an OS/ARCH argument"
      target_arg="$2"
      case "$target_arg" in
        */*)
          IMTREX_TARGET_OS="${target_arg%%/*}"
          IMTREX_TARGET_ARCH="${target_arg##*/}"
          IMTREX_TARGETS="$target_arg"
          ;;
        *) die "the target must be OS/ARCH, e.g. linux/amd64" ;;
      esac
      shift 2
      ;;
    --no-compress)
      IMTREX_COMPRESS=0
      shift
      ;;
    --upx)
      IMTREX_COMPRESS=required
      shift
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *) die "unknown argument: $1 (use --help for usage)" ;;
  esac
done

command -v go >/dev/null 2>&1 || die "Go not found (this project requires Go 1.26 or newer)"

IMTREX_GOSUMDB="${IMTREX_GOSUMDB:-sum.golang.org}"
if [ -z "${IMTREX_BUILD_VERSION:-}" ]; then
  if command -v git >/dev/null 2>&1 && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    IMTREX_BUILD_VERSION="$(git describe --tags --always --dirty)"
  else
    IMTREX_BUILD_VERSION="dev"
  fi
fi
# Release tags are commonly passed as v0.3.3; keep the binary version consistent.
IMTREX_BUILD_VERSION="${IMTREX_BUILD_VERSION#v}"
IMTREX_OUTPUT_DIR="${IMTREX_OUTPUT_DIR:-dist}"
IMTREX_PACKAGE_DIR="${IMTREX_PACKAGE_DIR:-$IMTREX_OUTPUT_DIR}"
IMTREX_UPX_ARGS="${IMTREX_UPX_ARGS:---best --lzma}"

if [ "${IMTREX_RELEASE}" = "1" ]; then
  IMTREX_TARGETS="${IMTREX_TARGETS:-$RELEASE_TARGETS_DEFAULT}"
else
  IMTREX_TARGET_OS="${IMTREX_TARGET_OS:-$(GOSUMDB="$IMTREX_GOSUMDB" go env GOOS)}"
  IMTREX_TARGET_ARCH="${IMTREX_TARGET_ARCH:-$(GOSUMDB="$IMTREX_GOSUMDB" go env GOARCH)}"
  IMTREX_TARGETS="${IMTREX_TARGETS:-${IMTREX_TARGET_OS}/${IMTREX_TARGET_ARCH}}"
fi

if [ "${IMTREX_SKIP_FRONTEND:-0}" = "1" ]; then
  [ -d server/webui/dist ] || die "IMTREX_SKIP_FRONTEND=1 but server/webui/dist does not exist"
else
  command -v npm >/dev/null 2>&1 || die "npm not found (the static frontend build requires Node.js/npm)"
  command -v rsync >/dev/null 2>&1 || die "rsync not found"
  info "Building the static frontend assets"
  if [ "${IMTREX_SKIP_NPM_CI:-0}" != "1" ]; then
    (cd web && npm ci)
  fi
  (cd web && npm run build:static)
  info "Syncing the frontend assets into server/webui/dist"
  mkdir -p server/webui/dist
  rsync -a --delete web/out/ server/webui/dist/
fi

compress_binary() {
  binary="$1"
  goos="$2"
  case "$IMTREX_COMPRESS" in
    0|off|false|none)
      info "Skipping UPX: $binary"
      return 0
      ;;
    auto|required|true|1) ;;
    *) die "IMTREX_COMPRESS must be off, auto or required" ;;
  esac

  if ! command -v upx >/dev/null 2>&1; then
    if [ "$IMTREX_COMPRESS" = "required" ]; then
      die "IMTREX_COMPRESS=required but upx was not found"
    fi
    warn "upx not found, keeping the linker-stripped result: $binary"
    return 0
  fi

  before=$(wc -c < "$binary" | tr -d ' ')
  upx_args="$IMTREX_UPX_ARGS"
  [ "$goos" = "darwin" ] && upx_args="$upx_args --force-macos"
  # shellcheck disable=SC2086
  if ! upx $upx_args -- "$binary"; then
    if [ "$IMTREX_COMPRESS" = "required" ]; then
      die "UPX compression failed: $binary"
    fi
    warn "UPX does not support this target format, keeping the uncompressed binary: $binary"
    return 0
  fi
  after=$(wc -c < "$binary" | tr -d ' ')
  ok "UPX compression done: $binary (${before} -> ${after} bytes)"
}

package_binary() {
  binary="$1"
  goos="$2"
  goarch="$3"
  package_name="imtrex-${IMTREX_BUILD_VERSION}-${goos}-${goarch}"
  package_root="${IMTREX_PACKAGE_DIR}/${package_name}"
  archive="${IMTREX_PACKAGE_DIR}/${package_name}.zip"

  command -v zip >/dev/null 2>&1 || die "packaging requires zip"
  rm -rf "$package_root" "$archive"
  mkdir -p "$package_root"
  cp "$binary" "$package_root/"
  # The supervisor start script is the official entry point: the one-click update in the UI relies
  # on it to restart the process after it exits. Running imtrex directly means it never comes back
  # up after an update. Only the script matching the target OS is bundled.
  if [ "$goos" = "windows" ]; then
    cp start.bat "$package_root/"
  else
    cp start.sh "$package_root/"
    chmod +x "$package_root/start.sh"
  fi
  cp -R skills "$package_root/"
  cp config.example.json "$package_root/"
  if [ -f README.md ]; then cp README.md "$package_root/"; fi
  (cd "$IMTREX_PACKAGE_DIR" && zip -q -r -9 "$(basename "$archive")" "$(basename "$package_root")")
  rm -rf "$package_root"
  ok "Release archive: $archive"
}

build_target() {
  target="$1"
  case "$target" in
    */*) ;;
    *) die "invalid target: $target (must be OS/ARCH)" ;;
  esac
  goos="${target%%/*}"
  goarch="${target##*/}"
  case "$goos" in
    linux|darwin|windows) ;;
    *) die "unsupported OS: $goos (supported: linux, darwin, windows)" ;;
  esac

  binary_name="imtrex"
  [ "$goos" = "windows" ] && binary_name="imtrex.exe"
  if [ -n "${IMTREX_OUTPUT:-}" ] && [ "$IMTREX_RELEASE" != "1" ]; then
    output="$IMTREX_OUTPUT"
  else
    output="${IMTREX_OUTPUT_DIR}/imtrex-${goos}-${goarch}/${binary_name}"
  fi
  mkdir -p "$(dirname "$output")"

  info "Building ${goos}/${goarch}, version ${IMTREX_BUILD_VERSION}"
  GOSUMDB="$IMTREX_GOSUMDB" \
  CGO_ENABLED=0 \
  GOOS="$goos" \
  GOARCH="$goarch" \
  go build \
    -tags embedui \
    -trimpath \
    -ldflags "-s -w -buildid= -X main.version=${IMTREX_BUILD_VERSION}" \
    -o "$output" \
    ./cmd/imtrex

  compress_binary "$output" "$goos"
  if command -v file >/dev/null 2>&1; then file "$output"; fi
  if [ "$IMTREX_PACKAGE" = "1" ]; then package_binary "$output" "$goos" "$goarch"; fi
  ok "Build complete: $output"
}

write_checksums() {
  [ "$IMTREX_PACKAGE" = "1" ] || return 0
  checksum_file="$IMTREX_PACKAGE_DIR/SHA256SUMS"
  if command -v sha256sum >/dev/null 2>&1; then
    (cd "$IMTREX_PACKAGE_DIR" && for archive in *.zip; do sha256sum "$archive"; done > "$(basename "$checksum_file")")
  elif command -v shasum >/dev/null 2>&1; then
    (cd "$IMTREX_PACKAGE_DIR" && for archive in *.zip; do shasum -a 256 "$archive"; done > "$(basename "$checksum_file")")
  else
    warn "neither sha256sum nor shasum found, skipping SHA256SUMS"
    return 0
  fi
  ok "Checksum file: $checksum_file"
}

mkdir -p "$IMTREX_OUTPUT_DIR"
if [ "$IMTREX_PACKAGE" = "1" ]; then mkdir -p "$IMTREX_PACKAGE_DIR"; fi

old_ifs="$IFS"
IFS=','
read -r -a targets <<< "$IMTREX_TARGETS"
IFS="$old_ifs"
[ "${#targets[@]}" -gt 0 ] || die "IMTREX_TARGETS must not be empty"
for target in "${targets[@]}"; do
  target="${target//[[:space:]]/}"
  [ -n "$target" ] || continue
  build_target "$target"
done

if [ "$IMTREX_PACKAGE" = "1" ]; then
  write_checksums
  info "Release packages written to: $IMTREX_PACKAGE_DIR"
fi
