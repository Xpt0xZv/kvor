#!/bin/sh
set -eu
umask 077

REPO="Xpt0xZv/kvor"
VERSION="${KVOR_VERSION:-latest}"
INSTALL_DIR="${KVOR_INSTALL_DIR:-${HOME}/.local/bin}"
TMP_DIR=""
STAGED=""

die() {
  printf 'kvor-install: error: %s\n' "$1" >&2
  exit 1
}

cleanup() {
  if [ -n "${STAGED}" ] && [ -e "${STAGED}" ]; then
    rm -f -- "${STAGED}"
  fi
  if [ -n "${TMP_DIR}" ] && [ -d "${TMP_DIR}" ]; then
    rm -rf -- "${TMP_DIR}"
  fi
}
trap cleanup EXIT HUP INT TERM

validate_install_dir() {
  case "$1" in
    '') die "KVOR_INSTALL_DIR must not be empty" ;;
    /*) ;;
    *) die "KVOR_INSTALL_DIR must be an absolute path" ;;
  esac
  # Reject ASCII control characters (including trailing newlines) while permitting valid UTF-8 paths.
  bad_ctrl="$(printf '%s' "$1" | LC_ALL=C tr -dc '\000-\037\177'; printf x)"
  if [ "${bad_ctrl}" != "x" ]; then
    die "KVOR_INSTALL_DIR contains control characters"
  fi
  case "/$1/" in
    */../*|*/./*) die "KVOR_INSTALL_DIR must not contain '.' or '..' segments" ;;
  esac
}

validate_tag() {
  case "$1" in
    ''|*[!A-Za-z0-9.-]*) die "invalid release tag format" ;;
  esac
  if ! printf '%s\n' "$1" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'; then
    die "release tag does not match vMAJOR.MINOR.PATCH[-prerelease]: $1"
  fi
}

detect_linux_libc() {
  arch_t="$1"
  musl_loader=""
  gnu_loader=""
  case "${arch_t}" in
    x86_64)
      [ -e /lib/ld-musl-x86_64.so.1 ] && musl_loader="yes"
      if [ -e /lib64/ld-linux-x86-64.so.2 ] || [ -e /lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 ]; then
        gnu_loader="yes"
      fi
      ;;
    aarch64)
      [ -e /lib/ld-musl-aarch64.so.1 ] && musl_loader="yes"
      if [ -e /lib/ld-linux-aarch64.so.1 ] || [ -e /lib/aarch64-linux-gnu/ld-linux-aarch64.so.1 ]; then
        gnu_loader="yes"
      fi
      ;;
  esac
  if command -v ldd >/dev/null 2>&1; then
    ldd_out="$(ldd --version 2>&1 || true)"
    case "${ldd_out}" in
      *musl*) printf 'musl\n'; return 0 ;;
      *GNU*|*GLIBC*|*EGLIBC*) printf 'gnu\n'; return 0 ;;
    esac
  fi
  if [ -n "${musl_loader}" ] && [ -z "${gnu_loader}" ]; then
    printf 'musl\n'
  elif [ -n "${gnu_loader}" ]; then
    printf 'gnu\n'
  else
    # Static musl builds work safely when libc cannot be identified.
    printf 'musl\n'
  fi
}

detect_target() {
  os="$(uname -s)"
  arch="$(uname -m)"
  case "${os}" in
    Darwin)
      case "${arch}" in
        arm64|aarch64) printf 'aarch64-apple-darwin\n' ;;
        x86_64)
          translated="$(sysctl -n sysctl.proc_translated 2>/dev/null || printf '0')"
          if [ "${translated}" = "1" ]; then
            printf 'aarch64-apple-darwin\n'
          else
            printf 'x86_64-apple-darwin\n'
          fi
          ;;
        *) die "unsupported macOS architecture: ${arch}" ;;
      esac
      ;;
    Linux)
      case "${arch}" in
        x86_64|amd64) arch_t="x86_64" ;;
        aarch64|arm64) arch_t="aarch64" ;;
        *) die "unsupported Linux architecture: ${arch}" ;;
      esac
      libc="$(detect_linux_libc "${arch_t}")"
      printf '%s-unknown-linux-%s\n' "${arch_t}" "${libc}"
      ;;
    *)
      die "unsupported operating system: ${os}"
      ;;
  esac
}

download_file() {
  url="$1"
  dest="$2"
  case "${url}" in
    https://*) ;;
    *) die "refusing non-HTTPS URL" ;;
  esac
  if command -v curl >/dev/null 2>&1; then
    curl -q --proto '=https' --tlsv1.2 --proto-redir '=https' \
      --fail --silent --show-error --location \
      --max-redirs 5 --max-filesize 262144000 --connect-timeout 15 --max-time 180 \
      --output "${dest}" -- "${url}"
  elif command -v wget >/dev/null 2>&1; then
    wget --https-only --secure-protocol=TLSv1_2 --max-redirect=5 --timeout=30 \
      -qO "${dest}" -- "${url}"
  else
    die "neither curl nor wget is available"
  fi
}

resolve_latest_tag() {
  latest_url="https://github.com/${REPO}/releases/latest"
  if command -v curl >/dev/null 2>&1; then
    final_url="$(curl -q --proto '=https' --tlsv1.2 --proto-redir '=https' \
      --fail --silent --show-error --location \
      --max-redirs 5 --connect-timeout 15 --max-time 30 \
      -w '%{url_effective}' -o /dev/null -- "${latest_url}")"
    case "${final_url}" in
      https://github.com/*/releases/tag/*) printf '%s\n' "${final_url##*/releases/tag/}" ;;
      *) die "could not resolve latest release tag from GitHub redirect" ;;
    esac
  elif command -v wget >/dev/null 2>&1; then
    api_json="${TMP_DIR}/latest.json"
    download_file "https://api.github.com/repos/${REPO}/releases/latest" "${api_json}"
    tag="$(sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "${api_json}" | head -n 1)"
    [ -n "${tag}" ] || die "could not parse tag_name from GitHub releases API"
    printf '%s\n' "${tag}"
  else
    die "neither curl nor wget is available"
  fi
}

compute_sha256() {
  file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -- "${file}" | awk '{ print $1 }' | tr 'A-F' 'a-f'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 -- "${file}" | awk '{ print $1 }' | tr 'A-F' 'a-f'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 -r -- "${file}" | awk '{ print $1 }' | tr 'A-F' 'a-f'
  else
    die "no SHA-256 tool found (expected sha256sum, shasum, or openssl)"
  fi
}

audit_archive_entries() {
  archive="$1"
  verbose_listing="${TMP_DIR}/tar-verbose.txt"
  listing="${TMP_DIR}/tar-list.txt"
  tar -tvzf "${archive}" > "${verbose_listing}"
  tar -tzf "${archive}" > "${listing}"
  [ -s "${verbose_listing}" ] || die "release archive verbose listing is empty"
  [ -s "${listing}" ] || die "release archive listing is empty"
  v_count="$(wc -l < "${verbose_listing}" | tr -d '[:space:]')"
  l_count="$(wc -l < "${listing}" | tr -d '[:space:]')"
  [ "${v_count}" = "${l_count}" ] || die "archive listing line count mismatch"
  while IFS= read -r vline; do
    case "${vline}" in
      -*|d*) ;;
      *) die "disallowed entry type in release archive (only regular files and directories permitted)" ;;
    esac
    case "${vline}" in
      *" -> "*|*" link to "*) die "link target rejected in release archive" ;;
    esac
  done < "${verbose_listing}"
  while IFS= read -r entry; do
    case "${entry}" in
      ''|/*|-*|*\\*) die "unsafe entry path in release archive" ;;
    esac
    case "/${entry}/" in
      */../*) die "path traversal entry rejected in release archive" ;;
    esac
  done < "${listing}"
}

validate_install_dir "${INSTALL_DIR}"
TARGET="$(detect_target)"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/kvor-install.XXXXXX")"

if [ "${VERSION}" = "latest" ]; then
  TAG="$(resolve_latest_tag)"
else
  TAG="${VERSION}"
fi
validate_tag "${TAG}"

ARCHIVE="kvor-${TAG}-${TARGET}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
ARCHIVE_PATH="${TMP_DIR}/${ARCHIVE}"
SUMS_PATH="${TMP_DIR}/SHA256SUMS"

printf 'kvor-install: downloading %s (%s)\n' "${TAG}" "${TARGET}"
download_file "${BASE_URL}/${ARCHIVE}" "${ARCHIVE_PATH}"
download_file "${BASE_URL}/SHA256SUMS" "${SUMS_PATH}"

RAW_SHA="$(awk -v name="${ARCHIVE}" 'NF >= 2 && ($2 == name || $2 == "*" name) { print $1; count++ } END { if (count != 1) exit 1 }' "${SUMS_PATH}")" || die "archive entry missing or duplicated in SHA256SUMS"
EXPECTED_SHA="$(printf '%s' "${RAW_SHA}" | tr 'A-F' 'a-f')"
if ! printf '%s\n' "${EXPECTED_SHA}" | grep -Eq '^[0-9a-f]{64}$'; then
  die "invalid SHA-256 digest in SHA256SUMS"
fi
ACTUAL_SHA="$(compute_sha256 "${ARCHIVE_PATH}")"
if [ "${ACTUAL_SHA}" != "${EXPECTED_SHA}" ]; then
  die "SHA-256 verification failed (expected ${EXPECTED_SHA}, got ${ACTUAL_SHA})"
fi

audit_archive_entries "${ARCHIVE_PATH}"
EXTRACT_DIR="${TMP_DIR}/extract"
mkdir -p -- "${EXTRACT_DIR}"
tar -xzf "${ARCHIVE_PATH}" -C "${EXTRACT_DIR}"

BIN_SRC=""
if [ -f "${EXTRACT_DIR}/kvor" ] && [ ! -L "${EXTRACT_DIR}/kvor" ]; then
  BIN_SRC="${EXTRACT_DIR}/kvor"
else
  for candidate in "${EXTRACT_DIR}"/*/kvor; do
    if [ -f "${candidate}" ] && [ ! -L "${candidate}" ]; then
      if [ -n "${BIN_SRC}" ]; then
        die "archive contains multiple kvor binaries"
      fi
      BIN_SRC="${candidate}"
    fi
  done
fi
[ -n "${BIN_SRC}" ] || die "kvor binary not found in verified release archive"

INSTALL_DIR_CLEAN="${INSTALL_DIR%/}"
[ -n "${INSTALL_DIR_CLEAN}" ] || die "KVOR_INSTALL_DIR must not be root"
if [ -L "${INSTALL_DIR_CLEAN}" ]; then
  die "install directory must not be a symlink: ${INSTALL_DIR_CLEAN}"
fi
mkdir -p -- "${INSTALL_DIR_CLEAN}"
[ -d "${INSTALL_DIR_CLEAN}" ] || die "install destination is not a directory: ${INSTALL_DIR_CLEAN}"

DEST="${INSTALL_DIR_CLEAN}/kvor"
if [ -L "${DEST}" ]; then
  die "install destination binary must not be a symlink: ${DEST}"
fi
STAGED="$(mktemp "${INSTALL_DIR_CLEAN}/.kvor.tmp.XXXXXX")"
cp -- "${BIN_SRC}" "${STAGED}"
chmod 0755 -- "${STAGED}"
mv -f -- "${STAGED}" "${DEST}"
STAGED=""

printf 'kvor-install: installed %s (%s)\n' "${DEST}" "${TAG}"
case ":${PATH:-}:" in
  *":${INSTALL_DIR_CLEAN}:"*) ;;
  *) printf 'kvor-install: add %s to your PATH to run kvor directly\n' "${INSTALL_DIR_CLEAN}" ;;
esac
