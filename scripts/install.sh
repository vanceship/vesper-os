#!/bin/sh
# VesperOS POSIX /bin/sh single-binary installer, upgrader, and uninstaller.
# Enforces mandatory fail-closed SHA-256 verification before extracting any archive.
set -eu

DEFAULT_VERSION="v0.0.16"
GITHUB_REPO="${VESPER_GITHUB_REPO:-vanceship/vesper-os}"

version_arg="$DEFAULT_VERSION"
tarball_arg=""
checksums_arg=""
bin_dir_arg=""
home_dir="${VESPER_HOME_OVERRIDE:-${HOME:-}}"
state_dir_arg=""
target_override=""
do_activate=0
do_deactivate=0
do_uninstall=0
do_purge_data=0
dry_run=0

print_help() {
  cat <<'EOF'
VesperOS Single-Binary Checksum-Verifying Installer (POSIX /bin/sh)

Usage:
  sh install.sh [OPTIONS]

Options:
  --version <TAG>       Release version tag to install (default: v0.0.16)
  --tarball <PATH>      Install offline from a local .tar.gz release archive
  --checksums <PATH>    Path to local SHA256SUMS.txt (required for --tarball)
  --bin-dir <DIR>       Destination binary directory (default: <home>/.local/bin)
  --home <DIR>          Target home directory (default: $HOME)
  --state-dir <DIR>     Explicit VesperOS state directory override
  --target <TRIPLE>     Target triple override (aarch64-apple-darwin | x86_64-unknown-linux-gnu)
  --activate            Non-destructively enable Claude Code and Cursor hooks after install
  --deactivate          Non-destructively remove VesperOS hooks from Claude Code and Cursor
  --uninstall           Deactivate hooks and remove VesperOS binary (preserves .vesper data)
  --purge-data          With --uninstall, also delete <state-dir> (<home>/.vesper) data
  --dry-run             Verify and preview planned actions without modifying disk
  --help, -h            Show this help message
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --version)
      [ "$#" -ge 2 ] || { echo "[VESPER_INSTALL_ERR] --version requires a value" >&2; exit 2; }
      version_arg="$2"
      shift 2
      ;;
    --version=*)
      version_arg="${1#--version=}"
      shift
      ;;
    --tarball)
      [ "$#" -ge 2 ] || { echo "[VESPER_INSTALL_ERR] --tarball requires a path" >&2; exit 2; }
      tarball_arg="$2"
      shift 2
      ;;
    --tarball=*)
      tarball_arg="${1#--tarball=}"
      shift
      ;;
    --checksums)
      [ "$#" -ge 2 ] || { echo "[VESPER_INSTALL_ERR] --checksums requires a path" >&2; exit 2; }
      checksums_arg="$2"
      shift 2
      ;;
    --checksums=*)
      checksums_arg="${1#--checksums=}"
      shift
      ;;
    --bin-dir)
      [ "$#" -ge 2 ] || { echo "[VESPER_INSTALL_ERR] --bin-dir requires a directory" >&2; exit 2; }
      bin_dir_arg="$2"
      shift 2
      ;;
    --bin-dir=*)
      bin_dir_arg="${1#--bin-dir=}"
      shift
      ;;
    --home)
      [ "$#" -ge 2 ] || { echo "[VESPER_INSTALL_ERR] --home requires a directory" >&2; exit 2; }
      home_dir="$2"
      shift 2
      ;;
    --home=*)
      home_dir="${1#--home=}"
      shift
      ;;
    --state-dir)
      [ "$#" -ge 2 ] || { echo "[VESPER_INSTALL_ERR] --state-dir requires a directory" >&2; exit 2; }
      state_dir_arg="$2"
      shift 2
      ;;
    --state-dir=*)
      state_dir_arg="${1#--state-dir=}"
      shift
      ;;
    --target)
      [ "$#" -ge 2 ] || { echo "[VESPER_INSTALL_ERR] --target requires a target triple" >&2; exit 2; }
      target_override="$2"
      shift 2
      ;;
    --target=*)
      target_override="${1#--target=}"
      shift
      ;;
    --activate)
      do_activate=1
      shift
      ;;
    --deactivate|--disable)
      do_deactivate=1
      shift
      ;;
    --uninstall)
      do_uninstall=1
      shift
      ;;
    --purge-data)
      do_purge_data=1
      shift
      ;;
    --dry-run)
      dry_run=1
      shift
      ;;
    --help|-h)
      print_help
      exit 0
      ;;
    *)
      echo "[VESPER_INSTALL_ERR] Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

if [ -z "$home_dir" ] || [ "$home_dir" = "/" ]; then
  echo "[VESPER_INSTALL_ERR] Valid non-root --home (or \$HOME) is required" >&2
  exit 2
fi

if [ -L "$home_dir" ]; then
  echo "[VESPER_INSTALL_ERR] Refusing symlinked --home directory: $home_dir" >&2
  exit 2
fi

if [ -n "$bin_dir_arg" ]; then
  bin_dir="$bin_dir_arg"
else
  bin_dir="$home_dir/.local/bin"
fi

if [ -z "$bin_dir" ] || [ "$bin_dir" = "/" ]; then
  echo "[VESPER_INSTALL_ERR] Refusing unsafe --bin-dir: $bin_dir" >&2
  exit 2
fi

if [ -L "$bin_dir" ]; then
  echo "[VESPER_INSTALL_ERR] Refusing symlinked --bin-dir: $bin_dir" >&2
  exit 2
fi

# Handle --deactivate / --uninstall lifecycle modes before any download/install.
if [ "$do_uninstall" -eq 1 ]; then
  if [ -x "$bin_dir/vesper" ] && [ ! -L "$bin_dir/vesper" ]; then
    set -- uninstall --home "$home_dir" --bin-dir "$bin_dir"
    if [ -n "$state_dir_arg" ]; then
      set -- --state-dir "$state_dir_arg" "$@"
    fi
    if [ "$do_purge_data" -eq 1 ]; then
      set -- "$@" --purge-data
    fi
    if [ "$dry_run" -eq 1 ]; then
      set -- "$@" --dry-run
    fi
    exec "$bin_dir/vesper" "$@"
  fi

  eff_state="$state_dir_arg"
  if [ -z "$eff_state" ]; then
    eff_state="${VESPER_STATE_DIR:-$home_dir/.vesper}"
  fi
  if [ -L "$home_dir/.claude" ] || [ -L "$home_dir/.claude/settings.json" ] || [ -L "$home_dir/.cursor" ] || [ -L "$home_dir/.cursor/hooks.json" ]; then
    echo "[VESPER_INSTALL_ERR] Refusing symlinked host configuration path during uninstall" >&2
    exit 2
  fi
  if [ "$dry_run" -eq 0 ]; then
    rm -f "$bin_dir/vesper" "$bin_dir/vesper-rust"
    if [ "$do_purge_data" -eq 1 ] && [ -d "$eff_state" ] && [ ! -L "$eff_state" ] && [ "$eff_state" != "/" ] && [ "$eff_state" != "$home_dir" ]; then
      find "$eff_state" -type f -exec rm -f {} +
      find "$eff_state" -type l -exec rm -f {} +
      find "$eff_state" -depth -type d -exec rmdir {} +
    fi
  fi
  echo "VesperOS Uninstall: clean (state_dir=$eff_state)"
  exit 0
fi

if [ "$do_deactivate" -eq 1 ]; then
  if [ -x "$bin_dir/vesper" ] && [ ! -L "$bin_dir/vesper" ]; then
    set -- deactivate --home "$home_dir"
    if [ -n "$state_dir_arg" ]; then
      set -- --state-dir "$state_dir_arg" "$@"
    fi
    if [ "$dry_run" -eq 1 ]; then
      set -- "$@" --dry-run
    fi
    exec "$bin_dir/vesper" "$@"
  fi
  echo "VesperOS Host Hooks: already inactive ($bin_dir/vesper not installed)"
  exit 0
fi

detect_platform_target() {
  if [ -n "$target_override" ]; then
    case "$target_override" in
      aarch64-apple-darwin|x86_64-unknown-linux-gnu)
        printf '%s\n' "$target_override"
        return 0
        ;;
      *)
        echo "[VESPER_INSTALL_ERR] Unsupported --target '$target_override'. Build from source via: cargo build --release --locked" >&2
        exit 2
        ;;
    esac
  fi
  os_name="$(uname -s 2>/dev/null || echo unknown)"
  arch_name="$(uname -m 2>/dev/null || echo unknown)"
  case "${os_name}:${arch_name}" in
    Darwin:arm64|Darwin:aarch64)
      printf '%s\n' "aarch64-apple-darwin"
      ;;
    Linux:x86_64|Linux:amd64)
      printf '%s\n' "x86_64-unknown-linux-gnu"
      ;;
    *)
      echo "[VESPER_INSTALL_ERR] Unsupported platform (${os_name}/${arch_name}). Prebuilt binaries support macOS Apple Silicon (aarch64-apple-darwin) and Linux x86_64 (x86_64-unknown-linux-gnu). Build from source with: cargo build --release --locked" >&2
      exit 2
      ;;
  esac
}

compute_sha256() {
  file_to_hash="$1"
  if command -v shasum >/dev/null 2>&1; then
    hash_line="$(shasum -a 256 < "$file_to_hash")" || return 1
  elif command -v sha256sum >/dev/null 2>&1; then
    hash_line="$(sha256sum < "$file_to_hash")" || return 1
  else
    echo "[VESPER_INSTALL_ERR] SHA-256 verification failed: neither shasum nor sha256sum found on PATH" >&2
    return 1
  fi
  printf '%s\n' "$hash_line" | awk '{print tolower($1)}'
}

download_file() {
  src_url="$1"
  dst_file="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$src_url" -o "$dst_file"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$dst_file" "$src_url"
  else
    echo "[VESPER_INSTALL_ERR] Neither curl nor wget is installed; pass --tarball and --checksums for offline installation" >&2
    return 1
  fi
}

case "$version_arg" in
  v*)
    ver_tag="$version_arg"
    ;;
  *)
    ver_tag="v$version_arg"
    ;;
esac

target_triple="$(detect_platform_target)"

stage_dir="$(mktemp -d "${TMPDIR:-/tmp}/vesper-install.XXXXXX")"
cleanup_stage() {
  if [ -n "${stage_dir:-}" ] && [ -d "$stage_dir" ] && [ ! -L "$stage_dir" ]; then
    find "$stage_dir" -type f -exec rm -f {} + 2>/dev/null || true
    find "$stage_dir" -type l -exec rm -f {} + 2>/dev/null || true
    find "$stage_dir" -depth -type d -exec rmdir {} + 2>/dev/null || true
  fi
}
trap cleanup_stage EXIT INT TERM

if [ -n "$tarball_arg" ]; then
  if [ ! -f "$tarball_arg" ] || [ -L "$tarball_arg" ]; then
    echo "[VESPER_INSTALL_ERR] SHA-256 verification failed: tarball missing or symlinked ($tarball_arg)" >&2
    exit 1
  fi
  tarball_path="$tarball_arg"
  tarball_base="$(basename "$tarball_path")"
  if [ -n "$checksums_arg" ]; then
    checksums_path="$checksums_arg"
  else
    checksums_path="$(dirname "$tarball_path")/SHA256SUMS.txt"
  fi
  if [ ! -f "$checksums_path" ] || [ -L "$checksums_path" ]; then
    echo "[VESPER_INSTALL_ERR] SHA-256 verification failed: missing or symlinked SHA256SUMS.txt ($checksums_path)" >&2
    exit 1
  fi
else
  tarball_base="vesper-${ver_tag}-${target_triple}.tar.gz"
  base_url="${VESPER_RELEASE_BASE_URL:-https://github.com/${GITHUB_REPO}/releases/download/${ver_tag}}"
  tarball_path="$stage_dir/$tarball_base"
  checksums_path="$stage_dir/SHA256SUMS.txt"
  if ! download_file "$base_url/SHA256SUMS.txt" "$checksums_path"; then
    echo "[VESPER_INSTALL_ERR] SHA-256 verification failed: unable to download $base_url/SHA256SUMS.txt" >&2
    exit 1
  fi
  if ! download_file "$base_url/$tarball_base" "$tarball_path"; then
    echo "[VESPER_INSTALL_ERR] Unable to download release archive $base_url/$tarball_base" >&2
    exit 1
  fi
fi

expected_sha="$(VESPER_ARCHIVE_NAME="$tarball_base" awk '
  substr($0, 65, 2) ~ /^ [ *]$/ && substr($0, 67) == ENVIRON["VESPER_ARCHIVE_NAME"] {
    digest = tolower(substr($0, 1, 64))
    count++
  }
  END { if (count == 1) print digest }
' < "$checksums_path")"

case "$expected_sha" in
  ""|*[!0-9a-f]*)
    echo "[VESPER_INSTALL_ERR] SHA-256 verification failed: malformed or missing digest for $tarball_base in $checksums_path" >&2
    exit 1
    ;;
esac

actual_sha="$(compute_sha256 "$tarball_path")" || exit 1
if [ "$actual_sha" != "$expected_sha" ]; then
  echo "[VESPER_INSTALL_ERR] SHA-256 verification failed for $tarball_base (expected $expected_sha, got $actual_sha)" >&2
  exit 1
fi

unpack_dir="$stage_dir/unpack"
mkdir -p "$unpack_dir"
tar -xzf "$tarball_path" -C "$unpack_dir"

staged_bin=""
for cand in "$unpack_dir"/*/vesper "$unpack_dir/vesper"; do
  if [ -f "$cand" ] && [ ! -L "$cand" ]; then
    staged_bin="$cand"
    break
  fi
done

if [ -z "$staged_bin" ]; then
  echo "[VESPER_INSTALL_ERR] Extracted archive did not contain a valid vesper binary" >&2
  exit 1
fi

chmod 0755 "$staged_bin"
ver_out="$("$staged_bin" --version)" || {
  echo "[VESPER_INSTALL_ERR] Staged vesper binary failed --version sanity check" >&2
  exit 1
}

expected_version="vesper ${ver_tag#v}"
if [ "$ver_out" != "$expected_version" ]; then
  echo "[VESPER_INSTALL_ERR] Staged vesper version mismatch: expected $expected_version, got $ver_out" >&2
  exit 1
fi

dest_bin="$bin_dir/vesper"
if [ -L "$dest_bin" ]; then
  echo "[VESPER_INSTALL_ERR] Refusing to overwrite symlinked binary path: $dest_bin" >&2
  exit 2
fi

if [ "$dry_run" -eq 1 ]; then
  echo "[DRY-RUN] Verified SHA-256 ($actual_sha) for $tarball_base ($ver_out)"
  echo "[DRY-RUN] Would install binary -> $dest_bin"
  if [ "$do_activate" -eq 1 ]; then
    if [ -n "$state_dir_arg" ]; then
      "$staged_bin" --state-dir "$state_dir_arg" activate --home "$home_dir" --bin-path "$dest_bin" --dry-run
    else
      "$staged_bin" activate --home "$home_dir" --bin-path "$dest_bin" --dry-run
    fi
  fi
  exit 0
fi

if [ ! -d "$bin_dir" ]; then
  mkdir -p "$bin_dir"
  chmod 0755 "$bin_dir"
fi

if [ -L "$bin_dir" ]; then
  echo "[VESPER_INSTALL_ERR] Refusing symlinked --bin-dir: $bin_dir" >&2
  exit 2
fi

tmp_dest="$bin_dir/.vesper.tmp.$$"
cp "$staged_bin" "$tmp_dest"
chmod 0755 "$tmp_dest"
mv -f "$tmp_dest" "$dest_bin"

echo "Installed $ver_out -> $dest_bin (SHA-256 verified: $actual_sha)"

if [ "$do_activate" -eq 1 ]; then
  if [ -n "$state_dir_arg" ]; then
    "$dest_bin" --state-dir "$state_dir_arg" activate --home "$home_dir" --bin-path "$dest_bin"
  else
    "$dest_bin" activate --home "$home_dir" --bin-path "$dest_bin"
  fi
fi

case ":${PATH:-}:" in
  *":$bin_dir:"*)
    ;;
  *)
    echo "Hint: add $bin_dir to your PATH: export PATH=\"$bin_dir:\$PATH\""
    ;;
esac
