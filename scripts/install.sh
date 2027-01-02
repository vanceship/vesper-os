#!/bin/sh
# VesperOS POSIX /bin/sh single-binary installer, upgrader, and uninstaller.
# Enforces mandatory fail-closed SHA-256 verification before extracting any archive.
set -eu

DEFAULT_VERSION="v0.0.18"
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
  --version <TAG>       Release version tag to install (default: v0.0.18)
  --tarball <PATH>      Install offline from a local .tar.gz release archive
  --checksums <PATH>    Path to local SHA256SUMS.txt (defaults to <tarball-dir>/SHA256SUMS.txt)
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

os_kernel_name="$(uname -s 2>/dev/null || echo unknown)"

# Normalize a path to an absolute clean path while strictly refusing symlinked
# ancestor/leaf components (allowing only macOS /tmp and /var intermediate root links)
# and refusing existing non-directory components (exit 2).
validate_and_normalize_dir() {
  raw_p="$1"
  label_p="$2"
  if [ -z "$raw_p" ]; then
    echo "[VESPER_INSTALL_ERR] Empty path refused for $label_p" >&2
    exit 2
  fi
  case "$raw_p" in
    /*) abs_p="$raw_p" ;;
    *)  abs_p="$(pwd)/$raw_p" ;;
  esac

  # Check whether the raw path ends with a non-dot segment so intermediate /tmp is distinguished from leaf /tmp
  trimmed_raw="$abs_p"
  while [ "$trimmed_raw" != "/" ] && [ "${trimmed_raw%/}" != "$trimmed_raw" ]; do
    trimmed_raw="${trimmed_raw%/}"
  done

  acc_p=""
  old_ifs="$IFS"
  IFS="/"
  # shellcheck disable=SC2086
  set -f
  set -- $trimmed_raw
  set +f
  IFS="$old_ifs"

  for seg in "$@"; do
    case "$seg" in
      ""|".")
        continue
        ;;
      "..")
        echo "[VESPER_INSTALL_ERR] Refusing parent traversal '..' in $label_p: $raw_p" >&2
        exit 2
        ;;
    esac
    acc_p="$acc_p/$seg"
    if [ -L "$acc_p" ]; then
      if [ "$os_kernel_name" = "Darwin" ] && [ "$acc_p" != "$trimmed_raw" ] && { [ "$acc_p" = "/tmp" ] || [ "$acc_p" = "/var" ]; }; then
        continue
      fi
      echo "[VESPER_INSTALL_ERR] Refusing symlinked $label_p path component: $acc_p" >&2
      exit 2
    fi
    if [ -e "$acc_p" ] && [ ! -d "$acc_p" ]; then
      echo "[VESPER_INSTALL_ERR] $label_p path is not a directory: $acc_p" >&2
      exit 2
    fi
  done

  if [ -z "$acc_p" ]; then
    acc_p="/"
  fi
  printf '%s\n' "$acc_p"
}

fallback_clean_host_hooks() {
  target_home="$1"
  is_dry="$2"
  if [ -L "$target_home/.claude" ] || [ -L "$target_home/.claude/settings.json" ] || [ -L "$target_home/.cursor" ] || [ -L "$target_home/.cursor/hooks.json" ]; then
    echo "[VESPER_INSTALL_ERR] Refusing symlinked host configuration path under $target_home" >&2
    exit 2
  fi
  if { [ -e "$target_home/.claude" ] && [ ! -d "$target_home/.claude" ]; } || { [ -e "$target_home/.cursor" ] && [ ! -d "$target_home/.cursor" ]; }; then
    echo "[VESPER_INSTALL_ERR] Host configuration directory under $target_home is not a directory" >&2
    exit 2
  fi

  needs_hook_strip=0
  for cfg_f in "$target_home/.claude/settings.json" "$target_home/.cursor/hooks.json"; do
    if [ -f "$cfg_f" ]; then
      if grep -Eq 'redline_guard\.py|vesper(-rust|\.py)?(['"'"'"])?[[:space:]]+hook' "$cfg_f" 2>/dev/null; then
        needs_hook_strip=1
      fi
    fi
  done

  if [ "$needs_hook_strip" -eq 0 ]; then
    return 0
  fi

  alt_vesper="$(command -v vesper 2>/dev/null || true)"
  if [ -n "$alt_vesper" ] && [ -x "$alt_vesper" ] && [ ! -L "$alt_vesper" ]; then
    if [ "$is_dry" -eq 1 ]; then
      "$alt_vesper" deactivate --home "$target_home" --dry-run
    else
      "$alt_vesper" deactivate --home "$target_home"
    fi
    return 0
  fi

  if command -v python3 >/dev/null 2>&1; then
    PYTHONDONTWRITEBYTECODE=1 python3 -B -c '
import json, os, pathlib, sys
home = pathlib.Path(sys.argv[1])
dry = sys.argv[2] == "1"

def is_v(cmd):
    if not isinstance(cmd, str):
        return False
    if "redline_guard.py" in cmd:
        return True
    toks = cmd.replace("\x27", " ").replace("\"", " ").split()
    for a, b in zip(toks, toks[1:]):
        if os.path.basename(a) in ("vesper", "vesper-rust", "vesper.py") and b == "hook":
            return True
    return False

def atomic_0600(path, data):
    tmp = path.parent / f".{path.name}.tmp.{os.getpid()}"
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(str(tmp), str(path))

cc = home / ".claude" / "settings.json"
if cc.is_file() and not cc.is_symlink():
    doc = json.loads(cc.read_text(encoding="utf-8"))
    hooks = doc.get("hooks")
    changed = False
    if isinstance(hooks, dict):
        for ev in list(hooks.keys()):
            arr = hooks.get(ev)
            if isinstance(arr, list):
                new_arr = []
                for item in arr:
                    if isinstance(item, dict) and isinstance(item.get("hooks"), list):
                        kept = [h for h in item["hooks"] if not (isinstance(h, dict) and is_v(h.get("command")))]
                        if len(kept) != len(item["hooks"]):
                            changed = True
                        if kept:
                            cp = dict(item)
                            cp["hooks"] = kept
                            new_arr.append(cp)
                    else:
                        new_arr.append(item)
                if new_arr:
                    hooks[ev] = new_arr
                else:
                    del hooks[ev]
                    changed = True
        if not hooks:
            doc.pop("hooks", None)
    if changed and not dry:
        atomic_0600(cc, (json.dumps(doc, indent=2) + "\n").encode("utf-8"))

cu = home / ".cursor" / "hooks.json"
if cu.is_file() and not cu.is_symlink():
    doc = json.loads(cu.read_text(encoding="utf-8"))
    hooks = doc.get("hooks")
    changed = False
    if isinstance(hooks, dict):
        for ev in list(hooks.keys()):
            arr = hooks.get(ev)
            if isinstance(arr, list):
                kept = [h for h in arr if not (isinstance(h, dict) and is_v(h.get("command")))]
                if len(kept) != len(arr):
                    changed = True
                if kept:
                    hooks[ev] = kept
                else:
                    del hooks[ev]
                    changed = True
    if changed and not dry:
        atomic_0600(cu, (json.dumps(doc, indent=2) + "\n").encode("utf-8"))
' "$target_home" "$is_dry"
    return 0
  fi

  echo "[VESPER_INSTALL_ERR] Active VesperOS hooks remain under $target_home, and neither vesper nor python3 is available to edit host JSON safely" >&2
  exit 1
}

if [ -z "$home_dir" ] || [ "$home_dir" = "/" ]; then
  echo "[VESPER_INSTALL_ERR] Valid non-root --home (or \$HOME) is required" >&2
  exit 2
fi

home_dir="$(validate_and_normalize_dir "$home_dir" "--home")"
if [ "$home_dir" = "/" ]; then
  echo "[VESPER_INSTALL_ERR] Valid non-root --home (or \$HOME) is required" >&2
  exit 2
fi

if [ -n "$bin_dir_arg" ]; then
  bin_dir="$bin_dir_arg"
else
  bin_dir="$home_dir/.local/bin"
fi

bin_dir="$(validate_and_normalize_dir "$bin_dir" "--bin-dir")"
if [ -z "$bin_dir" ] || [ "$bin_dir" = "/" ] || [ "$bin_dir" = "$home_dir" ]; then
  echo "[VESPER_INSTALL_ERR] Refusing unsafe --bin-dir: $bin_dir" >&2
  exit 2
fi

if [ -n "$state_dir_arg" ]; then
  state_dir_arg="$(validate_and_normalize_dir "$state_dir_arg" "--state-dir")"
  if [ "$state_dir_arg" = "/" ]; then
    echo "[VESPER_INSTALL_ERR] Refusing root '/' as --state-dir" >&2
    exit 2
  fi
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
  eff_state="$(validate_and_normalize_dir "$eff_state" "--state-dir")"
  if [ "$eff_state" = "/" ]; then
    echo "[VESPER_INSTALL_ERR] Refusing root '/' as state directory" >&2
    exit 2
  fi
  if [ "$do_purge_data" -eq 1 ]; then
    case "$home_dir/" in
      "$eff_state/"*)
        echo "[VESPER_INSTALL_ERR] Refusing unsafe --purge-data state directory enclosing --home: $eff_state" >&2
        exit 2
        ;;
    esac
    case "$bin_dir/" in
      "$eff_state/"*)
        echo "[VESPER_INSTALL_ERR] Refusing unsafe --purge-data state directory enclosing --bin-dir: $eff_state" >&2
        exit 2
        ;;
    esac
  fi

  fallback_clean_host_hooks "$home_dir" "$dry_run"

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
  fallback_clean_host_hooks "$home_dir" "$dry_run"
  echo "VesperOS Host Hooks: INACTIVE ($bin_dir/vesper not installed)"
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

escaped_tarball_base="$(printf '%s\n' "$tarball_base" | sed 's/\\/\\\\/g')"
expected_sha="$(awk -v target="$escaped_tarball_base" '
  substr($0, 65, 2) ~ /^ [ *]$/ && substr($0, 67) == target {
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
