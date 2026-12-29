#!/usr/bin/env bash
# install.sh — Dead-simple installer for NSH (nsh + nshd)
# Usage: ./install.sh [--rebuild] [--system] [--server] [--uninstall] [--help]

set -euo pipefail

NSH_RELEASE_BASE_URL="${NSH_RELEASE_BASE_URL:-https://github.com/CIYAhq/nsh/releases/latest/download}"
if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]:-}" ]; then
    SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-}")" && pwd)"
else
    SCRIPT_DIR=""
fi
LOCAL_CHECKOUT=0
if [ -n "$SCRIPT_DIR" ] && [ -f "${SCRIPT_DIR}/Cargo.toml" ] && grep -q 'crates/nsh-cli' "${SCRIPT_DIR}/Cargo.toml" 2>/dev/null; then
    LOCAL_CHECKOUT=1
fi
SERVICE_NAME="nshd.service"
USER_SYSTEMD_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
SERVICE_PATH="${USER_SYSTEMD_DIR}/${SERVICE_NAME}"
NSH_STATE_DIR="${HOME}/.nsh"
IDENTITY_DIR="${NSH_STATE_DIR}/identity"
FINGERPRINT_FILE="${IDENTITY_DIR}/fingerprint.txt"

SYSTEM_INSTALL=0
SERVER_SETUP=0
REBUILD=0
UNINSTALL=0
TMP_STAGE=""

cleanup_tmp_stage() {
    if [ -n "${TMP_STAGE:-}" ] && [ -d "$TMP_STAGE" ]; then
        rm -rf "$TMP_STAGE"
    fi
}
trap cleanup_tmp_stage EXIT

# Colors (only when stdout is a TTY)
if [ -t 1 ]; then
    BOLD=$'\033[1m'
    GREEN=$'\033[32m'
    YELLOW=$'\033[33m'
    RED=$'\033[31m'
    CYAN=$'\033[36m'
    RESET=$'\033[0m'
else
    BOLD="" GREEN="" YELLOW="" RED="" CYAN="" RESET=""
fi

info()  { printf '%s==>%s %s\n' "${CYAN}${BOLD}" "${RESET}" "$*"; }
ok()    { printf '%s✓%s %s\n'   "${GREEN}${BOLD}" "${RESET}" "$*"; }
warn()  { printf '%s!%s %s\n'   "${YELLOW}${BOLD}" "${RESET}" "$*" >&2; }
err()   { printf '%s✗%s %s\n'   "${RED}${BOLD}" "${RESET}" "$*" >&2; }

usage() {
    cat <<'EOF'
NSH Installer — Post-Quantum, Carrier-Agile Drop-In Successor to SSH

Usage:
  ./install.sh [OPTIONS]

Options:
  (default)       Install `nsh` and `nshd` to ~/.local/bin (no sudo required).
                  Runs `cargo build --release --workspace` automatically if needed.
  --rebuild       Force a fresh `cargo build --release --workspace` before installing.
  --system        Install `nsh` and `nshd` to /usr/local/bin (uses sudo if not root).
  --server        Install binaries AND configure a permanent, authenticated
                  `systemd --user` service (~/.config/systemd/user/nshd.service)
                  with KillMode=process (upgrades never kill live sessions).
  --uninstall     Remove `nsh`, `nshd`, and the user systemd unit (combine with
                  --system to remove from /usr/local/bin).
  -h, --help      Show this help message and exit.

Examples:
  ./install.sh                  # Zero-sudo local install into ~/.local/bin
  ./install.sh --rebuild        # Rebuild release binaries and reinstall
  ./install.sh --system         # System-wide install into /usr/local/bin
  ./install.sh --server         # Install + enable persistent user `nshd` daemon
  ./install.sh --uninstall      # Cleanly remove binaries and user service
EOF
}

parse_args() {
    while [ $# -gt 0 ]; do
        case "$1" in
            --system)
                SYSTEM_INSTALL=1
                ;;
            --server)
                SERVER_SETUP=1
                ;;
            --rebuild)
                REBUILD=1
                ;;
            --uninstall)
                UNINSTALL=1
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                err "Unknown option: $1"
                printf '\n' >&2
                usage >&2
                exit 1
                ;;
        esac
        shift
    done
}

run_privileged() {
    if [ "$(id -u)" -eq 0 ]; then
        "$@"
    else
        if ! command -v sudo >/dev/null 2>&1; then
            err "Installing/uninstalling in /usr/local/bin requires root or sudo."
            exit 1
        fi
        sudo "$@"
    fi
}

systemd_user_reachable() {
    command -v systemctl >/dev/null 2>&1 && systemctl --user show-environment >/dev/null 2>&1
}

detect_platform() {
    local raw_os raw_arch
    raw_os="$(uname -s)"
    raw_arch="$(uname -m)"
    case "${raw_os}:${raw_arch}" in
        Linux:x86_64|Linux:amd64)
            printf '%s' "linux-x86_64"
            ;;
        Linux:aarch64|Linux:arm64)
            printf '%s' "linux-aarch64"
            ;;
        Darwin:arm64|Darwin:aarch64)
            printf '%s' "macos-aarch64"
            ;;
        Darwin:x86_64|Darwin:amd64)
            printf '%s' "macos-x86_64"
            ;;
        *)
            err "Unsupported platform for prebuilt download: ${raw_os} ${raw_arch} (supported: linux-x86_64, linux-aarch64, macos-aarch64, macos-x86_64; build from source with cargo)."
            exit 1
            ;;
    esac
}

verify_sha256() {
    local file="$1"
    local expected="$2"
    local actual=""
    if command -v sha256sum >/dev/null 2>&1; then
        actual="$(sha256sum "$file" | awk '{print $1}')"
    elif command -v shasum >/dev/null 2>&1; then
        actual="$(shasum -a 256 "$file" | awk '{print $1}')"
    else
        err "Neither sha256sum nor shasum found to verify download integrity."
        exit 1
    fi
    if [ "$actual" != "$expected" ]; then
        err "SHA-256 checksum mismatch for ${file}: expected ${expected}, got ${actual}"
        exit 1
    fi
}

download_prebuilt_binaries() {
    local stage_dir="$1"
    local suffix
    suffix="$(detect_platform)"
    local base="${NSH_RELEASE_BASE_URL%/}"

    if ! command -v curl >/dev/null 2>&1; then
        err "curl is required to download prebuilt NSH binaries."
        exit 1
    fi

    info "Downloading prebuilt NSH (${suffix}) from ${base}..."
    curl -fsSL "${base}/SHA256SUMS" -o "${stage_dir}/SHA256SUMS"

    local bin
    for bin in nsh nshd; do
        local artifact="${bin}-${suffix}"
        local expected
        expected="$(awk -v name="$artifact" '$2 == name || $2 == ("*" name) {print $1; exit}' "${stage_dir}/SHA256SUMS")"
        if [ -z "$expected" ]; then
            err "No checksum entry for '${artifact}' in SHA256SUMS (release may still be building)."
            exit 1
        fi
        curl -fsSL "${base}/${artifact}" -o "${stage_dir}/${bin}"
        verify_sha256 "${stage_dir}/${bin}" "$expected"
        chmod +x "${stage_dir}/${bin}"
        ok "Verified ${artifact} (sha256:${expected:0:12})"
    done
}

build_if_needed() {
    local nsh_bin="${SCRIPT_DIR}/target/release/nsh"
    local nshd_bin="${SCRIPT_DIR}/target/release/nshd"

    if [ "$REBUILD" -eq 1 ] || [ ! -x "$nsh_bin" ] || [ ! -x "$nshd_bin" ]; then
        if ! command -v cargo >/dev/null 2>&1; then
            err "cargo not found on PATH. Install Rust from https://rustup.rs and retry."
            exit 1
        fi
        info "Building release binaries (cargo build --release --workspace)..."
        (cd "$SCRIPT_DIR" && cargo build --release --workspace)
    else
        info "Using existing release binaries in target/release/ (pass --rebuild to recompile)."
    fi

    if [ ! -x "$nsh_bin" ] || [ ! -x "$nshd_bin" ]; then
        err "Expected release binaries not found at ${nsh_bin} and ${nshd_bin}."
        exit 1
    fi
}

install_binary_atomic() {
    local src="$1"
    local dst_dir="$2"
    local name="$3"
    local dst="${dst_dir}/${name}"
    local tmp="${dst_dir}/.${name}.tmp.$$"

    # Atomic replace avoids ETXTBSY when upgrading a running nshd (KillMode=process).
    if [ "$SYSTEM_INSTALL" -eq 1 ]; then
        run_privileged mkdir -p "$dst_dir"
        run_privileged install -m 0755 "$src" "$tmp"
        run_privileged mv -f "$tmp" "$dst"
    else
        mkdir -p "$dst_dir"
        install -m 0755 "$src" "$tmp"
        mv -f "$tmp" "$dst"
    fi
}

check_path_hint() {
    local bin_dir="$1"
    local display_dir="$bin_dir"
    if [ "$bin_dir" = "${HOME}/.local/bin" ]; then
        display_dir="\$HOME/.local/bin"
    fi
    case ":${PATH:-}:" in
        *":${bin_dir}:"*)
            return 0
            ;;
        *)
            printf '\n'
            warn "${bin_dir} is not currently on your \$PATH."
            printf 'Add it now with:\n\n'
            printf '  %sexport PATH="%s:$PATH"%s\n\n' "${BOLD}" "${display_dir}" "${RESET}"
            printf 'To persist across shells, append that line to ~/.bashrc or ~/.zshrc.\n'
            ;;
    esac
}

ensure_host_fingerprint() {
    local nshd_bin="$1"
    local service_started="${2:-0}"
    local fp=""

    # If systemd just started nshd, give it up to 2s to write fingerprint.txt.
    if [ "$service_started" -eq 1 ]; then
        local i=0
        while [ "$i" -lt 20 ]; do
            if [ -s "$FINGERPRINT_FILE" ]; then
                fp="$(tr -d '[:space:]' < "$FINGERPRINT_FILE")"
                break
            fi
            sleep 0.1
            i=$((i + 1))
        done
    elif [ -s "$FINGERPRINT_FILE" ]; then
        fp="$(tr -d '[:space:]' < "$FINGERPRINT_FILE")"
    fi

    # If still absent (e.g. systemd user bus unavailable), initialize identity on ephemeral loopback ports.
    if [ -z "$fp" ] && [ -x "$nshd_bin" ]; then
        mkdir -p "$IDENTITY_DIR"
        local tmp_out
        tmp_out="$(mktemp)"
        "$nshd_bin" \
            --quic-listen 127.0.0.1:0 \
            --h2-listen 127.0.0.1:0 \
            --identity-dir "$IDENTITY_DIR" \
            --print-ready >"$tmp_out" 2>/dev/null &
        local pid=$!
        local j=0
        while [ "$j" -lt 30 ]; do
            if [ -s "$FINGERPRINT_FILE" ] || [ -s "$tmp_out" ]; then
                break
            fi
            kill -0 "$pid" 2>/dev/null || break
            sleep 0.1
            j=$((j + 1))
        done
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true

        if [ -s "$FINGERPRINT_FILE" ]; then
            fp="$(tr -d '[:space:]' < "$FINGERPRINT_FILE")"
        elif [ -s "$tmp_out" ]; then
            fp="$(sed -n 's/.*"fingerprint":"\([^"]*\)".*/\1/p' "$tmp_out" | head -n 1)"
        fi
        rm -f "$tmp_out"
    fi

    printf '%s' "$fp"
}

setup_server_service() {
    local bin_dir="$1"
    local exec_nshd
    if [ "$SYSTEM_INSTALL" -eq 1 ]; then
        exec_nshd="/usr/local/bin/nshd"
    else
        exec_nshd="%h/.local/bin/nshd"
    fi

    info "Configuring authenticated systemd --user service (${SERVICE_PATH})..."
    mkdir -p "$USER_SYSTEMD_DIR"
    mkdir -p "$NSH_STATE_DIR"
    chmod 700 "$NSH_STATE_DIR"

    cat > "$SERVICE_PATH" <<EOF
[Unit]
Description=NSH Post-Quantum Dual-Stack Server Daemon
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${exec_nshd} --quic-listen 0.0.0.0:4433 --h2-listen 0.0.0.0:4434 --authorized-keys %h/.ssh/authorized_keys --audit-log %h/.nsh/audit.jsonl
Restart=on-failure
RestartSec=2
# Never kill live user shells/sessions during daemon upgrades
KillMode=process
LimitNOFILE=65536

[Install]
WantedBy=default.target
EOF
    ok "Wrote ${SERVICE_PATH}"

    if [ ! -f "${HOME}/.ssh/authorized_keys" ]; then
        warn "${HOME}/.ssh/authorized_keys does not exist yet."
        printf '  Add your client Ed25519 SSH public key to %s/.ssh/authorized_keys before connecting.\n' "$HOME"
    fi

    # Enable lingering so the user daemon survives logout / reboots.
    if command -v loginctl >/dev/null 2>&1; then
        if loginctl enable-linger "${USER:-$(id -un)}" >/dev/null 2>&1; then
            ok "Enabled systemd lingering for ${USER:-$(id -un)}."
        else
            warn "Could not enable lingering automatically (run: sudo loginctl enable-linger ${USER:-$(id -un)})."
        fi
    fi

    local service_started=0
    if systemd_user_reachable; then
        systemctl --user daemon-reload
        systemctl --user enable "$SERVICE_NAME" >/dev/null 2>&1 || true
        if systemctl --user restart "$SERVICE_NAME"; then
            ok "Started and enabled ${SERVICE_NAME} via systemd --user."
            service_started=1
        else
            warn "systemd --user failed to start ${SERVICE_NAME}. Check: journalctl --user -u ${SERVICE_NAME} -n 30"
        fi
    else
        warn "systemd --user bus is not reachable in this environment; unit installed but not started."
        printf '  Start later with: %ssystemctl --user daemon-reload && systemctl --user enable --now %s%s\n' \
            "${BOLD}" "${SERVICE_NAME}" "${RESET}"
    fi

    local fp
    fp="$(ensure_host_fingerprint "${bin_dir}/nshd" "$service_started")"

    printf '\n'
    printf '%sNSH Server Ready%s\n' "${BOLD}${GREEN}" "${RESET}"
    printf '  Service unit : %s\n' "$SERVICE_PATH"
    printf '  Audit log    : %s/audit.jsonl\n' "$NSH_STATE_DIR"
    printf '  Auth keys    : %s/.ssh/authorized_keys\n' "$HOME"
    printf '  Firewall     : Open %sUDP 4433%s (QUIC primary) and %sTCP 4434%s (HTTP/2 fallback)\n' \
        "${BOLD}" "${RESET}" "${BOLD}" "${RESET}"
    if [ -n "$fp" ]; then
        printf '  Fingerprint  : %s%s%s\n' "${BOLD}${CYAN}" "$fp" "${RESET}"
        printf '\n'
        printf 'Connect from any client with pinned verification:\n'
        printf '  %snsh --fingerprint %s %s@<this-host>%s\n' \
            "${BOLD}" "$fp" "${USER:-$(id -un)}" "${RESET}"
    elif [ "$service_started" -eq 1 ]; then
        printf '  Fingerprint  : Check %s or run: journalctl --user -u %s -n 5\n' \
            "$FINGERPRINT_FILE" "$SERVICE_NAME"
    else
        printf '  Fingerprint  : Generated on first start at %s\n' "$FINGERPRINT_FILE"
    fi
}

do_uninstall() {
    local bin_dir
    if [ "$SYSTEM_INSTALL" -eq 1 ]; then
        bin_dir="/usr/local/bin"
    else
        bin_dir="${HOME}/.local/bin"
    fi

    info "Uninstalling NSH..."

    if [ -f "$SERVICE_PATH" ]; then
        if systemd_user_reachable; then
            systemctl --user disable --now "$SERVICE_NAME" >/dev/null 2>&1 || true
        fi
        rm -f "$SERVICE_PATH"
        if systemd_user_reachable; then
            systemctl --user daemon-reload >/dev/null 2>&1 || true
        fi
        ok "Removed ${SERVICE_PATH}"
    fi

    local removed_any=0
    local bin
    for bin in nsh nshd; do
        local target="${bin_dir}/${bin}"
        if [ -e "$target" ] || [ -L "$target" ]; then
            if [ "$SYSTEM_INSTALL" -eq 1 ]; then
                run_privileged rm -f "$target"
            else
                rm -f "$target"
            fi
            ok "Removed ${target}"
            removed_any=1
        fi
    done

    if [ "$removed_any" -eq 0 ]; then
        warn "No nsh/nshd binaries found in ${bin_dir}."
    fi

    if [ "$SYSTEM_INSTALL" -eq 0 ] && { [ -e /usr/local/bin/nsh ] || [ -e /usr/local/bin/nshd ]; }; then
        warn "Found system-wide binaries in /usr/local/bin. Run './install.sh --uninstall --system' to remove them too."
    fi

    if [ -d "$NSH_STATE_DIR" ]; then
        printf 'Note: Host identity and audit logs in %s were preserved (remove manually with: rm -rf %s).\n' \
            "$NSH_STATE_DIR" "$NSH_STATE_DIR"
    fi
}

main() {
    parse_args ${1+"$@"}

    if [ "$UNINSTALL" -eq 1 ]; then
        do_uninstall
        exit 0
    fi

    local bin_dir
    if [ "$SYSTEM_INSTALL" -eq 1 ]; then
        bin_dir="/usr/local/bin"
    else
        bin_dir="${HOME}/.local/bin"
    fi

    local src_nsh src_nshd
    if [ "$LOCAL_CHECKOUT" -eq 1 ]; then
        build_if_needed
        src_nsh="${SCRIPT_DIR}/target/release/nsh"
        src_nshd="${SCRIPT_DIR}/target/release/nshd"
    else
        TMP_STAGE="$(mktemp -d)"
        download_prebuilt_binaries "$TMP_STAGE"
        src_nsh="${TMP_STAGE}/nsh"
        src_nshd="${TMP_STAGE}/nshd"
    fi

    info "Installing nsh and nshd into ${bin_dir}..."
    install_binary_atomic "$src_nsh"  "$bin_dir" "nsh"
    install_binary_atomic "$src_nshd" "$bin_dir" "nshd"
    ok "Installed ${bin_dir}/nsh"
    ok "Installed ${bin_dir}/nshd"

    if [ "$LOCAL_CHECKOUT" -eq 1 ]; then
        mkdir -p "${NSH_STATE_DIR}"
        chmod 700 "${NSH_STATE_DIR}" 2>/dev/null || true
        printf '%s\n' "${SCRIPT_DIR}" > "${NSH_STATE_DIR}/source_dir"
        ok "Saved source checkout path to ${NSH_STATE_DIR}/source_dir"
    fi

    if [ "$SERVER_SETUP" -eq 1 ]; then
        setup_server_service "$bin_dir"
    fi

    check_path_hint "$bin_dir"

    printf '\n'
    ok "Done! Run 'nsh --help' to get started."
}

main ${1+"$@"}
