#!/usr/bin/env bash
# ============================================================================
# Scutarius quick installer (Ubuntu 26.04 LTS, amd64).
#
# One-liner:
#   curl -fsSL https://raw.githubusercontent.com/Inboxes-CIG/Scutarius/main/get.sh -o /tmp/get.sh
#   sudo bash /tmp/get.sh
#
# Downloads the current source archive from GitHub, extracts it to a temporary
# directory and runs provision/install.sh with all arguments passed through
# (for example --de, --interactive, --non-interactive, --dry-run, --help).
# If an existing installation is found and no mode flag was given, --update is
# added automatically so configuration, users and certificates are preserved.
#
# Optional environment overrides (mainly for forks/tests):
#   SCUTARIUS_REPO            default Inboxes-CIG/Scutarius
#   SCUTARIUS_BRANCH          default main
#   SCUTARIUS_GET_ARCHIVE_URL full tarball URL (overrides repo/branch)
# ============================================================================
set -Eeuo pipefail

REPO="${SCUTARIUS_REPO:-Inboxes-CIG/Scutarius}"
BRANCH="${SCUTARIUS_BRANCH:-main}"
ARCHIVE_URL="${SCUTARIUS_GET_ARCHIVE_URL:-https://github.com/${REPO}/archive/refs/heads/${BRANCH}.tar.gz}"

LANG_DE=0
for arg in "$@"; do
    case "$arg" in
        --de|--deutsch) LANG_DE=1 ;;
        --en|--english) LANG_DE=0 ;;
    esac
done
unset arg

say() {
    if [[ "$LANG_DE" -eq 1 ]]; then
        printf '%s\n' "$1"
    else
        printf '%s\n' "$2"
    fi
}
die() {
    if [[ "$LANG_DE" -eq 1 ]]; then
        printf 'FEHLER: %s\n' "$1" >&2
    else
        printf 'ERROR: %s\n' "$2" >&2
    fi
    exit 1
}

# Re-run with sudo if started as a normal user from a script file. With
# `curl ... | bash` there is no script file to re-run, so ask for sudo.
if [[ "$(id -u)" -ne 0 ]]; then
    if [[ -f "$0" && -r "$0" ]]; then
        say "Nicht als root gestartet - starte mit sudo neu..." "Not started as root - re-running with sudo..."
        exec sudo bash "$0" "$@"
    fi
    die "Bitte mit sudo ausfuehren: sudo bash /tmp/get.sh" "Please run with sudo: sudo bash /tmp/get.sh"
fi

ARCH="$(uname -m)"
case "$ARCH" in
    x86_64|amd64) ;;
    *)
        die "Nicht unterstuetzte Architektur: $ARCH (Scutarius benoetigt amd64/x86_64)" \
            "Unsupported architecture: $ARCH (Scutarius requires amd64/x86_64)"
        ;;
esac

command -v curl >/dev/null 2>&1 || die "curl fehlt (bitte 'apt-get install -y curl' ausfuehren)" "curl is missing (please run 'apt-get install -y curl')"
command -v tar >/dev/null 2>&1 || die "tar fehlt (bitte 'apt-get install -y tar' ausfuehren)" "tar is missing (please run 'apt-get install -y tar')"

TMP="$(mktemp -d "${TMPDIR:-/tmp}/scutarius-get.XXXXXX")"
cleanup() {
    rm -rf "$TMP"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

say "Lade Scutarius (${REPO}, ${BRANCH})..." "Downloading Scutarius (${REPO}, ${BRANCH})..."
if ! curl -fsSL --retry 3 --retry-delay 2 --connect-timeout 15 "$ARCHIVE_URL" -o "$TMP/scutarius.tar.gz"; then
    die "Download fehlgeschlagen: $ARCHIVE_URL" "Download failed: $ARCHIVE_URL"
fi
say "Entpacke Quellarchiv..." "Extracting source archive..."
if ! tar -xzf "$TMP/scutarius.tar.gz" -C "$TMP"; then
    die "Archiv konnte nicht entpackt werden (ungueltiger Download?)" "Archive could not be extracted (invalid download?)"
fi

ROOT=""
for dir in "$TMP"/*; do
    if [[ -d "$dir" && -f "$dir/provision/install.sh" && -f "$dir/provision/console_wizard.sh" ]]; then
        ROOT="$dir"
        break
    fi
done
if [[ -z "$ROOT" && -f "$TMP/provision/install.sh" && -f "$TMP/provision/console_wizard.sh" ]]; then
    ROOT="$TMP"
fi
if [[ -z "$ROOT" || ! -f "$ROOT/webgui/app/config.py" ]]; then
    die "Archiv enthaelt kein gueltiges Scutarius-Quellverzeichnis (provision/install.sh und webgui/app/config.py fehlen)" \
        "Archive does not contain a valid Scutarius source tree (provision/install.sh and webgui/app/config.py missing)"
fi

# Existing installation and no explicit installer mode: default to update.
if [[ -s /etc/scutarius/config.json && -s /etc/scutarius/users.json ]]; then
    ADD_UPDATE=1
    for arg in "$@"; do
        case "$arg" in
            --update|--interactive|--non-interactive|--auto|-y|-i|--dry-run|-n|--backup-only|--help|-h)
                ADD_UPDATE=0
                ;;
        esac
    done
    unset arg
    if [[ "$ADD_UPDATE" -eq 1 ]]; then
        say "Bestehende Scutarius-Installation erkannt - starte Update (--update)." \
            "Existing Scutarius installation detected - starting update (--update)."
        set -- --update "$@"
    fi
fi

say "Starte Scutarius-Installer..." "Starting Scutarius installer..."
cd "$ROOT"
set +e
bash "$ROOT/provision/install.sh" "$@"
rc=$?
set -e
exit "$rc"
