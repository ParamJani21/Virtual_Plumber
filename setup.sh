#!/bin/sh
# Installs everything the dashboard needs. Asks nothing and is safe to repeat.
#
# Works on any Linux distribution (and WSL) on x86-64 and ARM64. The scanners
# are the official builds, pinned and checked against the SHA-256 sums below,
# and are kept inside this folder. Root is only used to install missing basics
# such as git or python3 with the system's package manager.
set -eu
cd "$(dirname "$0")"
umask 077

OPENGREP=2.2.0 TRIVY=0.77.0 TRUFFLEHOG=3.101.0 SNYK=1.1310.0 CADDY=2.11.9
ROOT=$PWD
BIN=$ROOT/.tools/bin
RULES=rules/opengrep-rules
FAILED=''
GITHUB=https://github.com

say() { printf '%s\n' "$*"; }
die() { say "ERROR: $*" >&2; exit 1; }
has() { command -v "$1" >/dev/null 2>&1; }

[ "$(uname -s)" = Linux ] || die 'Run this on Linux, or inside WSL on Windows.'
case $(uname -m) in
    x86_64|amd64) CPU=x64 ;;
    aarch64|arm64) CPU=arm64 ;;
    *) die "Unsupported processor: $(uname -m). x86-64 or ARM64 is needed." ;;
esac
LIBC=glibc
for f in /lib/ld-musl-*; do [ -e "$f" ] && LIBC=musl; done

# ------------------------------------------------------------ System packages

# Finds a suitable Python: some systems keep an old python3 next to newer ones.
PYTHON=''
python_ready() {
    for p in python3 python3.14 python3.13 python3.12 python3.11 python3.10; do
        if has $p && $p -c 'import sys, ensurepip, venv; sys.exit(sys.version_info < (3, 10))' 2>/dev/null; then
            PYTHON=$p
            return 0
        fi
    done
    return 1
}
basics_ready() {
    python_ready && has git && has curl && has tar && has gzip && has sha256sum &&
        { [ "$LIBC" = glibc ] || [ -n "$(find /usr/lib -name 'libstdc++.so*' 2>/dev/null)" ]; }
}
as_root() {
    if [ "$(id -u)" = 0 ]; then "$@"
    elif has sudo; then sudo "$@"
    elif has doas; then doas "$@"
    else die "Missing basics need root to install. Run as root: $*"
    fi
}

say '==> System packages'
if basics_ready; then
    say '    Already installed'
else
    if has apt-get; then
        as_root apt-get update -qq
        as_root env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq git curl tar gzip coreutils ca-certificates python3 python3-venv
    elif has dnf || has yum; then
        has dnf && PM=dnf || PM=yum
        # Minimal images ship curl-minimal, which conflicts with curl.
        has curl || as_root $PM install -y -q curl
        as_root $PM install -y -q git tar gzip ca-certificates python3 python3-pip
        # RHEL, Alma, Rocky and Oracle 8 and 9 offer newer versions separately.
        python_ready || as_root $PM install -y -q python3.12 python3.12-pip || as_root $PM install -y -q python3.11 python3.11-pip
    elif has zypper; then as_root zypper --non-interactive --quiet install git curl tar gzip coreutils ca-certificates python3 python3-pip
    elif has pacman; then
        # Fetch the package list only if there is none: refreshing it on a
        # system that is not fully updated can break other packages.
        ls /var/lib/pacman/sync/*.db >/dev/null 2>&1 && SYNC=-S || SYNC=-Sy
        as_root pacman $SYNC --needed --noconfirm git curl tar gzip coreutils ca-certificates python
    elif has apk; then as_root apk add --quiet git curl tar gzip coreutils ca-certificates python3 libstdc++
    elif has xbps-install; then as_root xbps-install -Sy git curl tar gzip coreutils ca-certificates python3
    else die 'Unknown package manager. Install git, curl, tar, gzip and python3 (3.10+, with venv), then run this again.'
    fi
    python_ready || die 'Python 3.10 or newer with the venv module is needed. Install it, then run this again.'
    basics_ready || die 'Some basics are still missing: git, curl, tar, gzip or sha256sum.'
fi

# Isolates the scanners. Optional: Linux's own Landlock is used without it.
if ! has bwrap && { [ "$(id -u)" = 0 ] || sudo -n true 2>/dev/null; }; then
    if has apt-get; then as_root apt-get install -y -qq bubblewrap
    elif has dnf; then as_root dnf install -y -q bubblewrap
    elif has yum; then as_root yum install -y -q bubblewrap
    elif has zypper; then as_root zypper --non-interactive --quiet install bubblewrap
    elif has pacman; then as_root pacman -S --needed --noconfirm bubblewrap
    elif has apk; then as_root apk add --quiet bubblewrap
    elif has xbps-install; then as_root xbps-install -Sy bubblewrap
    fi || true
fi
has bwrap || say '    Tip: install the package "bubblewrap" for the strongest scanner isolation'

# --------------------------------------------------------------- Application

say '==> Python packages'
[ -x venv/bin/python ] && venv/bin/python -c '' 2>/dev/null || "$PYTHON" -m venv --clear venv
venv/bin/python -m pip install --quiet --disable-pip-version-check -r requirements.txt

say '==> Settings'
if [ ! -f .env ]; then
    sed 's/^COMPANY_NAME=.*/COMPANY_NAME=Virtual Plumber/' .env.example > .env
elif ! grep -q '^COMPANY_NAME=' .env; then
    printf '\nCOMPANY_NAME=Virtual Plumber\n' >> .env
fi
chmod 600 .env
say '    Change COMPANY_NAME in .env to show your own company name'

# ------------------------------------------------------------------ Scanners

# install_tool NAME VERSION SHA256 URL: a binary, or a .tar.gz containing it
install_tool() {
    stamp=$BIN/.$1-$2
    [ -x "$BIN/$1" ] && [ -f "$stamp" ] && return 0
    work=$(mktemp -d "$ROOT/.tools/$1.XXXXXX")
    if curl -fsSL --proto '=https' --retry 3 --connect-timeout 20 -o "$work/download" "$4" &&
        printf '%s  %s\n' "$3" "$work/download" | sha256sum -c - >/dev/null 2>&1 &&
        case $4 in
            *.tar.gz) tar -xzf "$work/download" -C "$work" "$1" ;;
            *) mv "$work/download" "$work/$1" ;;
        esac && chmod 700 "$work/$1" && mv -f "$work/$1" "$BIN/$1"
    then
        rm -rf "$work" "$BIN/.$1-"*
        : > "$stamp"
    else
        rm -rf "$work"
        say "    $1: download failed or the checksum does not match" >&2
        return 1
    fi
}

say '==> Scanners (about 500 MB the first time)'
mkdir -p "$BIN"
if [ "$CPU" = x64 ]; then
    OG_FILE=opengrep_linux_x86 OG_SUM=c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74
    TV_FILE=Linux-64bit TV_SUM=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
    TH_FILE=linux_amd64 TH_SUM=6e23e5a51c4be627243c31300c3b00f0aa8582d8de691c6be1d0a0b4e4108b67
    SN_FILE=snyk-linux SN_SUM=a7ce3733bf7f46264ba1981dc7985fb50d6cda5dfd37d35ed774f7924af4854d
    CD_FILE=linux_amd64 CD_SUM=5b8cb7faf8726a2028ad96a66e54e6e81e8f361bc6175e5d22bbd997cc5177fb
    [ $LIBC = glibc ] || { SN_FILE=snyk-alpine; SN_SUM=847e01d6f1cfc20ebaa73d8cd6553714850309b9c3a9a45f560eb0ce54a1aab8; }
else
    OG_FILE=opengrep_linux_aarch64 OG_SUM=135a399a546e555f386dec49fd66ccd4a569245d0e304b0109974c98d97470ca
    TV_FILE=Linux-ARM64 TV_SUM=fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595
    TH_FILE=linux_arm64 TH_SUM=24238c8ce1fd697755db00a229378c629e1f99bef43649e26632e845c3dcf0ea
    SN_FILE=snyk-linux-arm64 SN_SUM=fd7f15ac4bd466e76378d0fdea4e10f05e70446c7f7781cec4abd2602108b09f
    CD_FILE=linux_arm64 CD_SUM=5e377cff994fc9362a6fcf695c53f226cfca3a3ef85bd3a3687cf252d6310165
    [ $LIBC = glibc ] || { SN_FILE=snyk-alpine-arm64; SN_SUM=a07eef1ef180d6114c63bc7a1779ebb606397086d11653801629e590113c1472; }
fi
# Downloaded at the same time; each one is checked again below.
install_tool opengrep $OPENGREP $OG_SUM "$GITHUB/opengrep/opengrep/releases/download/v$OPENGREP/$OG_FILE" &
install_tool trivy $TRIVY $TV_SUM "$GITHUB/aquasecurity/trivy/releases/download/v$TRIVY/trivy_${TRIVY}_$TV_FILE.tar.gz" &
install_tool trufflehog $TRUFFLEHOG $TH_SUM "$GITHUB/trufflesecurity/trufflehog/releases/download/v$TRUFFLEHOG/trufflehog_${TRUFFLEHOG}_$TH_FILE.tar.gz" &
install_tool snyk $SNYK $SN_SUM "$GITHUB/snyk/cli/releases/download/v$SNYK/$SN_FILE" &
wait

for tool in opengrep trivy trufflehog snyk; do
    if [ -x "$BIN/$tool" ] && HOME=$ROOT/.tools "$BIN/$tool" --version >/dev/null 2>&1; then
        say "    $tool: ready"
    else
        say "    $tool: NOT INSTALLED"
        FAILED="$FAILED $tool"
    fi
done

# HTTPS for other computers, only when LAN_HOST is set in .env
if grep -Eq '^LAN_HOST=.+' .env; then
    if install_tool caddy $CADDY $CD_SUM "$GITHUB/caddyserver/caddy/releases/download/v$CADDY/caddy_${CADDY}_$CD_FILE.tar.gz"
    then say '    HTTPS server: ready'
    else FAILED="$FAILED caddy"
    fi
fi

say '==> OpenGrep rules'
if [ -z "$(find $RULES -name '*.yaml' 2>/dev/null | head -n 1)" ]; then
    rm -rf "$RULES.new"
    mkdir -p rules
    if git clone --quiet --depth 1 $GITHUB/opengrep/opengrep-rules.git "$RULES.new"; then
        rm -rf "$RULES"
        mv "$RULES.new" "$RULES"
    else
        FAILED="$FAILED opengrep-rules"
    fi
fi
[ -d "$RULES" ] && say '    Ready'

say '==> Vulnerability database'
mkdir -p .scanner-home
if [ -f .scanner-home/.cache/trivy/db/trivy.db ]; then
    say '    Ready (kept up to date by each scan)'
elif [ -x "$BIN/trivy" ] && env -u XDG_CACHE_HOME HOME="$ROOT/.scanner-home" "$BIN/trivy" fs --download-db-only --quiet --disable-telemetry --skip-version-check; then
    say '    Ready'
else
    say '    Not downloaded, the first dependency scan will do it'
fi

if [ -n "$FAILED" ]; then
    say "
Not installed:$FAILED
Check the network connection and run ./setup.sh again."
    exit 1
fi
say '
Everything is installed. Start the dashboard with ./start.sh'
