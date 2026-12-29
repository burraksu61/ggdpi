#!/usr/bin/env bash
# ggdpi universal installer / uninstaller for Linux
# Usage:
#   Install:   curl -fsSL https://raw.githubusercontent.com/burraksu61/ggdpi/main/install.sh | bash
#   Uninstall: curl -fsSL https://raw.githubusercontent.com/burraksu61/ggdpi/main/install.sh | bash -s -- --uninstall

set -euo pipefail

REPO="burraksu61/ggdpi"
BASE_URL="https://github.com/${REPO}/releases/latest/download"
ARCH="$(uname -m)"

info()  { printf '\033[1;36m[ggdpi]\033[0m %s\n' "$*"; }
ok()    { printf '\033[1;32m[ggdpi]\033[0m %s\n' "$*"; }
warn()  { printf '\033[1;33m[ggdpi]\033[0m %s\n' "$*"; }
error() { printf '\033[1;31m[ggdpi]\033[0m %s\n' "$*" >&2; exit 1; }

need_cmd() {
    command -v "$1" >/dev/null 2>&1 || error "Gerekli komut bulunamadı: $1"
}

SUDO=""
if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    if command -v sudo >/dev/null 2>&1; then
        SUDO="sudo"
    else
        error "Root yetkisi veya 'sudo' gerekiyor."
    fi
fi

do_uninstall() {
    info "ggdpi kaldırılıyor..."
    if command -v pacman >/dev/null 2>&1 && pacman -Qi ggdpi >/dev/null 2>&1; then
        $SUDO pacman -R --noconfirm ggdpi
    elif command -v dpkg >/dev/null 2>&1 && dpkg -s ggdpi >/dev/null 2>&1; then
        $SUDO apt-get remove -y ggdpi
    else
        $SUDO rm -f /usr/local/bin/ggdpi /usr/local/bin/ggdpi-gui \
                    /usr/bin/ggdpi /usr/bin/ggdpi-gui \
                    /usr/local/share/applications/org.ggdpi.GUI.desktop \
                    /usr/share/applications/org.ggdpi.GUI.desktop \
                    /usr/local/share/icons/hicolor/scalable/apps/ggdpi.svg \
                    /usr/share/icons/hicolor/scalable/apps/ggdpi.svg \
                    /usr/share/polkit-1/actions/org.ggdpi.policy \
                    /etc/systemd/system/ggdpi.service \
                    /usr/lib/systemd/system/ggdpi.service
    fi
    rm -f "$HOME/.local/share/applications/org.ggdpi.GUI.desktop" \
          "$HOME/.local/share/icons/hicolor/scalable/apps/ggdpi.svg" 2>/dev/null || true
    ok "ggdpi sistemden tamamen kaldırıldı."
    exit 0
}

if [[ "${1:-}" == "--uninstall" || "${1:-}" == "-u" ]]; then
    do_uninstall
fi

if [[ "$ARCH" != "x86_64" ]]; then
    error "Hazır paketler şu an yalnızca x86_64 içindir (algılanan: $ARCH). Kaynak koddan derleyin: https://github.com/${REPO}"
fi

need_cmd curl

TMPDIR_WORK="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_WORK"' EXIT

if command -v pacman >/dev/null 2>&1; then
    info "Arch / CachyOS algılandı — hazır .pkg.tar.zst paketi indiriliyor..."
    PKG_FILE="${TMPDIR_WORK}/ggdpi-x86_64.pkg.tar.zst"
    curl -fL --progress-bar "${BASE_URL}/ggdpi-x86_64.pkg.tar.zst" -o "$PKG_FILE"

    info "GUI ve paket bağımlılıkları kontrol ediliyor..."
    $SUDO pacman -S --needed --noconfirm nftables python-gobject gtk4 libadwaita polkit || \
        warn "Bazı isteğe bağlı GUI paketleri kurulamadı; CLI yine de çalışacaktır."

    info "ggdpi paketi kuruluyor..."
    $SUDO pacman -U --noconfirm "$PKG_FILE"

    # Remove stale per-user launcher if present so system launcher takes precedence
    rm -f "$HOME/.local/share/applications/org.ggdpi.GUI.desktop" 2>/dev/null || true

elif command -v apt-get >/dev/null 2>&1 && command -v dpkg >/dev/null 2>&1; then
    info "Debian / Ubuntu algılandı — hazır .deb paketi indiriliyor..."
    DEB_FILE="${TMPDIR_WORK}/ggdpi-amd64.deb"
    curl -fL --progress-bar "${BASE_URL}/ggdpi-amd64.deb" -o "$DEB_FILE"

    info "ggdpi .deb paketi kuruluyor..."
    $SUDO apt-get update -qq || true
    $SUDO apt-get install -y "$DEB_FILE"

else
    info "Genel Linux algılandı — taşınabilir paket indiriliyor..."
    TAR_FILE="${TMPDIR_WORK}/ggdpi-linux-x86_64.tar.gz"
    curl -fL --progress-bar "${BASE_URL}/ggdpi-linux-x86_64.tar.gz" -o "$TAR_FILE"

    mkdir -p "${TMPDIR_WORK}/extract"
    tar -xzf "$TAR_FILE" -C "${TMPDIR_WORK}/extract"
    $SUDO cp -r "${TMPDIR_WORK}/extract/usr/"* /usr/
    if [[ -f "${TMPDIR_WORK}/extract/etc/systemd/system/ggdpi.service" ]]; then
        $SUDO install -Dm644 "${TMPDIR_WORK}/extract/etc/systemd/system/ggdpi.service" /etc/systemd/system/ggdpi.service
    fi
    if [[ -f "${TMPDIR_WORK}/extract/etc/conf.d/ggdpi" && ! -f /etc/conf.d/ggdpi ]]; then
        $SUDO install -Dm644 "${TMPDIR_WORK}/extract/etc/conf.d/ggdpi" /etc/conf.d/ggdpi
    fi
fi

if command -v update-desktop-database >/dev/null 2>&1; then
    $SUDO update-desktop-database /usr/share/applications 2>/dev/null || true
fi

ok "Kurulum tamamlandı!"
echo ""
echo "  Uygulamayı açmak için: Başlat menüsünden 'ggdpi' yazıp tıklayın (veya: ggdpi-gui)"
echo "  Terminalden kullanmak için: sudo ggdpi --preset superonline"
echo "  Kaldırmak için: curl -fsSL https://raw.githubusercontent.com/${REPO}/main/install.sh | bash -s -- --uninstall"
