# ggdpi

[![Build & Test](https://github.com/burraksu61/ggdpi/actions/workflows/build.yml/badge.svg)](https://github.com/burraksu61/ggdpi/actions/workflows/build.yml)
[![Latest Release](https://img.shields.io/github/v/release/burraksu61/ggdpi?label=Release&color=10b981)](https://github.com/burraksu61/ggdpi/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

### ⬇️ İndir & Kur / Download & Install

[![CachyOS / Arch Linux İndir](https://img.shields.io/badge/CachyOS%20%2F%20Arch%20Linux-Download%20.pkg.tar.zst-1793d1?style=for-the-badge&logo=archlinux&logoColor=white)](https://github.com/burraksu61/ggdpi/releases/latest/download/ggdpi-x86_64.pkg.tar.zst)
[![Ubuntu / Debian İndir](https://img.shields.io/badge/Ubuntu%20%2F%20Debian-Download%20.deb-e95420?style=for-the-badge&logo=ubuntu&logoColor=white)](https://github.com/burraksu61/ggdpi/releases/latest/download/ggdpi-amd64.deb)
[![GitHub Releases](https://img.shields.io/badge/GitHub%20Releases-All%20Packages-10b981?style=for-the-badge&logo=github&logoColor=white)](https://github.com/burraksu61/ggdpi/releases/latest)

**Tek tık / tek satır otomatik kurulum (CachyOS, Arch, Ubuntu, Debian, diğer Linux):**
```bash
curl -fsSL https://raw.githubusercontent.com/burraksu61/ggdpi/main/install.sh | bash
```
*(Kaldırmak için: `curl -fsSL https://raw.githubusercontent.com/burraksu61/ggdpi/main/install.sh | bash -s -- --uninstall`)*

[Türkçe](#türkçe) | [English](#english)

---

<a name="türkçe"></a>
## Türkçe

**ggdpi**, CachyOS / Arch Linux ve diğer modern Linux dağıtımları için saf **C11** ile sıfırdan yazılmış, **sıfır harici kütüphane bağımlılığına sahip** (doğrudan Linux çekirdeği `nfnetlink_queue` UAPI kullanan) hafif ve kararlı bir DPI aşım aracı (CLI + tek tıkla GTK4/Libadwaita masaüstü uygulaması) projesidir.

### Özellikler

- **Tek Binary & Sıfır Harici C Bağımlılığı**: `libnetfilter_queue` gerekmeden doğrudan `AF_NETLINK` üzerinden çalışır; yalnızca `libc`'ye bağlı ~60 KB native binary üretir.
- **Tek Tıkla Masaüstü Uygulaması (`ggdpi-gui`)**:
  - **GTK4 + Libadwaita** modern arayüz.
  - **Canlı İnternet Hızı Göstergesi**: `/proc/net/dev` üzerinden anlık indirme (`↓`), yükleme (`↑`), Mbps hızı ve oturum veri toplamını gerçek zamanlı gösterir.
  - **Gece Modu / Aydınlık Mod / Sistem Teması**: Üst çubuktan tek tıkla tema değiştirme ve otomatik kaydetme.
  - **Şifresiz Temiz Durdurma**: Başlatırken `pkexec` ile bir kez yetkilendirme ister; Durdur'a basıldığında veya pencere kapatıldığında şifre sormadan `nftables` kurallarını temizler.
- **Yüksek Kararlılık & `nftables` Öncelikli Mimari**:
  - 4 MiB Netlink tamponu, `maxlen=8192`, `ENOBUFS`/`EAGAIN` otomatik kurtarma, büyük paketler için dinamik bellek yedeklemesi, `SIGINT`/`SIGTERM`/`SIGHUP` temiz kapanış.
  - `queue flags bypass` + `NFQA_CFG_F_FAIL_OPEN` ile uygulama beklenmedik şekilde sonlansa bile internet bağlantısı kesilmez.
  - `SO_MARK` (`0x40000000`) ile paket döngüsünü engeller; `ct original packets 1-12` sayesinde yüksek hızlı indirmelerde tam hat hızını korur.
- **DPI, DNS ve QUIC Aşım Teknikleri**:
  - **TLS ClientHello / SNI Parçalama (`--split`, `--split-pos <N|sni|midsni>`, `--disorder`)**: Post-kuantum TLS 1.3 (`X25519MLKEM768`) dahil modern tarayıcı ve Discord istemcileriyle tam uyumlu.
  - **Sahte Paket Enjeksiyonu (`--fake`, `--fake-ttl <N>`, `--wrong-checksum`, `--fake-sni`)**.
  - **HTTP `Host` Manipülasyonu (`--http-host-case`, `--http-host-space`, `--http-host-rmspace`)**: TCP sıra numaralarını bozmadan uzunluk koruyan dönüşüm.
  - **Otomatik Temiz DNS Yönlendirme (`--dns-addr`, `--dns-port`) & IPv6 DNS Sızıntı Koruması**: ISS DNS zehirlenmesini (örn. Discord) otomatik aşar ve `systemd-resolved` önbelleğini temizler.
  - **QUIC / UDP 443 Fallback (`--block-quic`)**: Tarayıcı ve Discord'un beklemeden TCP 443'e düşmesini sağlar (sesli sohbet portlarını etkilemez).
- **Hazır Profiller**: `--preset superonline`, `--preset superonline-ttl`, `--preset turktelekom`, `--preset minimal`.

### CachyOS / Arch Linux & Ubuntu / Debian Kurulumu

**1. Otomatik Tek Satır Kurucu (Önerilen — GUI, ikon, Polkit ve servis dahil):**

```bash
curl -fsSL https://raw.githubusercontent.com/burraksu61/ggdpi/main/install.sh | bash
```

**2. Hazır Paket İndirerek Kurulum (Derleme gerekmez):**

- **CachyOS / Arch Linux:** Yukarıdaki **CachyOS / Arch İndir** butonuna tıkla veya doğrudan kur:
  ```bash
  sudo pacman -U https://github.com/burraksu61/ggdpi/releases/latest/download/ggdpi-x86_64.pkg.tar.zst
  ```
- **Ubuntu / Debian / Linux Mint:** Yukarıdaki **Ubuntu / Debian İndir (`.deb`)** butonuna tıkla, inen dosyaya çift tıklayıp **Kur**'a bas (veya `sudo apt install ./ggdpi-amd64.deb`).

**3. Kaynak koddan derleyerek kurulum:**

```bash
sudo pacman -S --needed base-devel nftables git
git clone https://github.com/burraksu61/ggdpi.git
cd ggdpi
make
make test
```

*(AUR hesap kayıtları tekrar açıldığında [aur/PKGBUILD](aur/PKGBUILD) üzerinden `paru -S ggdpi` desteği de eklenecektir.)*

**Uygulama menüsüne (tek tıkla GUI) eklemek için (root gerekmez):**

```bash
make install-user-desktop
```

**Sistem genelinde CLI + GUI + Polkit kurulumu için:**

```bash
sudo make install-gui
```

### CLI Kullanım Örnekleri

```bash
# Superonline preset'i (TTL 4 + wrong checksum + 2B split + disorder + DNS + QUIC)
sudo ggdpi --preset superonline

# Türk Telekom preset'i
sudo ggdpi --preset turktelekom

# Özel teknik kombinasyonu + ayrıntılı log
sudo ggdpi --split --split-pos 2 --disorder --fake --fake-ttl 4 --wrong-checksum --http-host-case --http-host-space --dns-addr 208.67.222.222 --dns-port 5353 --block-quic -v

# Kuralları uygulamadan önizle (root gerekmez)
ggdpi --preset superonline --dry-run
```

### systemd Servisi Olarak Çalıştırma

```bash
sudo make install-systemd
sudo install -Dm644 systemd/ggdpi.conf /etc/conf.d/ggdpi
sudo systemctl daemon-reload
sudo systemctl enable --now ggdpi
```

### Yasal Uyarı (Disclaimer)

> Bu yazılım yalnızca **eğitim, ağ protokolü araştırması ve kendi ağınız üzerinde DPI davranışlarını inceleme** amaçlarıyla geliştirilmiştir. Kullanıcılar yürürlükteki yerel yasalara ve servis sağlayıcı koşullarına uymaktan kendileri sorumludur.

---

<a name="english"></a>
## English

**ggdpi** is a lightweight, zero-dependency Linux DPI circumvention tool (pure **C11** CLI + one-click **GTK4 / Libadwaita** desktop app) engineered for CachyOS / Arch Linux. It communicates directly with the Linux kernel `nfnetlink_queue` (NFQUEUE) UAPI—requiring no `libnetfilter_queue` or external runtime libraries.

### Highlights

- **Single Native Binary (~60 KB)**: Zero third-party C dependencies (links only against `libc`).
- **One-Click Desktop GUI (`ggdpi-gui`)**:
  - Live download/upload internet speed monitor (`B/s`–`MB/s` & `Mbps`) + session byte totals from `/proc/net/dev`.
  - Built-in **Dark Mode / Light Mode / System** theme toggle in the header bar.
  - Clean `pkexec` integration: prompts once on Start; stops cleanly and removes `nftables` rules with no second password prompt.
- **Hardened & `nftables`-First** (with `iptables` fallback):
  - 4 MiB Netlink buffers, `queue_maxlen=8192`, `ENOBUFS`/`EAGAIN` retry recovery, dynamic large-packet heap fallback, `SIGINT`/`SIGTERM`/`SIGHUP` atomic teardown.
  - `queue flags bypass` + `NFQA_CFG_F_FAIL_OPEN` ensure internet connectivity never breaks even on abnormal termination.
- **Composable DPI, DNS & QUIC Bypass**:
  - TLS ClientHello / SNI fragmentation (`--split`, `--split-pos <N|sni|midsni>`, `--disorder`), compatible with post-quantum TLS 1.3 (`X25519MLKEM768`).
  - Low-TTL & corrupted-TCP-checksum fake packet injection (`--fake`, `--fake-ttl`, `--wrong-checksum`, `--fake-sni`).
  - Length-preserving HTTP `Host` header mangling (`--http-host-case`, `--http-host-space`, `--http-host-rmspace`).
  - Automatic port-53 DNS DNAT redirection (`--dns-addr`, `--dns-port`) with IPv6 port-53 leak guard and `systemd-resolved` cache flushing.
  - Instant TCP 443 fallback via `--block-quic` (UDP 443 reject; does not affect Discord voice ports).

### Build & Install (Linux)

**One-line automatic installer (Arch / CachyOS / Ubuntu / Debian):**

```bash
curl -fsSL https://raw.githubusercontent.com/burraksu61/ggdpi/main/install.sh | bash
```

**Or download prebuilt packages directly from [GitHub Releases](https://github.com/burraksu61/ggdpi/releases/latest):**

- **Arch / CachyOS:** `sudo pacman -U https://github.com/burraksu61/ggdpi/releases/latest/download/ggdpi-x86_64.pkg.tar.zst`
- **Ubuntu / Debian / Mint:** Download `ggdpi-amd64.deb` and double-click to install (or `sudo apt install ./ggdpi-amd64.deb`)

**From source:**

```bash
sudo pacman -S --needed base-devel nftables git
git clone https://github.com/burraksu61/ggdpi.git
cd ggdpi
make && make test

# Add to user application menu (no root needed):
make install-user-desktop

# Or install CLI + GUI + Polkit policy system-wide:
sudo make install-gui
```

### Project Layout

```text
ggdpi/
├── .github/workflows/           # CI (GCC + Clang + ASan) & Release (Arch .pkg.tar.zst)
├── assets/                      # ggdpi SVG application icon
├── aur/                         # Arch Linux PKGBUILD
├── desktop/                     # Application menu .desktop launcher
├── gui/                         # GTK4 + Libadwaita one-click GUI (live speed + dark/light mode)
├── include/                     # Modular C11 headers
├── polkit/                      # Polkit action policy for pkexec
├── src/                         # Hardened C11 core (nfq, dpi, firewall, checksum, raw_socket, config)
├── systemd/                     # Hardened systemd service & sample /etc/conf.d/ggdpi
├── tests/                       # Unit test suite
├── CONTRIBUTING.md
├── LICENSE                      # MIT License
├── Makefile
└── README.md
```

### Disclaimer

> Provided strictly for **educational, networking research, and diagnostic purposes**. Users are solely responsible for complying with local laws and ISP terms of service.
