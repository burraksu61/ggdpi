CC        ?= gcc
PREFIX    ?= /usr/local
BINDIR    ?= $(PREFIX)/bin
DATADIR   ?= $(PREFIX)/share
UNITDIR   ?= /etc/systemd/system
POLKITDIR ?= /usr/share/polkit-1/actions

CFLAGS    ?= -O2 -g
WARNFLAGS  = -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wsign-conversion \
             -Wstrict-prototypes -Wmissing-prototypes
STDFLAGS   = -std=c11 -D_POSIX_C_SOURCE=200809L -D_GNU_SOURCE
INCFLAGS   = -Iinclude

ALL_CFLAGS = $(STDFLAGS) $(WARNFLAGS) $(INCFLAGS) $(CPPFLAGS) $(CFLAGS)
LDFLAGS   ?=

TARGET      = build/ggdpi
TEST_TARGET = build/test_ggdpi

CORE_SRCS = src/checksum.c \
            src/config.c \
            src/dpi.c \
            src/firewall.c \
            src/log.c \
            src/nfq.c \
            src/raw_socket.c

CORE_OBJS = $(patsubst src/%.c,build/%.o,$(CORE_SRCS))
MAIN_OBJ  = build/main.o

.PHONY: all test test-asan clean install uninstall install-gui install-gui-files uninstall-gui \
        install-user-desktop install-systemd install-systemd-files uninstall-systemd install-all

all: $(TARGET)

build:
	@mkdir -p build

build/%.o: src/%.c | build
	$(CC) $(ALL_CFLAGS) -c $< -o $@

$(TARGET): $(CORE_OBJS) $(MAIN_OBJ)
	$(CC) $(ALL_CFLAGS) $(CORE_OBJS) $(MAIN_OBJ) $(LDFLAGS) -o $@

$(TEST_TARGET): $(CORE_OBJS) tests/test_ggdpi.c | build
	$(CC) $(ALL_CFLAGS) $(CORE_OBJS) tests/test_ggdpi.c $(LDFLAGS) -o $@

test: $(TEST_TARGET)
	./$(TEST_TARGET)

test-asan: | build
	$(CC) $(STDFLAGS) $(WARNFLAGS) $(INCFLAGS) -O1 -g -fsanitize=address,undefined \
		-fno-omit-frame-pointer $(CORE_SRCS) tests/test_ggdpi.c -o build/test_ggdpi_asan
	./build/test_ggdpi_asan

install: $(TARGET)
	install -Dm755 $(TARGET) $(DESTDIR)$(BINDIR)/ggdpi

uninstall:
	rm -f $(DESTDIR)$(BINDIR)/ggdpi

install-gui-files:
	install -Dm755 gui/ggdpi-gui $(DESTDIR)$(BINDIR)/ggdpi-gui
	install -Dm644 assets/ggdpi.svg $(DESTDIR)$(DATADIR)/icons/hicolor/scalable/apps/ggdpi.svg
	@mkdir -p $(DESTDIR)$(DATADIR)/applications $(DESTDIR)$(POLKITDIR)
	sed 's|/usr/local/bin|$(BINDIR)|g' desktop/org.ggdpi.GUI.desktop > $(DESTDIR)$(DATADIR)/applications/org.ggdpi.GUI.desktop
	chmod 644 $(DESTDIR)$(DATADIR)/applications/org.ggdpi.GUI.desktop
	sed 's|/usr/local/bin|$(BINDIR)|g' polkit/org.ggdpi.policy > $(DESTDIR)$(POLKITDIR)/org.ggdpi.policy
	chmod 644 $(DESTDIR)$(POLKITDIR)/org.ggdpi.policy
	@echo "Installed ggdpi-gui, icon, desktop launcher, and polkit policy."

install-gui: install install-gui-files

uninstall-gui:
	rm -f $(DESTDIR)$(BINDIR)/ggdpi-gui
	rm -f $(DESTDIR)$(DATADIR)/icons/hicolor/scalable/apps/ggdpi.svg
	rm -f $(DESTDIR)$(DATADIR)/applications/org.ggdpi.GUI.desktop
	rm -f $(DESTDIR)$(POLKITDIR)/org.ggdpi.policy

install-user-desktop: $(TARGET)
	@mkdir -p "$(HOME)/.local/share/applications" "$(HOME)/.local/share/icons/hicolor/scalable/apps"
	install -Dm644 assets/ggdpi.svg "$(HOME)/.local/share/icons/hicolor/scalable/apps/ggdpi.svg"
	sed -e 's|^Exec=.*|Exec=$(CURDIR)/gui/ggdpi-gui|' \
	    -e 's|^Icon=.*|Icon=$(HOME)/.local/share/icons/hicolor/scalable/apps/ggdpi.svg|' \
	    desktop/org.ggdpi.GUI.desktop > "$(HOME)/.local/share/applications/org.ggdpi.GUI.desktop"
	chmod 644 "$(HOME)/.local/share/applications/org.ggdpi.GUI.desktop"
	@echo "Installed user desktop launcher: $(HOME)/.local/share/applications/org.ggdpi.GUI.desktop"

install-systemd-files:
	@mkdir -p $(DESTDIR)$(UNITDIR)
	sed 's|/usr/local/bin|$(BINDIR)|g' systemd/ggdpi.service > $(DESTDIR)$(UNITDIR)/ggdpi.service
	chmod 644 $(DESTDIR)$(UNITDIR)/ggdpi.service
	@echo "Installed systemd unit to $(DESTDIR)$(UNITDIR)/ggdpi.service"
	@echo "Run: sudo systemctl daemon-reload && sudo systemctl enable --now ggdpi"

install-systemd: install install-systemd-files

install-all: install install-gui-files install-systemd-files
	install -Dm644 systemd/ggdpi.conf $(DESTDIR)/etc/conf.d/ggdpi
	install -Dm644 LICENSE $(DESTDIR)$(DATADIR)/licenses/ggdpi/LICENSE

uninstall-systemd:
	rm -f $(DESTDIR)$(UNITDIR)/ggdpi.service

clean:
	rm -rf build
