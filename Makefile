CC      ?= gcc
CFLAGS  ?= -O2 -g
WARN     = -std=c11 -Wall -Wextra -Wshadow

# Windows sets OS for every program. The few files that differ exist twice.
ifeq ($(OS),Windows_NT)
SYSTEM   = windows
GUI_PKGS = libadwaita-1
SOCKETS  = -lws2_32 -liphlpapi
APP      = windows/build/NetWatch.exe
APP_ICON = windows/build/icon.o
APP_LINK = -mwindows
LAN      = src/lan.c src/lan_windows.c
else
SYSTEM   = linux
GUI_PKGS = libadwaita-1 libpcap
APP      = netwatch
SANITIZE = -fsanitize=address,undefined
LAN      = src/lan.c src/lan_linux.c src/router_linux.c
endif
NET      = src/net.c src/net_$(SYSTEM).c
SCANNER  = src/scanner.c $(NET)
CAPTURE  = src/capture.c src/capture_$(SYSTEM).c src/decode.c

GUI_SRC  = src/main.c src/backdrop.c src/theme.c src/scanner_page.c src/port_map.c $(SCANNER) \
           src/sniffer_page.c src/packet_view.c src/scan_view.c src/table.c \
           $(CAPTURE) src/scan_watch.c src/attack_watch.c src/rules.c \
           src/alerts_page.c src/rules_view.c src/checker.c src/flaw_view.c \
           src/nvd.c src/service_probe.c src/service.c src/flaws.c src/json.c \
           src/map_page.c src/network_map.c src/discover.c src/device_watch.c $(LAN) src/names.c \
           src/search_traffic.c src/report.c src/report_pdf.c src/report_button.c \
           src/websites_page.c src/site_view.c src/site_watch.c src/site_names.c \
           src/certificate_view.c src/site_check.c src/tls_probe.c src/certificate.c \
           src/resources.c
TESTS    = tests/test_scanner tests/test_decode tests/test_scan_watch \
           tests/test_attack_watch tests/test_rules tests/test_service tests/test_flaws tests/test_probe \
           tests/test_names tests/test_report \
           tests/test_site_watch tests/test_certificate tests/test_site_check \
           tests/test_device_watch tests/test_search_traffic

all: $(APP)

$(APP): $(GUI_SRC) $(APP_ICON) $(wildcard src/*.h)
	@mkdir -p $(@D)
	$(CC) $(WARN) $(CFLAGS) -D_GNU_SOURCE $(GUI_SRC) $(APP_ICON) -o $@ $(APP_LINK) \
	    $$(pkg-config --cflags --libs $(GUI_PKGS)) $(SOCKETS) -lm -pthread

windows/build/icon.o: windows/launcher.rc windows/netwatch.ico
	@mkdir -p $(@D)
	cd windows && windres launcher.rc -O coff -o build/icon.o

# Windows only: a folder that runs on any Windows computer. See the script.
package: $(APP)
	sh windows/package.sh

src/resources.c: src/resources.gresource.xml $(wildcard src/*.css)
	glib-compile-resources --sourcedir=src --generate-source --target=$@ $<

tests/test_scanner: tests/test_scanner.c $(SCANNER) src/scanner.h src/net.h
	$(CC) $(WARN) $(CFLAGS) -D_GNU_SOURCE $(SANITIZE) \
	    tests/test_scanner.c $(SCANNER) -o $@ $(SOCKETS) -pthread

tests/test_decode: tests/test_decode.c src/decode.c src/decode.h
	$(CC) $(WARN) $(CFLAGS) -D_GNU_SOURCE $(SANITIZE) \
	    tests/test_decode.c src/decode.c -o $@ $(SOCKETS)

tests/test_scan_watch: tests/test_scan_watch.c src/scan_watch.c src/scan_watch.h src/decode.h
	$(CC) $(WARN) $(CFLAGS) -D_GNU_SOURCE $(SANITIZE) \
	    tests/test_scan_watch.c src/scan_watch.c -o $@

tests/test_attack_watch: tests/test_attack_watch.c src/attack_watch.c src/attack_watch.h \
                         src/rules.c src/rules.h src/decode.c src/decode.h
	$(CC) $(WARN) $(CFLAGS) -D_GNU_SOURCE $(SANITIZE) \
	    tests/test_attack_watch.c src/attack_watch.c src/rules.c src/decode.c -o $@ $(SOCKETS)

tests/test_rules: tests/test_rules.c src/rules.c src/rules.h src/attack_watch.c \
                  src/attack_watch.h src/decode.c src/decode.h
	$(CC) $(WARN) $(CFLAGS) -D_GNU_SOURCE $(SANITIZE) \
	    tests/test_rules.c src/rules.c src/attack_watch.c src/decode.c -o $@ $(SOCKETS)

# Plays real attacks inside a private network with no way out. See the file.
tests/attack_lab: tests/attack_lab.c src/attack_watch.c src/rules.c $(CAPTURE) $(LAN) $(NET) \
                  $(wildcard src/*.h)
	$(CC) $(WARN) $(CFLAGS) -D_GNU_SOURCE tests/attack_lab.c src/attack_watch.c src/rules.c \
	    $(CAPTURE) $(LAN) $(NET) -o $@ $$(pkg-config --cflags --libs libpcap) -pthread

# A pretend home network, also with no way out, for the network map.
tests/home_lab: tests/home_lab.c src/discover.c src/device_watch.c $(CAPTURE) $(LAN) $(NET) \
                src/names.c src/search_traffic.c src/attack_watch.c src/rules.c $(wildcard src/*.h)
	$(CC) $(WARN) $(CFLAGS) -D_GNU_SOURCE tests/home_lab.c src/discover.c src/device_watch.c \
	    $(CAPTURE) $(LAN) $(NET) src/names.c src/search_traffic.c src/attack_watch.c src/rules.c \
	    -o $@ $$(pkg-config --cflags --libs libpcap) -lm -pthread

test-live: tests/attack_lab tests/home_lab
	./tests/attack_lab
	./tests/home_lab

demo: tests/attack_lab $(APP)
	./tests/attack_lab ./netwatch

demo-map: tests/home_lab $(APP)
	./tests/home_lab ./netwatch

tests/test_service: tests/test_service.c src/service.c src/service.h
	$(CC) $(WARN) $(CFLAGS) -D_GNU_SOURCE $(SANITIZE) \
	    tests/test_service.c src/service.c -o $@

tests/test_flaws: tests/test_flaws.c src/flaws.c src/flaws.h src/json.c src/json.h
	$(CC) $(WARN) $(CFLAGS) -D_GNU_SOURCE $(SANITIZE) \
	    tests/test_flaws.c src/flaws.c src/json.c -o $@

tests/test_probe: tests/test_probe.c src/service_probe.c src/service_probe.h \
                  src/service.c src/service.h $(SCANNER) src/scanner.h
	$(CC) $(WARN) $(CFLAGS) -D_GNU_SOURCE $(SANITIZE) \
	    tests/test_probe.c src/service_probe.c src/service.c $(SCANNER) -o $@ \
	    $$(pkg-config --cflags --libs gio-2.0) $(SOCKETS) -pthread

tests/test_names: tests/test_names.c src/names.c src/names.h $(LAN) $(NET) src/lan.h
	$(CC) $(WARN) $(CFLAGS) -D_GNU_SOURCE $(SANITIZE) \
	    tests/test_names.c src/names.c $(LAN) $(NET) -o $@ $(SOCKETS) -pthread

tests/test_report: tests/test_report.c src/report.c src/report_pdf.c src/report.h \
                   src/flaws.c src/json.c src/service.c $(wildcard src/*.h)
	$(CC) $(WARN) $(CFLAGS) -D_GNU_SOURCE $(SANITIZE) \
	    tests/test_report.c src/report.c src/report_pdf.c src/flaws.c src/json.c \
	    src/service.c -o $@ $$(pkg-config --cflags --libs gio-2.0 pangocairo cairo-pdf) -lm

tests/test_site_watch: tests/test_site_watch.c src/site_watch.c src/site_watch.h \
                       src/site_names.c src/site_names.h src/decode.c src/decode.h
	$(CC) $(WARN) $(CFLAGS) -D_GNU_SOURCE $(SANITIZE) \
	    tests/test_site_watch.c src/site_watch.c src/site_names.c src/decode.c -o $@ $(SOCKETS)

tests/test_certificate: tests/test_certificate.c src/certificate.c src/certificate.h
	$(CC) $(WARN) $(CFLAGS) -D_GNU_SOURCE $(SANITIZE) \
	    tests/test_certificate.c src/certificate.c -o $@ $(SOCKETS)

tests/test_site_check: tests/test_site_check.c src/site_check.c src/site_check.h \
                       src/tls_probe.c src/tls_probe.h src/certificate.c src/certificate.h
	$(CC) $(WARN) $(CFLAGS) -D_GNU_SOURCE $(SANITIZE) \
	    tests/test_site_check.c src/site_check.c src/tls_probe.c src/certificate.c -o $@ \
	    $$(pkg-config --cflags --libs gio-2.0) $(SOCKETS) -pthread

tests/test_device_watch: tests/test_device_watch.c src/device_watch.c src/device_watch.h \
                         src/names.c src/names.h src/decode.c src/decode.h src/lan.h
	$(CC) $(WARN) $(CFLAGS) -D_GNU_SOURCE $(SANITIZE) \
	    tests/test_device_watch.c src/device_watch.c src/names.c src/decode.c -o $@ $(SOCKETS)

tests/test_search_traffic: tests/test_search_traffic.c src/search_traffic.c src/discover.c \
                           src/names.c src/attack_watch.c src/rules.c src/decode.c $(LAN) $(NET) \
                           $(wildcard src/*.h)
	$(CC) $(WARN) $(CFLAGS) -D_GNU_SOURCE $(SANITIZE) \
	    tests/test_search_traffic.c src/search_traffic.c src/discover.c src/names.c \
	    src/attack_watch.c src/rules.c src/decode.c $(LAN) $(NET) -o $@ $(SOCKETS) -lm -pthread

# These tests need no GUI libraries, no libpcap and no administrator rights.
test: $(TESTS)
	./tests/test_scanner
	./tests/test_decode
	./tests/test_scan_watch
	./tests/test_attack_watch
	./tests/test_rules
	./tests/test_service
	./tests/test_flaws
	./tests/test_probe
	./tests/test_names
	./tests/test_report
	./tests/test_site_watch
	./tests/test_certificate
	./tests/test_site_check
	./tests/test_device_watch
	./tests/test_search_traffic

clean:
	rm -f netwatch src/resources.c $(TESTS) tests/attack_lab tests/home_lab

.PHONY: all package test test-live demo demo-map clean
