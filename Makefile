CC      ?= gcc
CFLAGS  ?= -O2 -g
WARN     = -std=c11 -Wall -Wextra -Wshadow
GUI_PKGS = libadwaita-1 libpcap

GUI_SRC  = src/main.c src/scanner_page.c src/port_map.c src/scanner.c \
           src/sniffer_page.c src/packet_view.c src/scan_view.c src/table.c \
           src/capture.c src/decode.c src/scan_watch.c src/attack_watch.c \
           src/alerts_page.c src/router.c src/checker.c src/flaw_view.c \
           src/nvd.c src/service_probe.c src/service.c src/flaws.c src/json.c \
           src/map_page.c src/network_map.c src/discover.c src/lan.c src/names.c \
           src/report.c src/report_pdf.c src/report_button.c \
           src/websites_page.c src/site_view.c src/site_watch.c src/site_names.c \
           src/certificate_view.c src/site_check.c src/tls_probe.c src/certificate.c \
           src/resources.c
TESTS    = tests/test_scanner tests/test_decode tests/test_scan_watch \
           tests/test_attack_watch tests/test_service tests/test_flaws tests/test_probe \
           tests/test_names tests/test_report \
           tests/test_site_watch tests/test_certificate tests/test_site_check
SANITIZE = -fsanitize=address,undefined

all: netwatch

netwatch: $(GUI_SRC) $(wildcard src/*.h)
	$(CC) $(WARN) $(CFLAGS) -D_GNU_SOURCE $(GUI_SRC) -o $@ \
	    $$(pkg-config --cflags --libs $(GUI_PKGS)) -lm -pthread

src/resources.c: src/resources.gresource.xml $(wildcard src/*.css)
	glib-compile-resources --sourcedir=src --generate-source --target=$@ $<

tests/test_scanner: tests/test_scanner.c src/scanner.c src/scanner.h
	$(CC) $(WARN) $(CFLAGS) -D_GNU_SOURCE $(SANITIZE) \
	    tests/test_scanner.c src/scanner.c -o $@ -pthread

tests/test_decode: tests/test_decode.c src/decode.c src/decode.h
	$(CC) $(WARN) $(CFLAGS) -D_GNU_SOURCE $(SANITIZE) \
	    tests/test_decode.c src/decode.c -o $@

tests/test_scan_watch: tests/test_scan_watch.c src/scan_watch.c src/scan_watch.h src/decode.h
	$(CC) $(WARN) $(CFLAGS) -D_GNU_SOURCE $(SANITIZE) \
	    tests/test_scan_watch.c src/scan_watch.c -o $@

tests/test_attack_watch: tests/test_attack_watch.c src/attack_watch.c src/attack_watch.h src/decode.h
	$(CC) $(WARN) $(CFLAGS) -D_GNU_SOURCE $(SANITIZE) \
	    tests/test_attack_watch.c src/attack_watch.c -o $@

# Plays real attacks inside a private network with no way out. See the file.
tests/attack_lab: tests/attack_lab.c src/attack_watch.c src/capture.c src/decode.c \
                  src/router.c $(wildcard src/*.h)
	$(CC) $(WARN) $(CFLAGS) -D_GNU_SOURCE tests/attack_lab.c src/attack_watch.c \
	    src/capture.c src/decode.c src/router.c -o $@ $$(pkg-config --cflags --libs libpcap) -pthread

# A pretend home network, also with no way out, for the network map.
tests/home_lab: tests/home_lab.c src/discover.c src/lan.c src/names.c src/router.c \
                $(wildcard src/*.h)
	$(CC) $(WARN) $(CFLAGS) -D_GNU_SOURCE tests/home_lab.c src/discover.c src/lan.c \
	    src/names.c src/router.c -o $@ -pthread

test-live: tests/attack_lab tests/home_lab
	./tests/attack_lab
	./tests/home_lab

demo: tests/attack_lab netwatch
	./tests/attack_lab ./netwatch

demo-map: tests/home_lab netwatch
	./tests/home_lab ./netwatch

tests/test_service: tests/test_service.c src/service.c src/service.h
	$(CC) $(WARN) $(CFLAGS) -D_GNU_SOURCE $(SANITIZE) \
	    tests/test_service.c src/service.c -o $@

tests/test_flaws: tests/test_flaws.c src/flaws.c src/flaws.h src/json.c src/json.h
	$(CC) $(WARN) $(CFLAGS) -D_GNU_SOURCE $(SANITIZE) \
	    tests/test_flaws.c src/flaws.c src/json.c -o $@

tests/test_probe: tests/test_probe.c src/service_probe.c src/service_probe.h \
                  src/service.c src/service.h src/scanner.c src/scanner.h
	$(CC) $(WARN) $(CFLAGS) -D_GNU_SOURCE $(SANITIZE) \
	    tests/test_probe.c src/service_probe.c src/service.c src/scanner.c -o $@ \
	    $$(pkg-config --cflags --libs gio-2.0) -pthread

tests/test_names: tests/test_names.c src/names.c src/names.h src/lan.c src/lan.h src/router.c
	$(CC) $(WARN) $(CFLAGS) -D_GNU_SOURCE $(SANITIZE) \
	    tests/test_names.c src/names.c src/lan.c src/router.c -o $@

tests/test_report: tests/test_report.c src/report.c src/report_pdf.c src/report.h \
                   src/flaws.c src/json.c src/service.c $(wildcard src/*.h)
	$(CC) $(WARN) $(CFLAGS) -D_GNU_SOURCE $(SANITIZE) \
	    tests/test_report.c src/report.c src/report_pdf.c src/flaws.c src/json.c \
	    src/service.c -o $@ $$(pkg-config --cflags --libs gio-2.0 pangocairo cairo-pdf) -lm

tests/test_site_watch: tests/test_site_watch.c src/site_watch.c src/site_watch.h \
                       src/site_names.c src/site_names.h src/decode.c src/decode.h
	$(CC) $(WARN) $(CFLAGS) -D_GNU_SOURCE $(SANITIZE) \
	    tests/test_site_watch.c src/site_watch.c src/site_names.c src/decode.c -o $@

tests/test_certificate: tests/test_certificate.c src/certificate.c src/certificate.h
	$(CC) $(WARN) $(CFLAGS) -D_GNU_SOURCE $(SANITIZE) \
	    tests/test_certificate.c src/certificate.c -o $@

tests/test_site_check: tests/test_site_check.c src/site_check.c src/site_check.h \
                       src/tls_probe.c src/tls_probe.h src/certificate.c src/certificate.h
	$(CC) $(WARN) $(CFLAGS) -D_GNU_SOURCE $(SANITIZE) \
	    tests/test_site_check.c src/site_check.c src/tls_probe.c src/certificate.c -o $@ \
	    $$(pkg-config --cflags --libs gio-2.0) -pthread

# These tests need no GUI libraries, no libpcap and no administrator rights.
test: $(TESTS)
	./tests/test_scanner
	./tests/test_decode
	./tests/test_scan_watch
	./tests/test_attack_watch
	./tests/test_service
	./tests/test_flaws
	./tests/test_probe
	./tests/test_names
	./tests/test_report
	./tests/test_site_watch
	./tests/test_certificate
	./tests/test_site_check

clean:
	rm -f netwatch src/resources.c $(TESTS) tests/attack_lab tests/home_lab

.PHONY: all test test-live demo demo-map clean
