CC      ?= gcc
CFLAGS  ?= -O2 -g
WARN     = -std=c11 -Wall -Wextra -Wshadow
GUI_PKGS = libadwaita-1 libpcap

GUI_SRC  = src/main.c src/scanner_page.c src/port_map.c src/scanner.c \
           src/sniffer_page.c src/packet_view.c src/scan_view.c src/table.c \
           src/capture.c src/decode.c src/scan_watch.c src/attack_watch.c \
           src/alerts_page.c src/router.c src/resources.c
TESTS    = tests/test_scanner tests/test_decode tests/test_scan_watch tests/test_attack_watch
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

test-live: tests/attack_lab
	./tests/attack_lab

demo: tests/attack_lab netwatch
	./tests/attack_lab ./netwatch

# These tests need no GUI libraries, no libpcap and no administrator rights.
test: $(TESTS)
	./tests/test_scanner
	./tests/test_decode
	./tests/test_scan_watch
	./tests/test_attack_watch

clean:
	rm -f netwatch src/resources.c $(TESTS) tests/attack_lab

.PHONY: all test test-live demo clean
