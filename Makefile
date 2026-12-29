CC      ?= gcc
CFLAGS  ?= -O2 -g
WARN     = -std=c11 -Wall -Wextra -Wshadow
GUI_PKGS = libadwaita-1 libpcap

GUI_SRC  = src/main.c src/scanner_page.c src/port_map.c src/scanner.c \
           src/sniffer_page.c src/packet_view.c src/scan_view.c src/table.c \
           src/capture.c src/decode.c src/scan_watch.c src/resources.c
TESTS    = tests/test_scanner tests/test_decode tests/test_scan_watch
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

# These tests need no GUI libraries, no libpcap and no administrator rights.
test: $(TESTS)
	./tests/test_scanner
	./tests/test_decode
	./tests/test_scan_watch

clean:
	rm -f netwatch src/resources.c $(TESTS)

.PHONY: all test clean
