CC      ?= gcc
CFLAGS  ?= -O2 -g
WARN     = -std=c11 -Wall -Wextra -Wshadow
GUI_PKGS = libadwaita-1

GUI_SRC  = src/main.c src/scanner_page.c src/port_map.c src/scanner.c src/resources.c

all: netwatch

netwatch: $(GUI_SRC) $(wildcard src/*.h)
	$(CC) $(WARN) $(CFLAGS) -D_GNU_SOURCE $(GUI_SRC) -o $@ \
	    $$(pkg-config --cflags --libs $(GUI_PKGS)) -lm -pthread

src/resources.c: src/resources.gresource.xml $(wildcard src/*.css)
	glib-compile-resources --sourcedir=src --generate-source --target=$@ $<

tests/test_scanner: tests/test_scanner.c src/scanner.c src/scanner.h
	$(CC) $(WARN) $(CFLAGS) -D_GNU_SOURCE -fsanitize=address,undefined \
	    tests/test_scanner.c src/scanner.c -o $@ -pthread

# The engine tests need no GUI libraries.
test: tests/test_scanner
	./tests/test_scanner

clean:
	rm -f netwatch src/resources.c tests/test_scanner

.PHONY: all test clean
