CC      ?= gcc
CFLAGS  ?= -O2 -g
WARN     = -std=c11 -Wall -Wextra -Wshadow
GUI_PKGS = libadwaita-1

GUI_SRC  = src/main.c src/scanner_page.c src/scanner.c

all: port-scanner

port-scanner: $(GUI_SRC) $(wildcard src/*.h)
	$(CC) $(WARN) $(CFLAGS) -D_GNU_SOURCE $(GUI_SRC) -o $@ \
	    $$(pkg-config --cflags --libs $(GUI_PKGS)) -pthread

tests/test_scanner: tests/test_scanner.c src/scanner.c src/scanner.h
	$(CC) $(WARN) $(CFLAGS) -D_GNU_SOURCE -fsanitize=address,undefined \
	    tests/test_scanner.c src/scanner.c -o $@ -pthread

# The engine tests need no GUI libraries.
test: tests/test_scanner
	./tests/test_scanner

clean:
	rm -f port-scanner tests/test_scanner

.PHONY: all test clean
