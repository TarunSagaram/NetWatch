# NetWatch

A network security tool for Linux, written in C. It starts with a fast TCP port scanner and a live map of every port, in a GTK 4 / libadwaita window that adapts from desktop to phone width.

![A scan in progress: a map of all ports fills in while open ports are listed](docs/screenshot-dark.png)

<img src="docs/screenshot-narrow.png" width="300" alt="The same window at phone width in the light theme">

## Features

- **Quick scans.** One thread drives up to 512 non-blocking connections through `epoll`. All 65,535 ports of localhost take about half a second (`make test` prints the time on your machine).
- **Open, closed or filtered.** Refused connections are told apart from ports that never answer, with an adjustable timeout.
- **Live port map.** Every tile is a port, or a run of ports, and fills in as it is checked. Hover over one for details.
- **Always responsive.** Results appear as they are found, and a scan can be stopped at any time.
- **IPv4, IPv6 and hostnames.**
- **Sortable results** with port, usual service and latency. Follows the system's light or dark theme.

"Usual service" is the name registered for the port number, not a check of what is really running there.

## Build and run

Needs Ubuntu 24.04, Debian 13, or another distribution with libadwaita 1.4 or newer.

```bash
sudo apt install build-essential pkg-config libadwaita-1-dev
make
./netwatch
```

## Tests

```bash
make test
```

The engine tests need no GUI libraries and only contact the local machine. They run with AddressSanitizer and UndefinedBehaviorSanitizer.

## How it works

| File | Role |
| --- | --- |
| `src/scanner.c` | Scan engine. No GUI code. |
| `src/scanner_page.c` | The scanner screen. Runs the engine on a worker thread and collects results in batches. |
| `src/port_map.c` | The live map widget. |
| `src/style.css` | The look, with dark colors in `style-dark.css`. |
| `src/main.c` | Application window, which holds one page per tool. |

Details the engine takes care of:

- All probes share one timeout, so a list in start order gives the next one to expire without a timer per port.
- When file descriptors run out, it lowers its concurrency and retries the port instead of skipping it.
- On localhost, TCP can connect a socket to itself and make a closed port look open. The engine detects this.

## Responsible use

Only scan systems you own or have permission to test.
