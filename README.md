# NetWatch

A network security tool for Linux, written in C. It pairs a fast TCP port scanner with a packet sniffer that shows why each port got its result, in a GTK 4 / libadwaita window that adapts from desktop to phone width.

![A scan in progress: a map of all ports fills in while open ports are listed](docs/screenshot-dark.png)

<img src="docs/screenshot-narrow.png" width="300" alt="The same window at phone width in the light theme">

![The packets that decided each port's result](docs/screenshot-scan-replies.png)

![Live packet list with the raw bytes of one packet](docs/screenshot-packets.png)

## Features

### Scanner

- **Quick scans.** One thread drives up to 512 non-blocking connections through `epoll`. All 65,535 ports of localhost take about half a second (`make test` prints the time on your machine).
- **Open, closed or filtered.** Refused connections are told apart from ports that never answer, with an adjustable timeout.
- **Live port map.** Every tile is a port, or a run of ports, and fills in as it is checked. Hover over one for details.
- **Always responsive.** Results appear as they are found, and a scan can be stopped at any time.
- **IPv4, IPv6 and hostnames.**
- **Sortable results** with port, usual service and latency. Follows the system's light or dark theme.

"Usual service" is the name registered for the port number, not a check of what is really running there.

### Sniffer

- **See why.** "Your scan" follows the scanner's own traffic and shows each port's exchange: `SYN`, `SYN-ACK` for open, `RST-ACK` for closed, an ICMP message for rejected, or silence.
- **Live packet list** for any interface, with TCP, UDP, ICMP, ICMPv6 and ARP decoded over IPv4 and IPv6, and the raw bytes of the selected packet.
- **Capture filters** in the same syntax as `tcpdump`, such as `tcp port 443`.
- **Bounded memory.** The list keeps the newest 10,000 packets.

## Build and run

Needs Ubuntu 24.04, Debian 13, or another distribution with libadwaita 1.4 or newer.

```bash
sudo apt install build-essential pkg-config libadwaita-1-dev libpcap-dev
make
./netwatch
```

The scanner needs no special rights. The sniffer does: Linux only lets trusted programs read network traffic. Allow this copy once, and again after each rebuild:

```bash
sudo setcap cap_net_raw+ep ./netwatch
```

Anyone who can run that copy can then capture traffic with it.

## Tests

```bash
make test
```

The tests need no GUI libraries and no special rights, and only contact the local machine. The packet decoder is also fed 300,000 randomly damaged packets and every cut-short version of valid ones. They run with AddressSanitizer and UndefinedBehaviorSanitizer.

## How it works

| File | Role |
| --- | --- |
| `src/scanner.c` | Scan engine. No GUI code. |
| `src/scanner_page.c` | The scanner screen. Runs the engine on a worker thread and collects results in batches. |
| `src/port_map.c` | The live map widget. |
| `src/capture.c` | Captures packets with libpcap on its own thread. No GUI code. |
| `src/decode.c` | Turns raw bytes into addresses, ports and flags, checking every length. |
| `src/scan_watch.c` | Works out each port's result from the packets seen. |
| `src/sniffer_page.c` | The sniffer screen, made of `packet_view.c` and `scan_view.c`. |
| `src/style.css` | The look, with dark colors in `style-dark.css`. |
| `src/main.c` | Application window, which holds one page per tool. |

Details the engine takes care of:

- All probes share one timeout, so a list in start order gives the next one to expire without a timer per port.
- When file descriptors run out, it lowers its concurrency and retries the port instead of skipping it.
- On localhost, TCP can connect a socket to itself and make a closed port look open. The engine detects this.

## Responsible use

Only scan systems, and only capture traffic on networks, that you own or have permission to test.
