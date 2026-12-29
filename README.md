# NetWatch

A network security tool for Windows and Linux, written in C. It scans for open ports and looks up known security flaws in what it finds, maps the devices on your network, writes security reports, shows the packets behind each result, warns you when someone attacks this computer or when traffic matches detection rules you write, and shows which websites it contacts and whether they are secure, in a GTK 4 / libadwaita window that adapts from desktop to phone width.

![A finished scan: a map of all ports, and the open ones with their software and number of known flaws](docs/screenshot-dark.png)

![The same page in light mode](docs/screenshot-light.png)

![The known flaws of one port, the most pressing first](docs/screenshot-flaws.png)

<img src="docs/screenshot-narrow.png" width="300" alt="The same window at phone width in light mode">

![A map of a pretend home network, with one device chosen](docs/screenshot-map.png)

![The same network found only by listening, before anything was sent](docs/screenshot-listening.png)

![A security report with its risk rating](docs/screenshot-report.png)

![The packets that decided each port's result](docs/screenshot-scan-replies.png)

![Live packet list with the raw bytes of one packet](docs/screenshot-packets.png)

![Alerts for a port scan, a connection flood, a fake router and a rule of the user's own](docs/screenshot-alerts.png)

![The rule editor, with four rules and two lines it does not support](docs/screenshot-rules.png)

![The sites this computer contacts, found in DNS lookups and HTTPS connections](docs/screenshot-sites.png)

![A certificate check of a site with an expired certificate and outdated encryption](docs/screenshot-certificate.png)

## Features

The window is dark, with a **Light mode** button at the top left. Your choice is remembered.

### Scanner

- **Quick scans.** One thread drives up to 512 non-blocking connections (`epoll` on Linux, `WSAPoll` on Windows). All 65,535 ports of localhost take about half a second on Linux and three seconds on Windows (`make test` prints the time on your machine).
- **Open, closed or filtered.** Refused connections are told apart from ports that never answer, with an adjustable timeout.
- **Live port map.** Every tile is a port, or a run of ports, and fills in as it is checked. Hover over one for details.
- **Always responsive.** Results appear as they are found, and a scan can be stopped at any time.
- **IPv4, IPv6 and hostnames.**
- **Sortable results** with port, service, known flaws and latency.

### Vulnerability check

- **Identifies the software** behind each open port from its own replies, such as OpenSSH 9.6p1. It knows web, mail, file transfer, database and remote login servers, also behind TLS.
- **Looks up known flaws** for that exact version in the US [National Vulnerability Database](https://nvd.nist.gov/), with severity scores and a mark on flaws that are used in real attacks.
- **Honest about doubt.** It says when a version can't be told, when a flaw only affects some setups, and when a Linux distribution may have fixed flaws without changing the version number.
- **Private.** Only program names and versions are sent to the database, never the scanned address. It can be turned off in the scan options.

A name with a question mark is only the usual service for that port number. A listed flaw means that the version is affected, not that the check tried to exploit it.

This product uses the NVD API but is not endorsed or certified by the NVD.

### Security report

**Save report** turns a finished scan into a web page or a PDF with a risk rating, what was found, and what to do about it.

- **A rating you can check.** It is that of the most serious finding. Known flaws count by their severity in the database, or as Critical when one is used in real attacks. Services that are risky at any version count too, such as Telnet, or Redis without a password.
- **Honest about gaps.** Each report lists what it can't tell, such as versions that weren't shown or a check that was cut short.
- **One file.** The web page needs nothing else, prints well, and runs no scripts.

### Network map

- **Finds the devices on a network**, also ones that ignore every connection, by asking the system which of them answered on the cable or Wi-Fi.
- **Names, makers and open ports.** Names come from your router, from the devices themselves over mDNS, or from Windows computers over NetBIOS. Makers come from the hardware address. 19 telling ports are checked on each device, which is few enough not to look like a port scan.
- **Listens too.** **Listen** adds devices live as they announce themselves, without sending anything. It reads who is there from ARP, which address and name a device asks the router for from DHCP, and what a device calls itself from mDNS. A device glows on the map when it is heard. Listening and searching work together, and fill in each other's gaps.
- **One click to a full scan** of any device on the map.
- **No special rights needed** to search. Listening needs the same rights as the sniffer.

Listening takes patience: a device that stays silent is not seen, and some Wi-Fi networks keep devices from hearing each other. It can't tell which ports are open, and it trusts what devices say about themselves.

It covers IPv4 networks of up to 1,024 addresses. What kind of device something is, such as a printer, is a guess from its open ports. Behind another router, only devices that answer connections are found, and their makers can't be seen. That includes the home network when the Linux version runs in WSL, which has a small network of its own. The Windows version sees it directly.

### Sniffer

- **See why.** "Your scan" follows the scanner's own traffic and shows each port's exchange: `SYN`, `SYN-ACK` for open, `RST-ACK` for closed, an ICMP message for rejected, or silence.
- **Live packet list** for any interface, with TCP, UDP, ICMP, ICMPv6 and ARP decoded over IPv4 and IPv6, and the raw bytes of the selected packet.
- **Capture filters** in the same syntax as `tcpdump`, such as `tcp port 443`.
- **Bounded memory.** The list keeps the newest 10,000 packets.

### Alerts

Watches live traffic and warns about three attacks, on a page whose tab counts the ones you have not seen:

| Attack | Raised when |
| --- | --- |
| Port scan | One address tries 20 different TCP ports on a machine within 10 seconds. Covers SYN, FIN, NULL and Xmas scans. |
| Connection flood | One port gets 500 connection attempts within 5 seconds, from any number of addresses, real or faked. |
| Fake router (ARP spoofing) | A second hardware address answers for your router's IPv4 address. |

- **Knows its own scans.** A scan you start in NetWatch is listed, but not counted as an attack.
- **Fixed memory.** However much traffic arrives, the detector's tables do not grow, and a flood of faked addresses cannot push a running scan out of them.

It cannot see everything: slower scans, UDP scans and fake routers over IPv6 raise no alert. If an impostor was already in place when you started watching, NetWatch reports the real router as the second device.

### Detection rules

Under **Alerts**, **Rules** is where you write your own, in the style of [Snort](https://www.snort.org/). NetWatch checks live traffic against them next to its built-in alerts. This one warns about any attempt to open a Telnet connection to a computer at home:

```
alert tcp any any -> $HOME_NET 23 (msg:"Telnet connection attempt"; flags:S; sid:1000001; rev:1;)
```

**This is a small part of Snort, not a replacement for it.** NetWatch has its own rule reader, contains no Snort code, and only warns: it never blocks traffic. This is all that it understands:

| Part of a rule | Supported |
| --- | --- |
| Action | `alert` |
| Protocol | `tcp`, `udp`, `icmp` (IPv4 and IPv6), `ip` |
| Addresses | `any`, an IPv4 or IPv6 address, a network such as `192.168.1.0/24`, lists in `[ ]`, `!` |
| Ports | `any`, a port, ranges such as `1:1024`, `:1024` and `1024:`, lists in `[ ]`, `!` |
| Direction | `->` and `<>` |
| Variables | `var`, `ipvar` and `portvar`. Unless you set it, `$HOME_NET` is all private, link-local and loopback addresses, and `$EXTERNAL_NET` everything else. |
| Payload | `content` with `!`, <code>&#124;hex&#124;</code>, `nocase`, `offset`, `depth`, `distance` and `within`, written the Snort 2 or the Snort 3 way; `dsize` |
| Headers | `flags` (F, S, R, P, A, U, 0, with `+`, `*`, `!` and a mask), `itype`, `icode` |
| Connection | `flow` with `to_server`, `to_client`, `from_server`, `from_client`, `established`, `not_established` and `stateless`, for TCP |
| Rate | `detection_filter`, `threshold` |
| Description | `msg`, `sid`. `rev`, `gid`, `priority`, `classtype`, `reference` and `metadata` are accepted but change nothing, and neither do `fast_pattern` and `rawbytes`. |

- **No silent gaps.** A rule that uses anything else, such as `pcre`, `byte_test` or `http_uri`, is skipped and listed with its line and the reason. The other rules keep working. Most rules published for Snort use such options.
- **One packet at a time.** Snort puts connections back together before it looks for text. NetWatch does not, so it misses text that is split over two packets. Nor can it read encrypted traffic.
- **`flow` needs the start of a connection.** It never matches connections that were already open when watching began.
- **Rates count from the first match.** After the given number of seconds, counting starts over.
- **Rules see all traffic, also NetWatch's own.** Matches caused by a scan you started, or by a search on the map, are marked as such and not counted. Someone who connects to this computer during a search still counts.
- **Repeats share an alert.** Matches between the same two addresses add to one alert until 30 seconds pass without any.

The rules are kept in `netwatch/local.rules` in your settings folder: `~/.config` on Linux, `%LOCALAPPDATA%` on Windows.

### Websites

- **Sites contacted.** A live list of the sites that programs look up in DNS and connect to over HTTPS. HTTPS hides what is sent, but the first message of a connection usually still names the site in the clear.
- **Handles split messages.** Modern browsers send a first message too large for one packet, so NetWatch puts the pieces back together before reading the name.
- **Certificate check.** Choose a site from the list or type one. It flags certificates that are expired, about to expire, made for another site, self-signed or not vouched for by a trusted authority, and keys and signatures that are too weak.
- **Encryption check.** Offers the server one kind of encryption at a time, from TLS 1.3 down to SSL 3.0, RC4, Triple DES and ciphers without real protection, and reports what it accepts. NetWatch writes these offers itself, because current TLS libraries no longer speak the old kinds.
- **Honest about silence.** A check that gets no answer is reported as such, never as a pass.

Some names stay hidden: DNS sent over HTTPS or TLS, sites that use Encrypted Client Hello, and connections over HTTP/3. A certificate that was withdrawn early is not detected, because that is not looked up.

## Build and run

The same code builds on both systems.

### Linux

Needs Ubuntu 24.04, Debian 13, or another distribution with libadwaita 1.4 or newer.

```bash
sudo apt install build-essential pkg-config libadwaita-1-dev libpcap-dev
make
./netwatch
```

The scanner and the certificate check need no special rights. The sniffer, the alerts, the list of sites and listening on the map do: Linux only lets trusted programs read network traffic. Allow this copy once, and again after each rebuild:

```bash
sudo setcap cap_net_raw+ep ./netwatch
```

Anyone who can run that copy can then capture traffic with it.

### Windows

Needs 64-bit Windows 10 or 11 and [MSYS2](https://www.msys2.org/). In its **UCRT64** shell:

```bash
pacman -S make mingw-w64-ucrt-x86_64-{gcc,pkgconf,libadwaita,glib-networking,libpcap}
make package
```

This fills the folder `windows/NetWatch`. Open `NetWatch.exe` in it. The folder holds everything the app needs, so it can be moved, or copied to a computer without MSYS2.

The sniffer, the alerts, the list of sites and listening on the map also need the free [Npcap](https://npcap.com/#download) driver, installed with its option to restrict it to administrators left off. Any program on the computer can then capture traffic. Everything else works without it.

## Tests

```bash
make test
```

The tests need no special rights, and only contact the local machine. The packet decoder is also fed 300,000 randomly damaged packets and every cut-short version of valid ones. Banners, database replies, DNS and DHCP messages, HTTPS connections, certificates and detection rules get the same treatment. The website check is also run against real servers on this machine, from TLS 1.3 only to badly outdated, if the `openssl` command is installed. On Linux they run with AddressSanitizer and UndefinedBehaviorSanitizer.

### Trying the attacks (Linux)

```bash
make test-live   # plays each attack and checks that the right alert is raised, also by rules
make demo        # opens NetWatch and repeats the attacks while you watch
make demo-map    # opens NetWatch in a pretend home network, to try the map
```

`make test-live` also listens to the pretend home network, checks that nothing was sent meanwhile, then searches it, checks every device that is found, and checks that none of the search's own packets count as an alert. All of them run inside a private network that exists only in that program, with no route to a real one, so nothing is sent to any other device. They need no administrator rights, but they do need libpcap, the `ip` command and a system that lets users create namespaces. In `make demo`, open **Alerts** and choose **Watch**. In `make demo-map`, open **Map** and choose **Listen** or **Find devices**.

## How it works

| File | Role |
| --- | --- |
| `src/scanner.c` | Scan engine. No GUI code. |
| `src/net.c` | The socket calls that differ between systems, with `net_linux.c` and `net_windows.c`. |
| `src/scanner_page.c` | The scanner screen. Runs the engine on a worker thread and collects results in batches. |
| `src/port_map.c` | The live map widget. |
| `src/service_probe.c` | Asks an open port what it runs, over plain TCP or TLS. |
| `src/service.c` | Recognises programs and versions in the replies. |
| `src/nvd.c` | Queries the vulnerability database within its request limit, and keeps replies for a day. |
| `src/flaws.c`, `src/json.c` | Read the database's replies. |
| `src/checker.c` | Runs those steps in the background after a scan. |
| `src/flaw_view.c` | The details of one port. |
| `src/discover.c` | Finds the devices on a network. No GUI code. |
| `src/device_watch.c` | Learns which devices are there from captured ARP, DHCP and mDNS packets. No GUI code. |
| `src/search_traffic.c` | Tells the packets of such a search from those of others, for the alerts. |
| `src/lan.c`, `src/names.c` | Ask the system about the local network (`lan_linux.c`, `lan_windows.c`), and devices for their names. |
| `src/map_page.c`, `src/network_map.c` | The map screen, and the picture on it. |
| `src/report.c`, `src/report_pdf.c` | Rate a scan and write the report as a web page or a PDF. |
| `src/report_button.c` | The menu that saves it. |
| `src/capture.c` | Captures packets with libpcap or Npcap on threads of its own. The devices come from `capture_linux.c` or `capture_windows.c`. No GUI code. |
| `src/decode.c` | Turns raw bytes into addresses, ports and flags, checking every length. |
| `src/scan_watch.c` | Works out each port's result from the packets seen. |
| `src/attack_watch.c` | Spots attacks in the packets and words the alerts. No GUI code. |
| `src/router_linux.c` | Asks Linux which router this computer uses. `lan_windows.c` does so on Windows. |
| `src/rules.c` | Reads the user's detection rules and finds the packets that match. No GUI code. |
| `src/alerts_page.c` | The alerts screen. |
| `src/rules_view.c` | The editor for the rules. |
| `src/sniffer_page.c` | The sniffer screen, made of `packet_view.c` and `scan_view.c`. |
| `src/websites_page.c` | The websites screen, made of `site_view.c` and `certificate_view.c`. |
| `src/site_names.c` | Reads site names from DNS messages and the start of HTTPS connections. |
| `src/site_watch.c` | Keeps the list of sites, and joins first messages that span several packets. |
| `src/site_check.c` | Checks one website and explains the findings. |
| `src/tls_probe.c` | Offers a server one kind of encryption at a time. |
| `src/certificate.c` | Reads the dates, names, key and signature of a certificate. |
| `src/style.css` | The look, with dark colors in `style-dark.css`. |
| `src/backdrop.c` | The city skyline behind the window, and the glass in front of it. |
| `src/theme.c` | The button for light and dark mode, and the choice it remembers. |
| `windows/package.sh` | Gathers the Windows app and its libraries in one folder. |
| `src/main.c` | Application window, which holds one page per tool. |

Details the engine takes care of:

- All probes share one timeout, so a list in start order gives the next one to expire without a timer per port.
- When sockets run out, it lowers its concurrency and retries the port instead of skipping it.
- On localhost, TCP can connect a socket to itself and make a closed port look open. The engine detects this.

## Responsible use

Only scan systems, and only capture traffic on networks, that you own or have permission to test.
