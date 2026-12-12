# DPI: Data Packet Inspection

A deep packet inspection engine in Java. It reads a PCAP capture, works out which application each connection belongs to, and writes a new capture with blocked traffic removed and throttled traffic delayed.

## Features

- Parses Ethernet, IPv4, TCP and UDP headers
- Identifies apps from the TLS SNI (HTTPS) and the HTTP `Host` header
- Tracks each connection in both directions as one flow
- Blocks by app, domain or source IP
- Throttles an app to a fixed bandwidth
- Multi-threaded: reader → load balancers → fast-path workers → writer

## Quick start

Requires JDK 17 or newer. There are no other dependencies.

```bash
cd java
javac -d out src/*.java
java -cp out DpiMt ../test_dpi.pcap output.pcap --block-app TikTok --throttle-app YouTube 512
```

| Option | Effect |
|---|---|
| `--block-app <name>` | Drop all traffic of an app (`YouTube`, `Facebook`, `GitHub`, …) |
| `--block-domain <text>` | Drop connections whose hostname contains the text |
| `--block-ip <ip>` | Drop traffic from a source IP |
| `--throttle-app <name> <kbps>` | Delay an app's packets to fit the given bandwidth |
| `--lbs <n>` / `--fps <n>` | Number of load-balancer threads / workers per load balancer |

Other entry points: `MainWorking` (single-threaded), `MainDpi` (rule files, wildcard domains), `Main` (prints each packet layer by layer) and `MainSimple` (lists the SNIs found). Run any of them without arguments to see its usage.

## Test data

`python3 generate_test_pcap.py` creates `test_dpi.pcap` with sample HTTPS, HTTP and DNS traffic. To use a real capture, save it from Wireshark or `tcpdump` as classic **pcap** (not pcapng), on an Ethernet or Wi-Fi interface.

## Limitations

- IPv4 only
- A TLS Client Hello split across two TCP segments is not reassembled, so large browser handshakes may go unclassified
- Works on capture files, not on live traffic
