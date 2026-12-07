# DPI Engine — Multithreaded Deep Packet Inspection in C++17
[![Ask DeepWiki](https://deepwiki.com/badge.svg)](https://deepwiki.com/Nandini905/DPI-engine)

[![Technical evidence CI](https://github.com/Nandini905/DPI-engine/actions/workflows/technical-evidence.yml/badge.svg?branch=technical-evidence)](https://github.com/Nandini905/DPI-engine/actions/workflows/technical-evidence.yml)

![C++17](https://img.shields.io/badge/C%2B%2B-17-blue) ![Build](https://img.shields.io/badge/build-CMake-green) ![License](https://img.shields.io/badge/license-MIT-lightgrey)

A packet analyzer that reads `.pcap` captures, classifies traffic by application (YouTube, Facebook, GitHub, etc.) at Layer 7, and enforces blocking rules by IP, app or domain, with no libpcap dependency.

## Problem Statement
Most traffic is HTTPS, so payload inspection isn't possible. But the TLS handshake leaks the destination domain (SNI) in plaintext before encryption starts. This project parses packets byte by byte, identifies the application from that signal, tracks flows statefully, and filters traffic at scale using a multithreaded pipeline.

## Features
- Custom PCAP reader and Ethernet / IPv4 / TCP header parser (no external libraries)
- TLS ClientHello parser for SNI extraction, plus HTTP Host header detection
- Stateful flow tracking keyed on the 5-tuple
- Rule engine: block by IP, application type or domain pattern
- Configurable thread pool (Load Balancers × Fast-Path workers)
- Writes filtered traffic to a new `.pcap` plus a summary report

## Tech Stack
| Area | Technology |
|---|---|
| Language | C++17 |
| Concurrency | `std::thread`, `std::mutex`, `std::condition_variable` |
| Queues | Custom bounded thread-safe queue (producer–consumer) |
| Parsing | Hand-written Ethernet/IP/TCP and TLS parsers |
| Build | CMake |
<!-- If the Java component exists in this repo, add a row for it. If not, remove it from your resume. -->

## Architecture
```mermaid
flowchart TD
    A[PCAP Reader] -->|hash 5-tuple % N| B[Load Balancer Threads]
    B -->|hash 5-tuple % M| C[Fast-Path Workers<br/>own flow tables]
    C --> D[Output Queue]
    D --> E[Writer Thread → filtered .pcap]
```
**Key design decision:** hashing on the 5-tuple guarantees all packets of a connection reach the same Fast-Path worker. Each worker owns its flow table, so there is no shared mutable state and no lock contention on the hot path.

**How SNI extraction works:** the TLS ClientHello carries the server name in plaintext. The parser walks the handshake bytes to the SNI extension, maps the domain to an application, and tags the flow. Later packets in that flow are classified and blocked without re-inspection.

## Screenshots
| Report output | Blocking in action |
|---|---|
| ![report](docs/img/report.png) | ![blocked](docs/img/blocked.png) |

## Verified benchmark — current packet analyzer

**221,025 packets/sec** median end-to-end throughput on synthetic Ethernet/IPv4/UDP PCAP traffic.

| Run | Packets | Elapsed time |
|---|---:|---:|
| 1 | 10,000 | 44.93 ms |
| 2 | 10,000 | 43.80 ms |
| 3 | 10,000 | 47.03 ms |
| 4 | 10,000 | 46.21 ms |
| 5 | 10,000 | 45.24 ms |

- Environment: GitHub Actions Linux x86-64 runner, CMake Release build.
- Median: 45.24 ms; zero parsing errors in the synthetic benchmark.
- Smoke tests passed for little- and big-endian PCAP, UDP decoding and invalid global header rejection.
- [Verified CI run and downloadable evidence artifact](https://github.com/Nandini905/DPI-engine/actions/runs/47761816998) (2026-12-07).

Reproduce on Linux:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
python3 tests/verify_cli.py build/packet_analyzer
```

Scope: this measures the current CMake target `packet_analyzer`, including file reading, CLI formatting, subprocess startup and output capture. It does not establish multithreaded DPI throughput, classification accuracy or thread scalability. The advanced DPI architecture and commands below are not validated by this CI run; the current CMake target uses `packet_analyzer <pcap_file> [max_packets]`.

## How to Run
```bash
git clone https://github.com/Nandini905/dpi-engine
cd dpi-engine
mkdir build && cd build
cmake .. && make

# Basic
./dpi_engine ../data/test_dpi.pcap output.pcap

# With blocking rules
./dpi_engine ../data/test_dpi.pcap output.pcap \
  --block-app YouTube --block-app TikTok \
  --block-domain facebook --block-ip 192.168.1.50

# Tune the thread pool (2 LBs × 4 FPs = 8 threads)
./dpi_engine input.pcap output.pcap --lbs 2 --fps 4

# Generate test traffic
python3 scripts/generate_test_pcap.py
```
Windows users: see [docs/WINDOWS_SETUP.md](docs/WINDOWS_SETUP.md).

## Sample Output
```
Total Packets: 77   Forwarded: 69   Dropped: 8
HTTPS 39 (50.6%) | YouTube 4 (BLOCKED) | Facebook 3
www.youtube.com → YouTube (BLOCKED)
github.com → GitHub
```

## Project Structure
```
include/   headers (parser, SNI extractor, rule manager, flow tracker, queues)
src/       single-thread and multi-thread entrypoints
tests/     unit tests
scripts/   test traffic generator
data/      sample pcap
docs/      setup guides, images
```

## Limitations
- Works on `.pcap` files only (no live capture yet)
- No QUIC/HTTP3 support (SNI sits inside UDP Initial packets)

## Roadmap
- [ ] Live capture via raw sockets / AF_PACKET
- [ ] QUIC/HTTP3 SNI extraction
- [ ] Web dashboard for traffic visualization
- [x] CLI smoke tests and benchmark CI (Python + GitHub Actions)
- [ ] Dedicated unit tests and multithreaded DPI benchmarks

## What I Learned
Byte-level protocol parsing, TLS handshake internals, flow-affinity design to avoid lock contention, and bounded producer–consumer queues.
