# CS 425 P4 — Packet Capture and Analysis

## Build and run

```sh
make release
./build/release/myapp day-in-the-life.pcap
./build/release/myapp -s day-in-the-life.pcap
make all
make check
make report
make debug
make debug-test
make leak
make leak-test
```

The program reads classic Ethernet pcap files, not pcapng. Exit codes are 0 for success (including no-argument usage), 1 for invalid command lines, and 2 for unreadable or malformed capture files. Malformed individual frames do not terminate decoding.

## Design

The in-memory pcap reader (`pcap_open`, `pcap_next`) validates the global header and each record before accessing it. It explicitly assembles integers from bytes in either file byte order. Network headers always use big endian.

The header parsers accept a byte pointer and available length and return a typed header or failure. They perform no allocation or I/O. IPv4 options and TCP options are accounted for through their header lengths. The checksum routines use one's-complement addition, including odd trailing bytes and the transport pseudo-header.

The reporting layer (`decode_frame`, `capture_report`) dispatches Ethernet, ARP, IPv4, TCP and UDP, checks headers in the specified order, ignores Ethernet padding, and distinguishes incomplete capture data from malformed headers. Flow records preserve the first observed direction and aggregate both directions using original frame lengths. `main.c` handles getopt, file loading, and cleanup only.

## Testing

The Unity suite exercises both byte orders, truncated file and record headers/data, invalid pcap metadata, malformed protocol headers, IPv4 options, padded and clipped frames, checksum arithmetic, flag/address formatting, bidirectional flows, and report modes. In Codespaces, all nine Unity test groups passed. GCOVR measured 100% line coverage (121/121 included lines), 100% function coverage (23/23 in the initial report), and 98.89% branch coverage (178/180 included outcomes). Two included branch outcomes remain uncovered, at lines 89 and 143. The Alpine GCC AddressSanitizer runtime failed to link, so the debug and debug-test targets were built with Clang (`CC=clang`). Both leak targets completed, and all nine sanitized tests plus the main, malformed and snaplen captures ran without reported sanitizer errors with `ASAN_OPTIONS=detect_leaks=1`. Onyx verification completed successfully using the default compiler. All four build targets compiled, all nine Unity tests passed, line coverage was 100%, and no sanitizer errors were reported. GitHub Actions continuous integration also passed successfully.

## Official capture verification and Wireshark cross-check

All five supplied captures were run locally. The two byte-order variants produce identical output. The malformed capture matches malformed.txt byte for byte. The truncated capture prints frames 1–12 and exits 2 with `frame 13: truncated record data`. The snaplen capture preserves the same flow totals and reports frame 15 as `cksum=partial` rather than `bad`.

| Flow | Parser packets | Parser bytes | Wireshark packets | Wireshark bytes |
|---|---:|---:|---:|---:|
| UDP 0.0.0.0:68 <> 255.255.255.255:67 | 2 | 684 | 2 | 684 |
| UDP 68.85.2.1:67 <> 255.255.255.255:68 | 2 | 684 | 2 | 684 |
| UDP 68.85.2.101:51334 <> 68.87.71.226:53 | 2 | 164 | 2 | 164 |
| TCP 68.85.2.101:49152 <> 64.233.169.105:80 | 13 | 4403 | 13 | 4403 |
| UDP 68.85.2.101:41337 <> 64.233.169.105:33434 | 1 | 82 | 1 | 82 |

The Windows Wireshark Conversations window, with Display raw data enabled, confirmed all five flows: 20 packets and 6017 bytes total. No parser discrepancies were found in these comparisons, so no parser correction was necessary.

With TCP and UDP checksum validation enabled and raw TCP sequence numbers displayed, the following packet-level results were confirmed:

| Capture and frame | Parser result | Wireshark result |
|---|---|---|
| day-in-the-life, 15 | seq=2215467234, ack=3127851098, win=1050, len=1460, cksum=bad | Same raw fields; checksum 0xf96c incorrect, expected 0xf56c |
| day-in-the-life, 18 | Same sequence, acknowledgment, window and payload length; cksum=ok | Same raw fields; checksum 0xf96c correct; TCP retransmission |
| snaplen, 15 | len=1460, cksum=partial | 1514 bytes on wire, 96 captured; TCP checksum unverified; capture-limited HTTP data |
| day-in-the-life, 8 | UDP ports 51334 to 53, len=32, cksum=ok | UDP length 40 including header, payload 32; checksum 0x6a18 correct |

The snaplen capture retains enough header bytes to report the original TCP payload length but not enough data to verify the checksum. The flow summary uses original frame lengths, not captured lengths.

### Short answers

- Frames 1 and 3 are DHCP client broadcasts. The laptop has not yet configured its IP address, so it sends from 0.0.0.0 to 255.255.255.255 to reach a DHCP server without knowing its address.
- Frame 6 is the 42-byte ARP request (14-byte Ethernet header plus 28-byte ARP message). Frame 7 is the 60-byte ARP reply. The outgoing request is captured before the NIC pads it; the incoming reply already contains Ethernet minimum-frame padding, excluding FCS.
- Frame 15 has a bad TCP checksum. The receiver discards the corrupt segment; frame 17 repeats ACK 2215467234, and frame 18 retransmits the 1460-byte segment with sequence 2215467234 and a valid checksum. Frame 19 acknowledges through 2215469350.
- Frame 24 is an ICMP Time Exceeded message from the gateway in response to the traceroute probe in frame 23, whose IPv4 TTL expired at the router.

## Submission

Create a repository named cs425-p4 from the instructor's starter template, copy this implementation into it, verify the build on Codespaces and Onyx, push, confirm CI passes, and run Create Submission Report Via GitHub Action. Download the generated submission-report.docx and submit it through Canvas. The original template report is not a completed submission.