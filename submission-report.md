# Submission Report

- Submission generated at 12/12/2026 at 07:03:14

- Machine info: Linux runnervm5g69j 7.0.0-1020-azure #21-Ubuntu SMP PREEMPT Tue Oct 27 22:34:38 UTC 2026 x86_64 GNU/Linux

## Note to Students

Please read this report carefully before submission.
Ensure that all sections are complete and accurate.
Look for any errors in the build or test outputs.
If you find any issues, correct them before submitting.
Post any questions on the class discussion board for help.


---

## README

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
---


## Build Output

This section was generated by running `make all` in the project root directory.

```bash
make[1]: Entering directory '/home/runner/work/cs425-p4/cs425-p4'
mkdir -p build/debug
cc -g -O0 -DDEBUG -fno-omit-frame-pointer -fsanitize=address -c src/main.c -o build/debug/main.c.o
mkdir -p build/debug
cc -g -O0 -DDEBUG -fno-omit-frame-pointer -fsanitize=address -c src/lab.c -o build/debug/lab.c.o
cc -g -O0 -DDEBUG -fno-omit-frame-pointer -fsanitize=address build/debug/main.c.o build/debug/lab.c.o -o build/debug/myapp_d -fsanitize=address
make[1]: Leaving directory '/home/runner/work/cs425-p4/cs425-p4'
make[1]: Entering directory '/home/runner/work/cs425-p4/cs425-p4'
mkdir -p build/release
cc -Wall -Wextra -O2 -fPIE -MMD -MP -Wformat -Wformat=2 -Wconversion -Wsign-conversion -Wimplicit-fallthrough -fstack-protector-strong -Werror=format-security -Werror=implicit -Werror=incompatible-pointer-types -Werror=int-conversion -c src/main.c -o build/release/main.c.o
mkdir -p build/release
cc -Wall -Wextra -O2 -fPIE -MMD -MP -Wformat -Wformat=2 -Wconversion -Wsign-conversion -Wimplicit-fallthrough -fstack-protector-strong -Werror=format-security -Werror=implicit -Werror=incompatible-pointer-types -Werror=int-conversion -c src/lab.c -o build/release/lab.c.o
cc -Wall -Wextra -O2 -fPIE -MMD -MP -Wformat -Wformat=2 -Wconversion -Wsign-conversion -Wimplicit-fallthrough -fstack-protector-strong -Werror=format-security -Werror=implicit -Werror=incompatible-pointer-types -Werror=int-conversion build/release/main.c.o build/release/lab.c.o -o build/release/myapp 
make[1]: Leaving directory '/home/runner/work/cs425-p4/cs425-p4'
make[1]: Entering directory '/home/runner/work/cs425-p4/cs425-p4'
mkdir -p build/tests
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -c src/main.c -o build/tests/main.c.o
mkdir -p build/tests
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -c src/lab.c -o build/tests/lab.c.o
mkdir -p build/tests/
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -c tests/lab-test.c -o build/tests/lab-test.c.o
mkdir -p build/tests/harness/
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -c tests/harness/unity.c -o build/tests/harness/unity.c.o
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage build/tests/main.c.o build/tests/lab.c.o build/tests/lab-test.c.o build/tests/harness/unity.c.o -o build/tests/myapp_t -fprofile-arcs -ftest-coverage
make[1]: Leaving directory '/home/runner/work/cs425-p4/cs425-p4'
make[1]: Entering directory '/home/runner/work/cs425-p4/cs425-p4'
mkdir -p build/debug-test
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -c src/main.c -o build/debug-test/main.c.o
mkdir -p build/debug-test
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -c src/lab.c -o build/debug-test/lab.c.o
mkdir -p build/debug-test/
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -c tests/lab-test.c -o build/debug-test/lab-test.c.o
mkdir -p build/debug-test/harness/
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -c tests/harness/unity.c -o build/debug-test/harness/unity.c.o
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address build/debug-test/main.c.o build/debug-test/lab.c.o build/debug-test/lab-test.c.o build/debug-test/harness/unity.c.o -o build/debug-test/myapp_td -fsanitize=address
make[1]: Leaving directory '/home/runner/work/cs425-p4/cs425-p4'
Builds completed. You can run the application with: ./build/release/myapp
You can run the debug build with: ./build/debug/myapp_d
You can run the test build with: ./build/tests/myapp_t
You can run the debug-test build with: ./build/debug-test/myapp_td
```

---

## Coverage Report

This section was generated by running `make report` in the project root directory.

```bash
tests/lab-test.c:67:test_pcap:PASS
tests/lab-test.c:67:test_parsers:PASS
tests/lab-test.c:67:test_format:PASS
tests/lab-test.c:67:test_flows:PASS
tests/lab-test.c:67:test_decode:PASS
tests/lab-test.c:67:test_report:PASS
tests/lab-test.c:67:test_summary_paths:PASS
tests/lab-test.c:67:test_flow_distinctions:PASS
tests/lab-test.c:67:test_short_and_multiframe:PASS

-----------------------
9 Tests 0 Failures 0 Ignored 
OK
./build/tests/myapp_t
tests/lab-test.c:67:test_pcap:PASS
tests/lab-test.c:67:test_parsers:PASS
tests/lab-test.c:67:test_format:PASS
tests/lab-test.c:67:test_flows:PASS
tests/lab-test.c:67:test_decode:PASS
tests/lab-test.c:67:test_report:PASS
tests/lab-test.c:67:test_summary_paths:PASS
tests/lab-test.c:67:test_flow_distinctions:PASS
tests/lab-test.c:67:test_short_and_multiframe:PASS

-----------------------
9 Tests 0 Failures 0 Ignored 
OK
mkdir -p ./build/report/html
mkdir -p ./build/report/txt
gcovr -r . --html --html-details --exclude-directories build/tests/harness --exclude '.*main\.c$' --exclude '.*test\.c$' -o ./build/report/html/coverage_report.html
gcovr -r . --txt                 --exclude-directories build/tests/harness --exclude '.*main\.c$' --exclude '.*test\.c$'
------------------------------------------------------------------------------
                           GCC Code Coverage Report
Directory: .
------------------------------------------------------------------------------
File                                         Lines     Exec  Cover   Missing
------------------------------------------------------------------------------
src/lab.c                                      121      121   100%
------------------------------------------------------------------------------
TOTAL                                          121      121   100%
------------------------------------------------------------------------------
```

---

## Address Sanitizer Report

This section was generated by running `make leak-test` in the project root directory.

```bash
tests/lab-test.c:67:test_pcap:PASS
tests/lab-test.c:67:test_parsers:PASS
tests/lab-test.c:67:test_format:PASS
tests/lab-test.c:67:test_flows:PASS
tests/lab-test.c:67:test_decode:PASS
tests/lab-test.c:67:test_report:PASS
tests/lab-test.c:67:test_summary_paths:PASS
tests/lab-test.c:67:test_flow_distinctions:PASS
tests/lab-test.c:67:test_short_and_multiframe:PASS

-----------------------
9 Tests 0 Failures 0 Ignored 
OK
```

---

## Src Files
### lab.c

```c

#include "lab.h"
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

static uint16_t be16(const uint8_t *b) { return (uint16_t)(((uint16_t)b[0]<<8)|b[1]); }
static uint32_t be32(const uint8_t *b) { return ((uint32_t)b[0]<<24)|((uint32_t)b[1]<<16)|((uint32_t)b[2]<<8)|b[3]; }
static uint16_t read16(const uint8_t *b,bool le) { return le ? (uint16_t)(((uint16_t)b[1]<<8)|b[0]) : be16(b); }
static uint32_t read32(const uint8_t *b,bool le) { return le ? ((uint32_t)b[3]<<24)|((uint32_t)b[2]<<16)|((uint32_t)b[1]<<8)|b[0] : be32(b); }
const char *pcap_open(Pcap *p,const uint8_t *b,size_t n) {
    if(n>=4 && be32(b)==0x0a0d0d0a) return "pcapng is not supported";
    if(n<24) return "truncated pcap file header";
    bool le=read32(b,true)==0xa1b2c3d4;
    if(!le && be32(b)!=0xa1b2c3d4) return "invalid pcap magic";
    if(read16(b+4,le)!=2) return "unsupported pcap major version";
    if(read32(b+20,le)!=1) return "unsupported pcap link type";
    *p=(Pcap){b,n,24,le}; return NULL;
}
int pcap_next(Pcap *p,Record *r,const char **error) {
    size_t left=p->size-p->pos;
    if(!left) return 0;
    if(left<16) { *error="truncated record header"; return -1; }
    const uint8_t *b=p->data+p->pos;
    uint32_t cap=read32(b+8,p->little),orig=read32(b+12,p->little);
    if(cap>orig) { *error="captured length exceeds original length"; return -1; }
    if(cap>left-16) { *error="truncated record data"; return -1; }
    *r=(Record){b+16,read32(b,p->little),read32(b+4,p->little),cap,orig};
    p->pos+=16+(size_t)cap; return 1;
}
bool ethernet_parse(const uint8_t *b,size_t n,Ethernet *h) {
    if(n<14) return false;
    h->type=be16(b+12); return true;
}
bool arp_parse(const uint8_t *b,size_t n,Arp *h) {
    if(n<28 || be16(b)!=1 || be16(b+2)!=0x0800 || b[4]!=6 || b[5]!=4) return false;
    *h=(Arp){be16(b+6),b+8,b+14,b+24}; return true;
}
bool ip_parse(const uint8_t *b,size_t n,bool clipped,Ip *h) {
    if(n<20 || b[0]>>4!=4 || (b[0]&15)<5) return false;
    size_t ihl=(size_t)(b[0]&15)*4,total=be16(b+2);
    if(ihl>n || total<ihl || (total>n && !clipped)) return false;
    *h=(Ip){ihl,total,b[9],be16(b+6),b+12,b+16}; return true;
}
bool tcp_parse(const uint8_t *b,size_t n,Tcp *h) {
    if(n<20 || b[12]>>4<5) return false;
    size_t off=(size_t)(b[12]>>4)*4;
    if(off>n) return false;
    *h=(Tcp){be16(b),be16(b+2),be16(b+14),be32(b+4),be32(b+8),off,b[13]}; return true;
}
bool udp_parse(const uint8_t *b,size_t n,size_t payload,Udp *h) {
    if(n<8) return false;
    uint16_t len=be16(b+4);
    if(len<8 || len>payload) return false;
    *h=(Udp){be16(b),be16(b+2),len,be16(b+6)}; return true;
}
static uint32_t sum_bytes(uint32_t sum,const uint8_t *b,size_t n) {
    while(n>=2) { sum+=be16(b); sum=(sum&0xffff)+(sum>>16); b+=2; n-=2; }
    if(n) sum+=(uint32_t)b[0]<<8;
    return sum;
}
static uint16_t finish_sum(uint32_t sum) {
    while(sum>>16) sum=(sum&0xffff)+(sum>>16);
    return (uint16_t)~sum;
}
uint16_t internet_checksum(const uint8_t *b,size_t n) { return finish_sum(sum_bytes(0,b,n)); }
static const char *transport_checksum(const Ip *ip,const uint8_t *b,size_t n,size_t length) {
    if(n<length) return "partial";
    uint32_t sum=sum_bytes(0,ip->src,4);
    sum=sum_bytes(sum,ip->dst,4)+ip->proto+(uint32_t)length;
    return finish_sum(sum_bytes(sum,b,length))==0 ? "ok" : "bad";
}
void ip_format(const uint8_t b[4],char out[16]) { snprintf(out,16,"%u.%u.%u.%u",(unsigned)b[0],(unsigned)b[1],(unsigned)b[2],(unsigned)b[3]); }
void mac_format(const uint8_t b[6],char out[18]) { snprintf(out,18,"%02x:%02x:%02x:%02x:%02x:%02x",(unsigned)b[0],(unsigned)b[1],(unsigned)b[2],(unsigned)b[3],(unsigned)b[4],(unsigned)b[5]); }
void flags_format(uint8_t flags,char out[9]) {
    const uint8_t masks[]={1,2,4,8,32,64,128,16}; const char letters[]="FSRPUEW.";
    size_t k=0; for(size_t i=0;i<8;i++) if(flags&masks[i]) out[k++]=letters[i];
    if(!k) { strcpy(out,"none"); return; } out[k]=0;
}
void flows_free(Flows *f) { free(f->items); *f=(Flows){0}; }
static bool endpoint(const uint8_t *a,uint16_t ap,const uint8_t *b,uint16_t bp) { return ap==bp && memcmp(a,b,4)==0; }
bool flows_add(Flows *f,const Flow *p) {
    for(size_t i=0;i<f->count;i++) {
        Flow *q=&f->items[i];
        if(q->proto==p->proto && ((endpoint(q->src,q->sport,p->src,p->sport)&&endpoint(q->dst,q->dport,p->dst,p->dport)) || (endpoint(q->src,q->sport,p->dst,p->dport)&&endpoint(q->dst,q->dport,p->src,p->sport)))) {
            q->packets+=p->packets; q->bytes+=p->bytes; return true;
        }
    }
    if(f->count==f->capacity) {
        if(f->capacity>SIZE_MAX/2/sizeof(Flow)) return false;
        size_t cap=f->capacity?f->capacity*2:8;
        Flow *items=realloc(f->items,cap*sizeof *items);
        if(!items) return false; // GCOVR_EXCL_LINE
        f->items=items; f->capacity=cap;
    }
    f->items[f->count++]=*p; return true;
}
/* A NULL output suppresses frame lines but not flow accounting. */
#define PRINT(...) do { if(out) fprintf(out,__VA_ARGS__); } while(0)
#define MALFORMED(name) do { PRINT("malformed " name "\n"); return true; } while(0)
bool decode_frame(const Record *r,FILE *out,Flows *flows) {
    const uint8_t *b=r->data; size_t n=r->captured; Ethernet eth;
    if(!ethernet_parse(b,n,&eth)) MALFORMED("Ethernet");
    b+=14; n-=14;
    char src[16],dst[16],mac[18];
    if(eth.type==0x0806) {
        Arp a; if(!arp_parse(b,n,&a)) MALFORMED("ARP");
        ip_format(a.src,src); ip_format(a.dst,dst); mac_format(a.mac,mac);
        if(a.op==1) PRINT("ARP request who-has %s tell %s\n",dst,src);
        else if(a.op==2) PRINT("ARP reply %s is-at %s\n",src,mac);
        else PRINT("ARP op=%u\n",(unsigned)a.op);
        return true;
    }
    if(eth.type!=0x0800) { PRINT("Ethernet type=0x%04x\n",(unsigned)eth.type); return true; }
    Ip ip; if(!ip_parse(b,n,r->captured<r->original,&ip)) MALFORMED("IPv4");
    ip_format(ip.src,src); ip_format(ip.dst,dst);
    const char *reason=NULL;
    if(internet_checksum(b,ip.header)!=0) reason=" bad-header-cksum";
    else if(ip.frag&0x3fff) reason=" fragment";
    else if(ip.proto!=6 && ip.proto!=17) reason="";
    if(reason) { PRINT("IPv4 %s > %s proto=%u%s\n",src,dst,(unsigned)ip.proto,reason); return true; }
    if(n>ip.total) n=ip.total;
    b+=ip.header; n-=ip.header; size_t payload=ip.total-ip.header;
    Flow f={.proto=ip.proto,.packets=1,.bytes=r->original}; memcpy(f.src,ip.src,4); memcpy(f.dst,ip.dst,4);
    if(ip.proto==6) {
        Tcp t; if(!tcp_parse(b,n,&t)) MALFORMED("TCP");
        char flags[9]; flags_format(t.flags,flags); f.sport=t.src; f.dport=t.dst;
        PRINT("TCP %s:%u > %s:%u [%s] seq=%" PRIu32 " ack=%" PRIu32 " win=%u len=%zu cksum=%s\n",src,(unsigned)t.src,dst,(unsigned)t.dst,flags,t.seq,t.ack,(unsigned)t.window,payload-t.header,transport_checksum(&ip,b,n,payload));
    } else {
        Udp u; if(!udp_parse(b,n,payload,&u)) MALFORMED("UDP");
        f.sport=u.src; f.dport=u.dst;
        PRINT("UDP %s:%u > %s:%u len=%u cksum=%s\n",src,(unsigned)u.src,dst,(unsigned)u.dst,(unsigned)(u.length-8),u.checksum==0?"none":transport_checksum(&ip,b,n,u.length));
    }
    return flows_add(flows,&f);
}
int capture_report(const uint8_t *data,size_t n,bool summary,FILE *out,FILE *err) {
    Pcap p; Record r; Flows flows={0}; const char *error=pcap_open(&p,data,n);
    size_t frame=1; int status=0; int64_t first=0;
    if(error) { fprintf(err,"%s\n",error); return 2; }
    while((status=pcap_next(&p,&r,&error))>0) {
        int64_t stamp=(int64_t)r.sec*1000000+r.usec;
        if(frame==1) first=stamp;
        if(!summary) fprintf(out,"%zu %.6f ",frame,(double)(stamp-first)/1000000.0);
        if(!decode_frame(&r,summary?NULL:out,&flows)) { error="cannot allocate flow table"; status=-1; break; }
        frame++;
    }
    if(status<0) { fprintf(err,"frame %zu: %s\n",frame,error); flows_free(&flows); return 2; }
    if(!summary) fputc('\n',out);
    for(size_t i=0;i<flows.count;i++) {
        Flow *f=&flows.items[i]; char src[16],dst[16]; ip_format(f->src,src); ip_format(f->dst,dst);
        fprintf(out,"%s %s:%u <> %s:%u packets=%" PRIu64 " bytes=%" PRIu64 "\n",f->proto==6?"TCP":"UDP",src,(unsigned)f->sport,dst,(unsigned)f->dport,f->packets,f->bytes);
    }
    flows_free(&flows); return 0;
}

```

### lab.h

```c

#ifndef LAB_H
#define LAB_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
typedef struct { const uint8_t *data; size_t size, pos; bool little; } Pcap;
typedef struct { const uint8_t *data; uint32_t sec,usec,captured,original; } Record;
typedef struct { uint16_t type; } Ethernet;
typedef struct { uint16_t op; const uint8_t *mac,*src,*dst; } Arp;
typedef struct { size_t header,total; uint8_t proto; uint16_t frag; const uint8_t *src,*dst; } Ip;
typedef struct { uint16_t src,dst,window; uint32_t seq,ack; size_t header; uint8_t flags; } Tcp;
typedef struct { uint16_t src,dst,length,checksum; } Udp;
const char *pcap_open(Pcap *p,const uint8_t *data,size_t n);
int pcap_next(Pcap *p,Record *r,const char **error);
bool ethernet_parse(const uint8_t *b,size_t n,Ethernet *h);
bool arp_parse(const uint8_t *b,size_t n,Arp *h);
bool ip_parse(const uint8_t *b,size_t n,bool clipped,Ip *h);
bool tcp_parse(const uint8_t *b,size_t n,Tcp *h);
bool udp_parse(const uint8_t *b,size_t n,size_t payload,Udp *h);
uint16_t internet_checksum(const uint8_t *b,size_t n);
void ip_format(const uint8_t b[4],char out[16]);
void mac_format(const uint8_t b[6],char out[18]);
void flags_format(uint8_t flags,char out[9]);
typedef struct { uint8_t proto,src[4],dst[4]; uint16_t sport,dport; uint64_t packets,bytes; } Flow;
typedef struct { Flow *items; size_t count,capacity; } Flows;
void flows_free(Flows *f);
bool flows_add(Flows *f,const Flow *packet);
bool decode_frame(const Record *r,FILE *out,Flows *flows);
int capture_report(const uint8_t *data,size_t n,bool summary,FILE *out,FILE *err);
#endif

```

### main.c

```c

#include "lab.h"
#include <stdlib.h>
#include <unistd.h>
#ifdef TEST
#define main main_exclude
#endif
static void usage(FILE *out) {
    fputs("Usage: myapp [-s] <capture>\n\n  -s         print only the flow summary\n  <capture>  a pcap file of Ethernet frames\n",out);
}
int main(int argc,char **argv) {
    if(argc==1) { usage(stdout); return 0; }
    bool summary=false; int opt;
    while((opt=getopt(argc,argv,"s"))!=-1) {
        if(opt=='s') summary=true;
        else { usage(stderr); return 1; }
    }
    if(argc-optind!=1) { usage(stderr); return 1; }
    FILE *file=fopen(argv[optind],"rb");
    if(!file) { perror(argv[optind]); return 2; }
    if(fseek(file,0,SEEK_END)!=0) { perror("seek"); fclose(file); return 2; }
    long length=ftell(file);
    if(length<0 || (uintmax_t)length>SIZE_MAX || fseek(file,0,SEEK_SET)!=0) { fputs("cannot determine capture size\n",stderr); fclose(file); return 2; }
    size_t n=(size_t)length; uint8_t *data=malloc(n?n:1);
    if(!data) { fclose(file); fputs("out of memory\n",stderr); return 2; }
    if(fread(data,1,n,file)!=n) { fputs("cannot read capture\n",stderr); free(data); fclose(file); return 2; }
    fclose(file); int result=capture_report(data,n,summary,stdout,stderr); free(data); return result;
}

```

## Tests Files
### lab-test.c

```c

#include "harness/unity.h"
#include "../src/lab.h"
#include <string.h>
void setUp(void) {} void tearDown(void) {}
static void put16(uint8_t *b,unsigned x) { b[0]=(uint8_t)(x>>8); b[1]=(uint8_t)x; }
static void put32(uint8_t *b,uint32_t x,bool le) { for(unsigned i=0;i<4;i++) b[le?i:3-i]=(uint8_t)(x>>(8*i)); }
static void header(uint8_t *b,bool le) { memset(b,0,24); put32(b,0xa1b2c3d4,le); b[le?4:5]=2; put32(b+20,1,le); }
static void test_pcap(void) {
    uint8_t b[64]={0}; Pcap p; Record r; const char *e;
    for(int le=0;le<2;le++) { header(b,le!=0); TEST_ASSERT_NULL(pcap_open(&p,b,24)); TEST_ASSERT_EQUAL_INT(0,pcap_next(&p,&r,&e)); TEST_ASSERT_NULL(pcap_open(&p,b,25)); TEST_ASSERT_EQUAL_INT(-1,pcap_next(&p,&r,&e)); put32(b+32,5,le!=0); put32(b+36,4,le!=0); TEST_ASSERT_NULL(pcap_open(&p,b,44)); TEST_ASSERT_EQUAL_INT(-1,pcap_next(&p,&r,&e)); put32(b+36,5,le!=0); TEST_ASSERT_EQUAL_INT(-1,pcap_next(&p,&r,&e)); TEST_ASSERT_NULL(pcap_open(&p,b,45)); TEST_ASSERT_EQUAL_INT(1,pcap_next(&p,&r,&e)); TEST_ASSERT_EQUAL_UINT(5,r.captured); }
    TEST_ASSERT_NOT_NULL(pcap_open(&p,b,7)); b[0]=0; TEST_ASSERT_NOT_NULL(pcap_open(&p,b,24)); header(b,false); b[5]=3; TEST_ASSERT_NOT_NULL(pcap_open(&p,b,24)); header(b,false); b[23]=2; TEST_ASSERT_NOT_NULL(pcap_open(&p,b,24)); put32(b,0x0a0d0d0a,false); TEST_ASSERT_NOT_NULL(pcap_open(&p,b,24));
}
static void test_parsers(void) {
    uint8_t b[64]={0}; Ethernet e; Arp a; Ip ip; Tcp t; Udp u;
    TEST_ASSERT_FALSE(ethernet_parse(b,13,&e)); TEST_ASSERT_TRUE(ethernet_parse(b,14,&e));
    TEST_ASSERT_FALSE(arp_parse(b,27,&a)); TEST_ASSERT_FALSE(arp_parse(b,28,&a)); b[1]=1; TEST_ASSERT_FALSE(arp_parse(b,28,&a)); b[2]=8; TEST_ASSERT_FALSE(arp_parse(b,28,&a)); b[4]=6; TEST_ASSERT_FALSE(arp_parse(b,28,&a)); b[5]=4; TEST_ASSERT_TRUE(arp_parse(b,28,&a));
    memset(b,0,sizeof b); TEST_ASSERT_FALSE(ip_parse(b,19,false,&ip)); TEST_ASSERT_FALSE(ip_parse(b,20,false,&ip)); b[0]=0x44; TEST_ASSERT_FALSE(ip_parse(b,20,false,&ip)); b[0]=0x46; TEST_ASSERT_FALSE(ip_parse(b,20,false,&ip)); TEST_ASSERT_FALSE(ip_parse(b,24,false,&ip)); b[3]=40; TEST_ASSERT_FALSE(ip_parse(b,24,false,&ip)); TEST_ASSERT_TRUE(ip_parse(b,24,true,&ip)); TEST_ASSERT_TRUE(ip_parse(b,40,false,&ip));
    memset(b,0,sizeof b); TEST_ASSERT_FALSE(tcp_parse(b,19,&t)); TEST_ASSERT_FALSE(tcp_parse(b,20,&t)); b[12]=0x60; TEST_ASSERT_FALSE(tcp_parse(b,20,&t)); TEST_ASSERT_TRUE(tcp_parse(b,24,&t));
    TEST_ASSERT_FALSE(udp_parse(b,7,8,&u)); TEST_ASSERT_FALSE(udp_parse(b,8,8,&u)); b[5]=9; TEST_ASSERT_FALSE(udp_parse(b,8,8,&u)); TEST_ASSERT_TRUE(udp_parse(b,8,9,&u));
}
static void test_format(void) { uint8_t b[]={255,255,255,255,255,255,1}; char s[18]; ip_format(b,s); TEST_ASSERT_EQUAL_STRING("255.255.255.255",s); mac_format(b,s); TEST_ASSERT_EQUAL_STRING("ff:ff:ff:ff:ff:ff",s); flags_format(255,s); TEST_ASSERT_EQUAL_STRING("FSRPUEW.",s); flags_format(0,s); TEST_ASSERT_EQUAL_STRING("none",s); TEST_ASSERT_EQUAL_HEX16(0xfeff,internet_checksum(b,7)); TEST_ASSERT_EQUAL_HEX16(0,internet_checksum(b,6)); }
static void test_flows(void) { Flows f={0}; Flow p={.proto=6,.src={1},.dst={2},.sport=1,.dport=2,.packets=1,.bytes=60}; TEST_ASSERT_TRUE(flows_add(&f,&p)); TEST_ASSERT_TRUE(flows_add(&f,&p)); p.src[0]=2;p.dst[0]=1;p.sport=2;p.dport=1; TEST_ASSERT_TRUE(flows_add(&f,&p)); TEST_ASSERT_EQUAL_UINT(3,f.items[0].packets); for(unsigned i=0;i<10;i++){p.sport=(uint16_t)(10+i); TEST_ASSERT_TRUE(flows_add(&f,&p));} TEST_ASSERT_EQUAL_UINT(11,f.count); flows_free(&f); TEST_ASSERT_NULL(f.items); }
static void fix_ip(uint8_t *b) { b[10]=b[11]=0; put16(b+10,internet_checksum(b,(size_t)(b[0]&15)*4)); }
static void test_decode(void) {
    uint8_t b[100]={0}; Record r={.data=b,.captured=13,.original=13}; Flows f={0}; FILE *out=tmpfile(); TEST_ASSERT_NOT_NULL(out);
    TEST_ASSERT_TRUE(decode_frame(&r,out,&f)); r.captured=r.original=60; TEST_ASSERT_TRUE(decode_frame(&r,out,&f)); put16(b+12,0x806); TEST_ASSERT_TRUE(decode_frame(&r,out,&f)); uint8_t *ip=b+14; ip[1]=1;ip[2]=8;ip[4]=6;ip[5]=4; for(int i=0;i<3;i++){ip[7]=(uint8_t)i;TEST_ASSERT_TRUE(decode_frame(&r,out,&f));}
    memset(ip,0,86); put16(b+12,0x800); TEST_ASSERT_TRUE(decode_frame(&r,out,&f)); ip[0]=0x45;ip[3]=40;ip[9]=6; TEST_ASSERT_TRUE(decode_frame(&r,out,&f)); ip[6]=0x20;fix_ip(ip);TEST_ASSERT_TRUE(decode_frame(&r,out,&f)); ip[6]=0;ip[9]=1;fix_ip(ip);TEST_ASSERT_TRUE(decode_frame(&r,out,&f)); ip[9]=6;fix_ip(ip);TEST_ASSERT_TRUE(decode_frame(&r,out,&f)); ip[32]=0x50;TEST_ASSERT_TRUE(decode_frame(&r,out,&f)); ip[3]=45;fix_ip(ip);r.captured=54; r.original=59; TEST_ASSERT_TRUE(decode_frame(&r,out,&f));
    r.captured=r.original=60; ip[9]=17;ip[3]=28;fix_ip(ip);TEST_ASSERT_TRUE(decode_frame(&r,out,&f)); ip[25]=8;TEST_ASSERT_TRUE(decode_frame(&r,out,&f)); ip[27]=1;TEST_ASSERT_TRUE(decode_frame(&r,out,&f)); ip[26]=0xff;ip[27]=0xde;TEST_ASSERT_TRUE(decode_frame(&r,out,&f)); TEST_ASSERT_TRUE(decode_frame(&r,NULL,&f)); flows_free(&f); fclose(out);
}
static void test_report(void) { uint8_t b[128]={0}; header(b,true); FILE *out=tmpfile(),*err=tmpfile(); TEST_ASSERT_EQUAL_INT(2,capture_report(b,7,false,out,err)); TEST_ASSERT_EQUAL_INT(2,capture_report(b,25,false,out,err)); put32(b+32,42,true);put32(b+36,42,true);put16(b+52,0x800);uint8_t *ip=b+54;ip[0]=0x45;ip[3]=28;ip[9]=17;ip[25]=8;fix_ip(ip); TEST_ASSERT_EQUAL_INT(0,capture_report(b,82,false,out,err)); TEST_ASSERT_EQUAL_INT(0,capture_report(b,82,true,out,err)); fclose(out);fclose(err); }
static void test_summary_paths(void) {
    uint8_t b[100]={0}; Record r={.data=b,.captured=13,.original=13}; Flows f={0};
    TEST_ASSERT_TRUE(decode_frame(&r,NULL,&f));
    r.captured=r.original=60; TEST_ASSERT_TRUE(decode_frame(&r,NULL,&f));
    put16(b+12,0x806); TEST_ASSERT_TRUE(decode_frame(&r,NULL,&f));
    uint8_t *ip=b+14; ip[1]=1; ip[2]=8; ip[4]=6; ip[5]=4;
    for(int i=1;i<=3;i++){ip[7]=(uint8_t)i; TEST_ASSERT_TRUE(decode_frame(&r,NULL,&f));}
    memset(ip,0,86); put16(b+12,0x800); TEST_ASSERT_TRUE(decode_frame(&r,NULL,&f));
    ip[0]=0x45; ip[3]=40; ip[9]=6; TEST_ASSERT_TRUE(decode_frame(&r,NULL,&f));
    fix_ip(ip); TEST_ASSERT_TRUE(decode_frame(&r,NULL,&f));
    ip[32]=0x50; TEST_ASSERT_TRUE(decode_frame(&r,NULL,&f));
    TEST_ASSERT_EQUAL_UINT(1,f.count); TEST_ASSERT_EQUAL_UINT(6,f.items[0].proto);
    ip[9]=17; ip[3]=28; fix_ip(ip); TEST_ASSERT_TRUE(decode_frame(&r,NULL,&f));
    TEST_ASSERT_EQUAL_UINT(1,f.count); flows_free(&f);
}
static void test_flow_distinctions(void) {
    Flows f={0}; Flow p={.proto=6,.src={1},.dst={2},.sport=10,.dport=20,.packets=1,.bytes=60};
    TEST_ASSERT_TRUE(flows_add(&f,&p)); p.dst[0]=3;
    TEST_ASSERT_TRUE(flows_add(&f,&p)); TEST_ASSERT_EQUAL_UINT(2,f.count);
    p.src[0]=4; TEST_ASSERT_TRUE(flows_add(&f,&p)); TEST_ASSERT_EQUAL_UINT(3,f.count);
    flows_free(&f);
}
static void test_short_and_multiframe(void) {
    uint8_t b[164]={0}; Pcap p; TEST_ASSERT_EQUAL_STRING("truncated pcap file header",pcap_open(&p,b,3));
    header(b,true); size_t pos=24;
    for(unsigned i=0;i<2;i++) {
        put32(b+pos,10+i,true); put32(b+pos+8,54,true); put32(b+pos+12,54,true);
        uint8_t *eth=b+pos+16; put16(eth+12,0x800); uint8_t *ip=eth+14;
        ip[0]=0x45; ip[3]=40; ip[9]=6; ip[12]=1; ip[16]=2; ip[32]=0x50; fix_ip(ip); pos+=70;
    }
    FILE *out=tmpfile(),*err=tmpfile(); TEST_ASSERT_NOT_NULL(out); TEST_ASSERT_NOT_NULL(err);
    TEST_ASSERT_EQUAL_INT(0,capture_report(b,pos,false,out,err)); rewind(out);
    char text[1024]={0}; fread(text,1,sizeof text-1,out);
    TEST_ASSERT_NOT_NULL(strstr(text,"2 1.000000 TCP")); TEST_ASSERT_NOT_NULL(strstr(text,"packets=2 bytes=108"));
    fclose(out); fclose(err);
}
int main(void) { UNITY_BEGIN(); RUN_TEST(test_pcap); RUN_TEST(test_parsers); RUN_TEST(test_format); RUN_TEST(test_flows); RUN_TEST(test_decode); RUN_TEST(test_report); RUN_TEST(test_summary_paths); RUN_TEST(test_flow_distinctions); RUN_TEST(test_short_and_multiframe); return UNITY_END(); }
```

## Scripts Files
Report generated on 12/12/2026 at 07:03:16


---

## End of Report

SHA-256 Hash of the report: d79aee0a792c21842ba6c70e6de681f116ffc35d9ffba798553883fb179be57b

Do not edit the generated report. Any changes will be reported as academic dishonesty

---
## GitHub Info
- GitHub repo name: samjwilcox/cs425-p4
- The repository visibility is public.
- The workflow was triggered by samjwilcox
