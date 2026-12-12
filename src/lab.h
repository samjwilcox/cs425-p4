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
