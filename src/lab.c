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
