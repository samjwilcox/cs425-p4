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