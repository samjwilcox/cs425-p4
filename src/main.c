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
