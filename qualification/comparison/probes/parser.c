/* Derived from GHE 1.0.5 tests/differential-50m.c.
 * Isolated role probe: one deterministic instruction per case. Fingerprint
 * observable parser results in an independent process and address space.
 * No daemon, socket protocol or full application coverage claim. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include "guacamole/parser.h"
#include <openssl/evp.h>
#include <errno.h>
static uint64_t rng=UINT64_C(0x87a5fbca4526e9d1);
static uint32_t next(void){rng^=rng<<13;rng^=rng>>7;rng^=rng<<17;return (uint32_t)(rng>>16);}
static int encode(uint32_t c,char *s){if(c<128){s[0]=c;return 1;}if(c<2048){s[0]=0xc0|(c>>6);s[1]=0x80|(c&63);return 2;}if(c<65536){s[0]=0xe0|(c>>12);s[1]=0x80|((c>>6)&63);s[2]=0x80|(c&63);return 3;}s[0]=0xf0|(c>>18);s[1]=0x80|((c>>12)&63);s[2]=0x80|((c>>6)&63);s[3]=0x80|(c&63);return 4;}
static void reset(guac_parser *p){p->state=GUAC_PARSE_LENGTH;p->__element_length=0;p->__elementc=0;p->argc=0;p->opcode=NULL;p->argv=NULL;}
static int parse(guac_parser *p,char *b,int n,int chunk,int (*append)(guac_parser*,void*,int)){
    reset(p);int off=0,end=0;
    while(off<n && p->state!=GUAC_PARSE_COMPLETE && p->state!=GUAC_PARSE_ERROR){
        if(end<n){end+=chunk;if(end>n)end=n;}
        int used=append(p,b+off,end-off);
        if(used<0||used>end-off)return -2;
        off+=used;if(!used&&end==n)break;
    }
    if(p->state==GUAC_PARSE_COMPLETE)return off==n?1:-2;
    return p->state==GUAC_PARSE_ERROR?0:-1;
}
static int putnum(char *p,unsigned n,int pad){char t[6];int k=0;do{t[k++]='0'+n%10;n/=10;}while(n);while(k<pad)t[k++]='0';int len=k;while(k)*p++=t[--k];*p='.';return len+1;}
static int exact(guac_parser *p, const char *orig,const int *starts,const int *lens,int elems){if(p->argc!=elems-1)return 0;for(int e=0;e<elems;e++){char *s=e?p->argv[e-1]:p->opcode;if(!s||memcmp(s,orig+starts[e],lens[e])||s[lens[e]])return 0;}return 1;}

static int number(const char *s, uint64_t *value) {
    if (!s || !*s) return 0;
    for (const char *p=s; *p; ++p) if (*p<'0'||*p>'9') return 0;
    errno=0;char *end=NULL;unsigned long long n=strtoull(s,&end,10);
    if (errno || *end) return 0;
    *value=n; return 1;
}
static void update(EVP_MD_CTX *ctx,const void *data,size_t n) {
    if (EVP_DigestUpdate(ctx,data,n)!=1) exit(3);
}
int main(int argc,char **argv){
    uint64_t total, shard;
    if(argc!=3||!number(argv[1],&total)||!number(argv[2],&shard)||total==0||total>10000000||shard>=5) return 2;
    rng^=shard*UINT64_C(0x9e3779b97f4a7c15);
    guac_parser *p=calloc(1,sizeof *p); if(!p)return 2;
    EVP_MD_CTX *md=EVP_MD_CTX_new(); if(!md || EVP_DigestInit_ex(md,EVP_sha256(),NULL)!=1) return 3;
    uint64_t cases[5]={0}, valid=0, invalid=0, valid_pass=0, boundary=0, invalid_accept=0, errors=0;
    char in[2048],x[2048]; int starts[128],lens[128];
    for(uint64_t i=0;i<total;i++){
        int type=i%5,n=0,elems=1,want=1,chunk=1+next()%48;cases[type]++;
        if(type==0||type==1||type==4){elems=type==0?1:1+next()%5;if(type==4 && i%1005==4)elems=128;for(int e=0;e<elems;e++){unsigned chars=next()%7;if(elems==128)chars=next()%2;n+=putnum(in+n,chars,(next()%8==0)?5:0);starts[e]=n;for(unsigned j=0;j<chars;j++){uint32_t cp=type==0?1+next()%127:1+next()%0x10ffff;if(cp>=0xd800&&cp<=0xdfff)cp=0x10000+(cp-0xd800);n+=encode(cp,in+n);}lens[e]=n-starts[e];in[n++]=e==elems-1?';':',';}}
        else if(type==2){static const unsigned char bad[][4]={{0},{0x80},{0xc0,0x80},{0xed,0xa0,0x80},{0xf4,0x90,0x80,0x80},{0xe2,0x41,0xac},{0xf5,0x80,0x80,0x80}};static const int len[]={1,1,2,3,4,3,4};unsigned k=next()%7;unsigned prefix=next()%8;n+=putnum(in+n,prefix+1,0);for(unsigned j=0;j<prefix;j++)in[n++]='A'+next()%26;memcpy(in+n,bad[k],len[k]);n+=len[k];in[n++]=';';want=0;}
        else {unsigned length=8193+next()%91807;n+=putnum(in+n,length,0);want=0;}
        if(n<=0||n>(int)sizeof x) return 4;
        memcpy(x,in,n);int r=parse(p,x,n,chunk,guac_parser_append),ok=0;
        if(want){valid++;ok=r==1&&exact(p,in,starts,lens,elems);if(ok)valid_pass++;else if(elems==128)boundary++;else errors++;}
        else{invalid++;if(r==1)invalid_accept++;}
        /* Include parser classification, valid-output oracle and input mutation.
         * Encoding is explicit and role-neutral. Never hash pointer values. */
        unsigned char record[5]={(unsigned char)type,(unsigned char)(r+2),(unsigned char)ok,(unsigned char)(n>>8),(unsigned char)n};
        update(md,record,sizeof record);update(md,x,n);
    }
    unsigned char hash[EVP_MAX_MD_SIZE];unsigned len=0;
    if(EVP_DigestFinal_ex(md,hash,&len)!=1||len!=32)return 3;
    printf("{\"shard\":%" PRIu64 ",\"cases\":%" PRIu64 ",\"valid\":%" PRIu64 ",\"invalid\":%" PRIu64 ",\"valid_pass\":%" PRIu64 ",\"known_boundary_rejections\":%" PRIu64 ",\"invalid_accept\":%" PRIu64 ",\"failures\":%" PRIu64 ",\"sha256\":\"",shard,total,valid,invalid,valid_pass,boundary,invalid_accept,errors);
    for(unsigned i=0;i<len;i++)printf("%02x",hash[i]);
    puts("\"}");
    EVP_MD_CTX_free(md);free(p);return errors?1:0;
}
