/* Offline adapter only. Validation and table implementation are unmodified RTRlib. */
#include "rtrlib/pfx/pfx.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/resource.h>
#include <inttypes.h>
static void fail(const char *s){fprintf(stderr,"%s\n",s);exit(2);}
static double now(void){struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t))fail("clock");return t.tv_sec+t.tv_nsec/1e9;}
static FILE *openfile(const char *p,const char *m){FILE *f=fopen(p,m);if(!f)fail(p);return f;}
static struct rtr_pfx_record *readrows(const char *path,size_t *n,int query){
 FILE *f=openfile(path,"r");size_t cap=4096;*n=0;struct rtr_pfx_record *a=malloc(cap*sizeof(*a));if(!a)fail("malloc");
 char line[256],ip[128],extra;unsigned d,m;uint64_t asn;
 while(fgets(line,sizeof(line),f)){
  int k=query?sscanf(line,"%127s %u %" SCNu64 " %c",ip,&d,&asn,&extra):sscanf(line,"%" SCNu64 " %127s %u %u %c",&asn,ip,&d,&m,&extra);
  if(k!=(query?3:4))fail("invalid input row");if(query)m=d;
  if(*n==cap){cap*=2;void *tmp=realloc(a,cap*sizeof(*a));if(!tmp)fail("realloc");a=tmp;}
  struct rtr_pfx_record *r=&a[(*n)++];memset(r,0,sizeof(*r));
  if(rtr_ip_str_to_addr(ip,&r->prefix))fail("invalid IP");
  unsigned w=r->prefix.ver==RTR_IPV4?32:128;
  if(asn>UINT32_MAX || d>m || m>w)fail("invalid ASN/length");
  r->asn=(uint32_t)asn;r->min_len=d;r->max_len=m;
 }
 if(ferror(f))fail("read error");fclose(f);return a;
}
static double build(struct rtr_pfx_table *t,struct rtr_pfx_record *a,size_t n){
 double start=now();rtr_pfx_table_init(t,NULL);
 for(size_t i=0;i<n;i++)if(rtr_pfx_table_add(t,&a[i])!=RTR_PFX_SUCCESS)fail("table add failed or duplicate normalized VRP");
 return 1000*(now()-start);
}
int main(int argc,char **argv){
 if(argc!=6)fail("usage: rtrlib_rov_cli OLD NEW QUERIES STATES_BINARY CHANGES_TSV");
 size_t na,nb,n;struct rtr_pfx_record *a=readrows(argv[1],&na,0),*b=readrows(argv[2],&nb,0),*q=readrows(argv[3],&n,1);
 struct rtr_pfx_table old,new;double ba=build(&old,a,na),bb=build(&new,b,nb);
 unsigned char *states=malloc(n*2+1),*gold=malloc(n*2+1);if(!states||!gold)fail("malloc");
 double times[8];const char label[]="VNI";
 for(int rep=0;rep<8;rep++){
  double start=now();
  for(size_t i=0;i<n;i++){
   enum rtr_pfxv_state s,t;
   if(rtr_pfx_table_validate(&old,q[i].asn,&q[i].prefix,q[i].min_len,&s)||rtr_pfx_table_validate(&new,q[i].asn,&q[i].prefix,q[i].min_len,&t))fail("validation failed");
   states[2*i]=label[s];states[2*i+1]=label[t];
  }
  times[rep]=1000*(now()-start);
  if(rep==0)memcpy(gold,states,n*2);else if(memcmp(gold,states,n*2))fail("nondeterministic results");
 }
 FILE *f=openfile(argv[4],"wb");if(fwrite(states,2,n,f)!=n)fail("write states");fclose(f);
 f=openfile(argv[5],"w");size_t changed=0,counts[256][256]={0};
 for(size_t i=0;i<n;i++)if(states[2*i]!=states[2*i+1]){changed++;counts[states[2*i]][states[2*i+1]]++;fprintf(f,"%zu\t%c%c\n",i,states[2*i],states[2*i+1]);}fclose(f);
 struct rusage ru;getrusage(RUSAGE_SELF,&ru);
 #ifdef __APPLE__
 double rss=ru.ru_maxrss/1048576.0;
 #else
 double rss=ru.ru_maxrss/1024.0;
 #endif
 printf("{\"queries\":%zu,\"old_vrps\":%zu,\"new_vrps\":%zu,\"old_build_ms\":%.9f,\"new_build_ms\":%.9f,\"build_ms\":%.9f,\"peak_rss_mib\":%.3f,\"warmup_ms\":%.9f,\"query_ms\":[",n,na,nb,ba,bb,ba+bb,rss,times[0]);
 for(int i=1;i<8;i++)printf("%s%.9f",i>1?",":"",times[i]);
 printf("],\"changed\":%zu,\"transitions\":{",changed);
 const char *tr[]={"VI","VN","IV","IN","NV","NI"};
 for(int i=0;i<6;i++)printf("%s\"%s\":%zu",i?",":"",tr[i],counts[(unsigned)tr[i][0]][(unsigned)tr[i][1]]);
 puts("}}");rtr_pfx_table_free(&old);rtr_pfx_table_free(&new);free(a);free(b);free(q);free(states);free(gold);return 0;
}
