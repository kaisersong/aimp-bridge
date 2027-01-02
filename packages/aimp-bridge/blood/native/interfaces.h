// Numeric address, interface and route facts. The caller decides whether a
// given interface, route or Tailscale peer is eligible.
#ifdef _WIN32
#include <iphlpapi.h>
#include <netioapi.h>
#else
#include <ifaddrs.h>
#include <net/if.h>
#endif

typedef struct sockaddr_storage Addr;
static int numeric(Addr *out,Slice raw,size_t n,uint32_t port) {
    if(!n || n>=INET6_ADDRSTRLEN || port>65535 || memchr(raw,0,n))return 0;
    char buf[INET6_ADDRSTRLEN];
    memcpy(buf,raw,n);buf[n]=0;
    memset(out,0,sizeof(*out));
    struct sockaddr_in *v4=(struct sockaddr_in*)out;
    struct sockaddr_in6 *v6=(struct sockaddr_in6*)out;
    if(inet_pton(AF_INET,buf,&v4->sin_addr)==1) {
        v4->sin_family=AF_INET;
        v4->sin_port=htons((uint16_t)port);
#ifdef __APPLE__
        v4->sin_len=sizeof(*v4);
#endif
        return sizeof(*v4);
    }
    if(inet_pton(AF_INET6,buf,&v6->sin6_addr)==1) {
        v6->sin6_family=AF_INET6;
        v6->sin6_port=htons((uint16_t)port);
#ifdef __APPLE__
        v6->sin6_len=sizeof(*v6);
#endif
        return sizeof(*v6);
    }
    return 0;
}
static int addr_text(const struct sockaddr *addr,char *buf) {
    const void *ip=NULL;
    if(addr->sa_family==AF_INET)ip=&((const struct sockaddr_in*)addr)->sin_addr;
    if(addr->sa_family==AF_INET6)ip=&((const struct sockaddr_in6*)addr)->sin6_addr;
    return ip && inet_ntop(addr->sa_family,ip,buf,INET6_ADDRSTRLEN)!=NULL;
}
int64_t ab_ip(Slice data,size_t len) {
    Addr addr;
    char ip[INET6_ADDRSTRLEN];
    if(!curl_ready() || !numeric(&addr,data,len,0) || !addr_text((struct sockaddr*)&addr,ip))return -1;
    return result(ip,strlen(ip));
}

static int add_iface(const char *name,const struct sockaddr *addr,int bits,int hardware) {
    char ip[INET6_ADDRSTRLEN];
    if(!addr_text(addr,ip) || strpbrk(name,"\t\r\n") || bits<0 || bits>128)return 1;
    char line[512];
    int n=snprintf(line,sizeof(line),"%s\t%s\t%d\t%d\n",name,ip,bits,hardware);
    if(n<1 || (size_t)n>=sizeof(line) || value.n>512*1024)return 0;
    if(!reserve(value.n+(size_t)n))return 0;
    memcpy(value.p+value.n,line,(size_t)n);
    value.n+=(size_t)n;
    return 1;
}

int64_t ab_interfaces(void) {
    clear_value();
    if(!curl_ready())return -1;
    int ok=1;
#ifdef _WIN32
    ULONG n=0;
    ULONG flags=GAA_FLAG_SKIP_ANYCAST|GAA_FLAG_SKIP_MULTICAST|GAA_FLAG_SKIP_DNS_SERVER;
    if(GetAdaptersAddresses(AF_UNSPEC,flags,NULL,NULL,&n)!=ERROR_BUFFER_OVERFLOW || n>8*1024*1024)return -1;
    IP_ADAPTER_ADDRESSES *all=malloc(n);
    if(!all || GetAdaptersAddresses(AF_UNSPEC,flags,NULL,all,&n)!=NO_ERROR){free(all);return -1;}
    for(IP_ADAPTER_ADDRESSES *p=all;ok&&p;p=p->Next) {
        if(p->OperStatus!=IfOperStatusUp || p->IfType==IF_TYPE_SOFTWARE_LOOPBACK)continue;
        MIB_IF_ROW2 row={0};
        row.InterfaceLuid=p->Luid;
        int hw=GetIfEntry2(&row)==NO_ERROR && row.InterfaceAndOperStatusFlags.HardwareInterface;
        for(IP_ADAPTER_UNICAST_ADDRESS *a=p->FirstUnicastAddress;ok&&a;a=a->Next) {
            if(a->DadState!=IpDadStatePreferred)continue;
            struct sockaddr *sa_local=a->Address.lpSockaddr;
            char index[24];
            snprintf(index,sizeof(index),"%lu",(unsigned long)(sa_local->sa_family==AF_INET?p->IfIndex:p->Ipv6IfIndex));
            ok=add_iface(index,sa_local,(int)a->OnLinkPrefixLength,hw);
        }
    }
    free(all);
#else
    struct ifaddrs *all=NULL;
    if(getifaddrs(&all)!=0)return -1;
    for(struct ifaddrs *p=all;ok&&p;p=p->ifa_next) {
        if(!p->ifa_addr || !(p->ifa_flags&IFF_UP) || (p->ifa_flags&IFF_LOOPBACK))continue;
        int bits=0;
        if(p->ifa_netmask && p->ifa_addr->sa_family==AF_INET) {
            uint32_t mask=ntohl(((const struct sockaddr_in*)p->ifa_netmask)->sin_addr.s_addr);
            while(mask&0x80000000u){bits++;mask<<=1;}
            if(mask)bits=0;
        }
        ok=add_iface(p->ifa_name,p->ifa_addr,bits,0);
    }
    freeifaddrs(all);
#endif
    return ok?(int64_t)value.n:-1;
}
int64_t ab_best_route(Slice raw,size_t n) {
#ifdef _WIN32
    Addr address;
    if(!numeric(&address,raw,n,0))return -1;
    MIB_IPFORWARD_ROW2 win={0};
    SOCKADDR_INET src={0};
    if(GetBestRoute2(NULL,0,NULL,(const SOCKADDR_INET*)&address,0,&win,&src)!=NO_ERROR)return -1;
    char source[INET6_ADDRSTRLEN],next[INET6_ADDRSTRLEN],line[140];
    if(!addr_text((const struct sockaddr*)&src,source) || !addr_text((const struct sockaddr*)&win.NextHop,next))return -1;
    int len=snprintf(line,sizeof(line),"%lu\t%s\t%s",(unsigned long)win.InterfaceIndex,source,next);
    if(len<=0 || (size_t)len>=sizeof(line))return -1;
    return result(line,(size_t)len);
#else
    (void)raw;(void)n;
    return -1;
#endif
}
