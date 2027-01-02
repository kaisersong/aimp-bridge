// TCP listener and bounded set of accepted, nonblocking client sockets.
// C never parses the HTTP request. All routing and admission are in Blood.
#ifndef _WIN32
#include <arpa/inet.h>
#include <netinet/in.h>
#endif
#define CLIENT_MAX 32
static curl_socket_t listener=CURL_SOCKET_BAD;
static struct {int used;curl_socket_t fd;} peers[CLIENT_MAX];
static void close_fd(curl_socket_t s) {
#ifdef _WIN32
    closesocket(s);
#else
    close(s);
#endif
}
static int would_block(void) {
#ifdef _WIN32
    int e=WSAGetLastError();
    return e==WSAEWOULDBLOCK||e==WSAEINTR;
#else
    return errno==EWOULDBLOCK||errno==EAGAIN||errno==EINTR;
#endif
}
static int nonblock(curl_socket_t s) {
#ifdef _WIN32
    unsigned long mode=1;
    SetHandleInformation((HANDLE)s,HANDLE_FLAG_INHERIT,0);
    return ioctlsocket(s,FIONBIO,&mode)==0;
#else
#ifdef SO_NOSIGPIPE
    int yes=1;
    if(setsockopt(s,SOL_SOCKET,SO_NOSIGPIPE,&yes,sizeof(yes)))return 0;
#endif
    return fcntl(s,F_SETFD,FD_CLOEXEC)==0 && fcntl(s,F_SETFL,fcntl(s,F_GETFL,0)|O_NONBLOCK)==0;
#endif
}
void ab_hangup(uint32_t id) {
    if(id>0&&id<=CLIENT_MAX&&peers[id-1].used) {
        close_fd(peers[id-1].fd);peers[id-1].used=0;
    }
}
void ab_unbind(void) {
    for(int i=1;i<=CLIENT_MAX;++i)ab_hangup(i);
    if(listener!=CURL_SOCKET_BAD)close_fd(listener);
    listener=CURL_SOCKET_BAD;
}
int32_t ab_listen(uint32_t addr,uint32_t port) {
    if(port>65535||!curl_ready())return -1;
    ab_unbind();
    struct sockaddr_in ep={0};
    ep.sin_family=AF_INET;
    ep.sin_addr.s_addr=htonl(addr);
    ep.sin_port=htons((unsigned short)port);
    listener=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);
    if(listener==CURL_SOCKET_BAD)return -1;
#ifdef _WIN32
    int yes=1;
    if(setsockopt(listener,SOL_SOCKET,SO_EXCLUSIVEADDRUSE,(const char*)&yes,sizeof(yes)))goto fail;
    int len=sizeof(ep);
#else
    socklen_t len=sizeof(ep);
#endif
    if(!nonblock(listener)||bind(listener,(struct sockaddr*)&ep,sizeof(ep))||listen(listener,16)||
       getsockname(listener,(struct sockaddr*)&ep,&len))goto fail;
    return ntohs(ep.sin_port);
fail:
    ab_unbind();
    return -1;
}
int32_t ab_accept(uint32_t ms) {
    if(listener==CURL_SOCKET_BAD)return -1;
    if(ms&&socket_wait(listener,0,ms)<=0)return 0;
    curl_socket_t s=accept(listener,NULL,NULL);
    if(s==CURL_SOCKET_BAD)return would_block()?0:-1;
    if(nonblock(s))for(int i=0;i<CLIENT_MAX;i++)if(!peers[i].used) {
        peers[i].fd=s;peers[i].used=1;
        return i+1;
    }
    close_fd(s);return 0;
}
uint32_t ab_connected(uint32_t id) {
    if(!id||id>CLIENT_MAX||!peers[id-1].used)return 0;
    char ch;
    int n=(int)recv(peers[id-1].fd,&ch,1,MSG_PEEK);
    return n>0||(n<0&&would_block());
}
int64_t ab_socket_read(uint32_t id,uint32_t ms) {
    if(!id||id>CLIENT_MAX||!peers[id-1].used)return -1;
    curl_socket_t s=peers[id-1].fd;
    if(ms&&socket_wait(s,0,ms)<=0)return 0;
    clear_value();
    if(!reserve(65536))return -1;
    int n=(int)recv(s,(char*)value.p,65536,0);
    if(n<0&&would_block())return 0;
    if(n<=0)return -1;
    value.n=(size_t)n;
    return n;
}
int32_t ab_socket_write(uint32_t id,Slice data,size_t n,uint32_t ms) {
    if(!id||id>CLIENT_MAX||!peers[id-1].used||n>INT_MAX)return -1;
    curl_socket_t s=peers[id-1].fd;
    size_t pos=0;
    while(pos<n) {
        int k=(int)send(s,(const char*)data+pos,(int)(n-pos),
#ifdef MSG_NOSIGNAL
            MSG_NOSIGNAL
#else
            0
#endif
        );
        if(k<0&&would_block()) {
            if(!ms||socket_wait(s,1,ms)<=0)return -1;
            continue;
        }
        if(k<=0)return -1;
        pos+=(size_t)k;
    }
    return 1;
}
