// Private, numeric TLS sockets. Listener handles and connected channels are
// disjoint; there is no URL parser, DNS lookup, proxy, redirect or reconnect.
// TLS 1.3 presents a leaf to Blood on this very connection before any writes.
#define AB_TLS_COUNT 130
typedef struct {SSL_CTX *ctx; SSL *ssl; curl_socket_t fd;int used;} SecureFd;
static SecureFd secured[AB_TLS_COUNT];

static uint64_t time_ms(void) {
#ifdef _WIN32
    return GetTickCount64();
#else
    struct timespec ts={0};
    clock_gettime(CLOCK_MONOTONIC,&ts);
    return (uint64_t)ts.tv_sec*1000+ts.tv_nsec/1000000;
#endif
}
static int before(curl_socket_t fd,int out,uint64_t end) {
    uint64_t now=time_ms();
    return end>now ? socket_wait(fd,out,(uint32_t)(end-now)):0;
}

void ab_tls_close(uint32_t index) {
    if(index>=AB_TLS_COUNT || !secured[index].used)return;
    SecureFd *f=&secured[index];
    if(f->ssl && SSL_is_init_finished(f->ssl))SSL_shutdown(f->ssl);
    if(f->ssl)SSL_free(f->ssl);
    if(f->ctx)SSL_CTX_free(f->ctx);
    if(f->fd!=CURL_SOCKET_BAD)close_fd(f->fd);
    memset(f,0,sizeof(*f));
    ERR_clear_error();
}

static int tls_step(SecureFd *f,int rc,uint64_t until) {
    int err=SSL_get_error(f->ssl,rc);
    if(err!=SSL_ERROR_WANT_READ && err!=SSL_ERROR_WANT_WRITE)return -1;
    return before(f->fd,err==SSL_ERROR_WANT_WRITE,until);
}

static int handshake(SecureFd *f,SSL_CTX *ctx,int server,uint64_t until) {
    if(!ctx || !(f->ssl=SSL_new(ctx)) || SSL_set_fd(f->ssl,(int)f->fd)!=1)return -1;
    if(server)SSL_set_accept_state(f->ssl);
    else SSL_set_connect_state(f->ssl);
    for(;;) {
        ERR_clear_error();
        int rc=SSL_do_handshake(f->ssl);
        if(rc==1)return 1;
        int wait=tls_step(f,rc,until);
        if(wait<=0)return wait;
    }
}

static int tcp_failure(int err) {
#ifdef _WIN32
    if(err==WSAECONNREFUSED)return -2;
    if(err==WSAENETUNREACH||err==WSAEHOSTUNREACH||err==WSAENETDOWN||err==WSAEADDRNOTAVAIL)return -3;
    if(err==WSAETIMEDOUT)return -4;
#else
    if(err==ECONNREFUSED)return -2;
    if(err==ENETUNREACH||err==EHOSTUNREACH||err==ENETDOWN||err==EADDRNOTAVAIL)return -3;
    if(err==ETIMEDOUT)return -4;
#endif
    return -1;
}

int64_t ab_tls_connect(Slice src,size_t sn,Slice dst,size_t dn,uint32_t port,uint32_t ms) {
    ab_tls_close(0);
    Addr local,remote;
    int a=numeric(&local,src,sn,0),b=numeric(&remote,dst,dn,port);
    if(!a || a!=b || !port || !ms || !curl_ready())return -1;
    uint64_t until=time_ms()+ms;
    SecureFd *f=&secured[0];
    f->used=1;
    int64_t status=-1;
    f->fd=socket(local.ss_family,SOCK_STREAM,IPPROTO_TCP);
    if(f->fd==CURL_SOCKET_BAD || !nonblock(f->fd))goto fail;
    if(bind(f->fd,(struct sockaddr*)&local,a)!=0){status=-3;goto fail;}
    if(connect(f->fd,(struct sockaddr*)&remote,b)!=0) {
#ifdef _WIN32
        int code=WSAGetLastError();
        if(code!=WSAEINPROGRESS && code!=WSAEWOULDBLOCK){status=tcp_failure(code);goto fail;}
        int size=sizeof(code);
#else
        int code=errno;
        if(code!=EINPROGRESS && code!=EWOULDBLOCK){status=tcp_failure(code);goto fail;}
        socklen_t size=sizeof(code);
#endif
        int ready=before(f->fd,1,until);
        if(!ready){status=-4;goto fail;}
        code=0;
        if(ready<0 || getsockopt(f->fd,SOL_SOCKET,SO_ERROR,(char*)&code,&size)!=0)goto fail;
        if(code){status=tcp_failure(code);goto fail;}
    }
    f->ctx=SSL_CTX_new(TLS_client_method());
    status=-6;
    if(!f->ctx || !SSL_CTX_set_min_proto_version(f->ctx,TLS1_3_VERSION))goto fail;
    // Private, often self-signed leaf. Its exact fingerprint and validity
    // interval must match the recipient's signed pairing card in Blood.
    int ok=handshake(f,f->ctx,0,until);
    if(!ok){status=-5;goto fail;}
    if(ok<0)goto fail;
    X509 *cert=SSL_get0_peer_certificate(f->ssl);
    int64_t info=cert?key_info(cert,X509_get0_pubkey(cert)):-1;
    if(info>=0)return info;
fail:
    ab_tls_close(0);return status;
}

int32_t ab_tls_listen(Slice host,size_t hn,uint32_t port,Slice cert,size_t cn,Slice key,size_t kn) {
    if(!curl_ready())return -1;
    uint32_t i=2;
    while(i<AB_TLS_COUNT && secured[i].used)i++;
    if(i==AB_TLS_COUNT)return -1;
    Addr addr;
    int n=numeric(&addr,host,hn,port);
    if(!n || !port)return -1;
    SecureFd *f=&secured[i];
    f->used=1;
    f->fd=socket(addr.ss_family,SOCK_STREAM,IPPROTO_TCP);
    X509 *x=read_cert(cert,cn);
    EVP_PKEY *k=read_pkey(key,kn);
    int status=-1;
    if(!x || !k || X509_check_private_key(x,k)!=1){status=-2;goto done;}
    if(f->fd==CURL_SOCKET_BAD || !nonblock(f->fd))goto done;
    int on=1;
#ifdef _WIN32
    if(setsockopt(f->fd,SOL_SOCKET,SO_EXCLUSIVEADDRUSE,(const char*)&on,sizeof(on)))goto done;
#else
    if(setsockopt(f->fd,SOL_SOCKET,SO_REUSEADDR,&on,sizeof(on)))goto done;
#endif
    if(addr.ss_family==AF_INET6 && setsockopt(f->fd,IPPROTO_IPV6,IPV6_V6ONLY,(const char*)&on,sizeof(on)))goto done;
    f->ctx=SSL_CTX_new(TLS_server_method());
    if(!f->ctx || !SSL_CTX_set_min_proto_version(f->ctx,TLS1_3_VERSION) ||
        SSL_CTX_use_certificate(f->ctx,x)!=1 || SSL_CTX_use_PrivateKey(f->ctx,k)!=1 ||
        SSL_CTX_check_private_key(f->ctx)!=1 || !SSL_CTX_set_num_tickets(f->ctx,0))goto done;
    if(bind(f->fd,(struct sockaddr*)&addr,n) || listen(f->fd,8))goto done;
    status=(int)i;
done:
    X509_free(x);EVP_PKEY_free(k);
    if(status<0)ab_tls_close(i);
    return status;
}

int64_t ab_tls_accept(uint32_t id,uint32_t ms) {
    if(id<2 || id>=AB_TLS_COUNT || !secured[id].used)return -1;
    Addr addr;
#ifdef _WIN32
    int n=sizeof(addr);
#else
    socklen_t n=sizeof(addr);
#endif
    curl_socket_t sock=accept(secured[id].fd,(struct sockaddr*)&addr,&n);
    if(sock==CURL_SOCKET_BAD)return would_block()?0:-1;
    ab_tls_close(1);
    SecureFd *f=&secured[1];
    f->used=1;f->fd=sock;
    char ip[INET6_ADDRSTRLEN];
    if(!nonblock(sock) || !addr_text((struct sockaddr*)&addr,ip) || handshake(f,secured[id].ctx,1,time_ms()+ms)!=1) {
        ab_tls_close(1);return 0;
    }
    return result(ip,strlen(ip));
}

int64_t ab_tls_get(uint32_t id,uint32_t ms) {
    if(id>1 || !secured[id].ssl)return -1;
    SecureFd *f=&secured[id];
    uint64_t until=time_ms()+ms;
    clear_value();
    if(!reserve(65536))return -1;
    for(;;) {
        ERR_clear_error();
        int rc=SSL_read(f->ssl,value.p,65536);
        if(rc>0){value.n=(size_t)rc;return rc;}
        int wait=tls_step(f,rc,until);
        if(wait<=0)return wait;
    }
}

int32_t ab_tls_put(uint32_t id,Slice data,size_t n,uint32_t ms) {
    if(id>1 || !secured[id].ssl || n>INT_MAX)return -1;
    SecureFd *f=&secured[id];
    uint64_t until=time_ms()+ms;
    while(n) {
        ERR_clear_error();
        int rc=SSL_write(f->ssl,data,(int)n);
        if(rc>0){n-=rc;data+=rc;continue;}
        int wait=tls_step(f,rc,until);
        if(wait<=0)return wait;
    }
    return 1;
}
