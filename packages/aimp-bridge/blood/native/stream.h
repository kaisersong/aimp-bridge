// Raw, certificate-checked, connect-only stream. Protocol bytes, framing,
// signing, reconnection, and application timeouts all belong to Blood.
#ifndef _WIN32
#include <sys/socket.h>
#include <poll.h>
#endif
static CURL *stream;
static curl_socket_t stream_fd=CURL_SOCKET_BAD;
void ab_disconnect(void) {
    if(stream)curl_easy_cleanup(stream);
    stream=NULL;
    stream_fd=CURL_SOCKET_BAD;
}
int32_t ab_dial(Slice url,size_t n,Slice proxy,size_t pn,uint32_t timeout) {
    ab_disconnect();
    char *u=cstring(url,n),*p=cstring(proxy,pn);
    CURLcode err=CURLE_FAILED_INIT;
    if(!u||!p||!curl_ready()||!(stream=curl_easy_init()))goto done;
#define SET(field,arg) do { if((err=curl_easy_setopt(stream,CURLOPT_##field,arg))!=CURLE_OK)goto done; }while(0)
    SET(URL,u);
    SET(PROXY,p);
    SET(HTTP_VERSION,(long)CURL_HTTP_VERSION_1_1);
    SET(NOSIGNAL,1L);
#if defined(__linux__)
    SET(CAINFO,ca_bundle());
    SET(PROXY_CAINFO,ca_bundle());
#endif
    SET(SSL_VERIFYPEER,1L);
    SET(SSL_VERIFYHOST,2L);
    SET(CONNECTTIMEOUT_MS,(long)timeout);
    SET(TIMEOUT_MS,(long)timeout);
    SET(CONNECT_ONLY,1L);
    SET(TCP_KEEPALIVE,1L);
    SET(HTTPPROXYTUNNEL,1L);
#undef SET
    err=curl_easy_perform(stream);
    if(err==CURLE_OK)err=curl_easy_getinfo(stream,CURLINFO_ACTIVESOCKET,&stream_fd);
done:
    free(u);free(p);
    if(err==CURLE_OK&&stream_fd!=CURL_SOCKET_BAD)return 1;
    ab_disconnect();
    return 0;
}
static int socket_wait(curl_socket_t s,int write_ready,uint32_t timeout) {
#ifdef _WIN32
    WSAPOLLFD p={s,(short)(write_ready?POLLWRNORM:POLLRDNORM),0};
    return WSAPoll(&p,1,(int)timeout);
#else
    struct pollfd p={s,(short)(write_ready?POLLOUT:POLLIN),0};
    int rc;
    do {rc=poll(&p,1,(int)timeout);}while(rc<0&&errno==EINTR);
    return rc;
#endif
}
int64_t ab_recv(uint32_t timeout) {
    if(!stream)return -1;
    clear_value();
    if(!reserve(32768))return -1;
    CURLcode err=curl_easy_recv(stream,value.p,32768,&value.n);
    if(err==CURLE_AGAIN&&timeout) {
        int ready=socket_wait(stream_fd,0,timeout);
        if(ready<=0)return ready;
        err=curl_easy_recv(stream,value.p,32768,&value.n);
    }
    if(err==CURLE_AGAIN)return 0;
    return err==CURLE_OK&&value.n?(int64_t)value.n:-1;
}
int32_t ab_send(Slice data,size_t n,uint32_t timeout) {
    if(!stream)return -1;
    size_t sent=0;
    while(sent<n){
        size_t k=0;
        CURLcode err=curl_easy_send(stream,data+sent,n-sent,&k);
        if(err==CURLE_AGAIN) {
            if(socket_wait(stream_fd,1,timeout)<=0)return -1;
            continue;
        }
        if(err!=CURLE_OK||!k)return -1;
        sent+=k;
    }
    return 1;
}
