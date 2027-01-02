// The application supplies the exact signed method, URL, headers and bytes.
// curl never follows redirects or retries submissions. A non-HTTP failure
// leaves the application responsible for classifying an uncertain outcome.
static size_t ceiling;
static char reply_headers[65536];
static size_t header_len;
static size_t collect(void *data,size_t width,size_t count,void *unused) {
    (void)unused;
    if (!width || count>SIZE_MAX/width) return 0;
    size_t n=width*count;
    if (n>ceiling-value.n) return 0;
    size_t want=value.n+n;
    if (want>value.capacity && !reserve(want>ceiling/2 ? ceiling : want*2)) return 0;
    if(n)memcpy(value.p+value.n,data,n);
    value.n+=n;
    return n;
}
static size_t headers_in(void *data,size_t width,size_t count,void *unused) {
    (void)unused;
    if (!width || count>SIZE_MAX/width) return 0;
    size_t n=width*count;
    if(n>=5 && !memcmp(data,"HTTP/",5))header_len=0;
    if (n>sizeof(reply_headers)-header_len) return 0;
    memcpy(reply_headers+header_len,data,n);
    header_len+=n;
    return n;
}
static int curl_ready(void) {
    static int initialized;
    if(!initialized) {
#if defined(__linux__)
        signal(SIGPIPE,SIG_IGN);
#endif
        initialized=curl_global_init(CURL_GLOBAL_DEFAULT)==CURLE_OK;
    }
    return initialized;
}
#if defined(__linux__)
// Use a distribution-owned root store. Never disable TLS verification, even
// on a minimal container with no ca-certificates installed.
static const char *ca_bundle(void) {
    const char *paths[]={"/etc/ssl/certs/ca-certificates.crt","/etc/pki/tls/certs/ca-bundle.crt",
                        "/etc/ssl/ca-bundle.pem","/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
                        "/etc/ssl/cert.pem",NULL};
    for(int i=0;paths[i];i++) if(!access(paths[i],R_OK)) return paths[i];
    return paths[0];
}
#endif
int64_t ab_lookup(Slice name,size_t length) {
    char *host=cstring(name,length);
    if(!host||!curl_ready()){free(host);return -1;}
    struct addrinfo hints={0},*list=NULL;
    hints.ai_family=AF_INET;hints.ai_socktype=SOCK_STREAM;
    int err=getaddrinfo(host,NULL,&hints,&list);free(host);
    if(err||!list)return -1;
    char ip[INET_ADDRSTRLEN];
    const char *p=inet_ntop(AF_INET,&((struct sockaddr_in*)list->ai_addr)->sin_addr,ip,sizeof(ip));
    freeaddrinfo(list);
    return p?result(ip,strlen(ip)):-1;
}
int64_t ab_headers(void) { return result(reply_headers,header_len); }
int64_t ab_length(void) { return (int64_t)value.n; }
int32_t ab_http(Slice url,size_t un,Slice method,size_t mn,Slice headers,size_t hn,
                Slice payload,size_t length,Slice proxy,size_t pn,uint32_t timeout,uint32_t limit,Slice pin,size_t sn) {
    struct curl_slist *resolve=NULL;
    char *u=cstring(url,un),*m=cstring(method,mn),*h=cstring(headers,hn),*p=cstring(proxy,pn);
    struct curl_slist *list=NULL;
    CURL *c=NULL;
    CURLcode err=CURLE_FAILED_INIT;
    long status=0;
    clear_value(); header_len=0;
    if(!u||!m||!h||!p||!curl_ready()||!(c=curl_easy_init()))goto done;
    for(char *line=h;*line;){
        char *next=strchr(line,'\n');
        if(next)*next++=0;
        if(!*line || strchr(line,'\r'))goto done;
        struct curl_slist *temp=curl_slist_append(list,line);
        if(!temp)goto done;
        list=temp;
        if(!next)break;
        line=next;
    }
    ceiling=limit;
#define OPT(field,arg) do { if((err=curl_easy_setopt(c,CURLOPT_##field,arg))!=CURLE_OK)goto done; }while(0)
    OPT(URL,u);
    OPT(NOSIGNAL,1L);
    OPT(PROXY,p);
    if(sn){
        char *r=cstring(pin,sn);
        if(!r)goto done;
        resolve=curl_slist_append(NULL,r);free(r);
        if(!resolve)goto done;
        OPT(RESOLVE,resolve);
    }
    OPT(FOLLOWLOCATION,0L);
#if defined(__linux__)
    OPT(CAINFO,ca_bundle());
    OPT(PROXY_CAINFO,ca_bundle());
#endif
    OPT(SSL_VERIFYPEER,1L);
    OPT(SSL_VERIFYHOST,2L);
    OPT(CONNECTTIMEOUT_MS,(long)(timeout<8000?timeout:8000));
    OPT(TIMEOUT_MS,(long)timeout);
    OPT(HTTPHEADER,list);
    OPT(WRITEFUNCTION,collect);
    OPT(HEADERFUNCTION,headers_in);
    if (length || !strcmp(m,"POST") || !strcmp(m,"PUT")) {
        OPT(POSTFIELDS,length?(const char*)payload:"");
        OPT(POSTFIELDSIZE_LARGE,(curl_off_t)length);
    }
    if(!strcmp(m,"HEAD"))OPT(NOBODY,1L);
    OPT(CUSTOMREQUEST,m);
#undef OPT
    err=curl_easy_perform(c);
    if (err==CURLE_OK)err=curl_easy_getinfo(c,CURLINFO_RESPONSE_CODE,&status);
done:
    if(c)curl_easy_cleanup(c);
    curl_slist_free_all(list);
    curl_slist_free_all(resolve);
    free(u); free(m); free(h); free(p);
    if(err!=CURLE_OK || !status)clear_value();
    return err==CURLE_OK?(int32_t)status:-(int32_t)err;
}
