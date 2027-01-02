// Stable Unicode normalization. Caller supplies validated UTF-8, including
// embedded NUL. This surface has no filesystem or policy decisions.
#define UTF8PROC_STATIC
#include "utf8proc.c"
int64_t ab_nfkc(Slice input,size_t n) {
    if(n>1048576)return -1;
    utf8proc_uint8_t *out=NULL;
    utf8proc_ssize_t len=utf8proc_map(input,(utf8proc_ssize_t)n,&out,
        UTF8PROC_STABLE|UTF8PROC_COMPAT|UTF8PROC_COMPOSE);
    if(len<0){free(out);return -1;}
    int64_t r=result(out,(size_t)len);
    free(out);return r;
}
uint32_t ab_category(uint32_t cp) { return (uint32_t)utf8proc_category((utf8proc_int32_t)cp); }
