#ifndef _WIN32
#include <pwd.h>
#endif
uint32_t ab_private(Slice path,size_t n,uint32_t folder) {
#ifdef _WIN32
    return ab_kind(path,n)==(folder?2:1);
#else
    char *p=cstring(path,n);
    if(!p)return 0;
    struct stat st;
    int ok=lstat(p,&st)==0&&st.st_uid==geteuid()&&!(st.st_mode&077)&&
        (folder?S_ISDIR(st.st_mode):(S_ISREG(st.st_mode)&&st.st_nlink==1));
    free(p);return ok;
#endif
}
uint32_t ab_terminal(void) {
#ifdef _WIN32
    return _isatty(0)&&_isatty(1)&&_isatty(2);
#else
    return isatty(0)&&isatty(1)&&isatty(2);
#endif
}
uint32_t ab_tty(void) {
#ifdef _WIN32
    return _isatty(0)&&_isatty(2);
#else
    return isatty(0)&&isatty(2);
#endif
}
uint32_t ab_uid(void) {
#ifdef _WIN32
    return 0;
#else
    return (uint32_t)getuid();
#endif
}
int64_t ab_username(void) {
#ifdef _WIN32
    wchar_t buf[512];
    DWORD count=512;
    if(!GetUserNameW(buf,&count)||count<2)return -1;
    return utf8(buf,count-1);
#else
    struct passwd *p=getpwuid(getuid());
    return p?result(p->pw_name,strlen(p->pw_name)):-1;
#endif
}
int32_t ab_rmdir(Slice path,size_t n) {
#ifdef _WIN32
    wchar_t *p=wide(path,n);
    int ok=p&&RemoveDirectoryW(p);
#else
    char *p=cstring(path,n);
    int ok=p&&!rmdir(p);
#endif
    free(p);return ok;
}
int32_t ab_executable(Slice path,size_t n) {
    uint8_t tag[4];
#ifdef _WIN32
    wchar_t *p=wide(path,n);
    if(!p)return 0;
    FILE *f=_wfopen(p,L"rb");free(p);
#else
    char *p=cstring(path,n);
    if(!p||access(p,X_OK)){free(p);return 0;}
    struct stat st;
    if(stat(p,&st)||!S_ISREG(st.st_mode)){free(p);return 0;}
    FILE *f=fopen(p,"rb");free(p);
#endif
    if(!f)return 0;
    int ok=fread(tag,4,1,f)==1;
    fclose(f);
#ifdef _WIN32
    return ok&&tag[0]=='M'&&tag[1]=='Z';
#elif defined(__APPLE__)
    return ok&&(!memcmp(tag,"\xcf\xfa\xed\xfe",4)||!memcmp(tag,"\xca\xfe\xba\xbe",4)||!memcmp(tag,"\xca\xfe\xba\xbf",4));
#else
    return ok&&!memcmp(tag,"\x7f""ELF",4);
#endif
}
int64_t ab_absolute(Slice path,size_t n) {
#ifdef _WIN32
    wchar_t *p=wide(path,n);
    wchar_t *out=p?_wfullpath(NULL,p,0):NULL;
    int64_t r=out?utf8(out,wcslen(out)):-1;
#else
    char *p=cstring(path,n);
    char *out=p?realpath(p,NULL):NULL;
    int64_t r=out?result(out,strlen(out)):-1;
#endif
    free(p);free(out);return r;
}
