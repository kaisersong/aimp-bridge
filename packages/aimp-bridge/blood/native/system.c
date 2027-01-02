// Native handles only. No profile schema, SQL, URL, protocol, policy or CLI
// decisions in the adapter. Borrowed Blood slices are never retained.
#define OPENSSL_NO_FILENAMES 1
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <sddl.h>
#include <io.h>
#include <fcntl.h>
#else
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <signal.h>
#include <netdb.h>
#include <arpa/inet.h>
#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif
#endif
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <limits.h>
#include <sqlite3.h>
#include <curl/curl.h>

typedef const uint8_t *Slice;
static struct { uint8_t *p; size_t n, capacity; } value;
static void clear_value(void) {
    if (value.p) {
        volatile uint8_t *p = value.p;
        for (size_t i=0; i<value.n; i++) p[i]=0;
        free(value.p);
    }
    value.p=NULL; value.n=value.capacity=0;
}
static int reserve(size_t n) {
    if (n>512u*1024*1024) return 0;
    if (n<=value.capacity) return 1;
    uint8_t *next=malloc(n);
    if (!next) return 0;
    size_t old=value.n;
    if (old) memcpy(next,value.p,old);
    clear_value();
    value.p=next; value.capacity=n; value.n=old;
    return 1;
}
static int64_t result(const void *p,size_t n) {
    clear_value();
    if (!reserve(n)) return -1;
    if (n) memcpy(value.p,p,n);
    value.n=n;
    return (int64_t)n;
}
int32_t ab_take(uint8_t *p,size_t n) {
    int ok=n==value.n;
    if (ok && n) memcpy(p,value.p,n);
    clear_value();
    return ok;
}
static char *cstring(Slice p,size_t n) {
    if (n>1048576 || (n && memchr(p,0,n))) return NULL;
    char *q=malloc(n+1);
    if (q) { if(n)memcpy(q,p,n); q[n]=0; }
    return q;
}
#ifdef _WIN32
static wchar_t *wide(Slice p,size_t n) {
    if (!n || n>131072 || memchr(p,0,n)) return NULL;
    int len=MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,(const char*)p,(int)n,NULL,0);
    if (len<1 || len>=32767) return NULL;
    wchar_t *w=calloc((size_t)len+1,sizeof(*w));
    if (!w || !MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,(const char*)p,(int)n,w,len)) {free(w);return NULL;}
    return w;
}
static int64_t utf8(const wchar_t *w,size_t len) {
    clear_value();
    if (!len) return 0;
    int n=WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,w,(int)len,NULL,0,NULL,NULL);
    if (n<1 || !reserve((size_t)n) || WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,w,(int)len,(char*)value.p,n,NULL,NULL)!=n) return -1;
    value.n=(size_t)n;
    return n;
}
static SECURITY_ATTRIBUTES sa={sizeof(sa),NULL,FALSE};
static int private_acl(void) {
    if (sa.lpSecurityDescriptor) return 1;
    HANDLE token=NULL;
    if (!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token)) return 0;
    DWORD n=0;
    GetTokenInformation(token,TokenUser,NULL,0,&n);
    TOKEN_USER *u=malloc(n);
    LPWSTR sid=NULL;
    int ok=u && GetTokenInformation(token,TokenUser,u,n,&n) && ConvertSidToStringSidW(u->User.Sid,&sid);
    CloseHandle(token); free(u);
    if (ok) {
        wchar_t acl[512];
        ok=swprintf(acl,512,L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;%ls)",sid)>0 &&
           ConvertStringSecurityDescriptorToSecurityDescriptorW(acl,SDDL_REVISION_1,&sa.lpSecurityDescriptor,NULL);
    }
    LocalFree(sid);
    return ok;
}
uint32_t ab_pid(void) { return GetCurrentProcessId(); }
uint32_t ab_alive(uint32_t pid) {
    HANDLE process=OpenProcess(SYNCHRONIZE,FALSE,pid);
    if (!process) return GetLastError()!=ERROR_INVALID_PARAMETER;
    int active=WaitForSingleObject(process,0)!=WAIT_OBJECT_0; CloseHandle(process); return active;
}
int64_t ab_path(void) {
    wchar_t w[32768];
    DWORD n=GetModuleFileNameW(NULL,w,32768);
    return n && n<32768 ? utf8(w,n):-1;
}
int32_t ab_mkdir(Slice path,size_t n) {
    wchar_t *w=wide(path,n);
    if (!w || !private_acl()) {free(w);return 0;}
    int ok=CreateDirectoryW(w,&sa);
    if (!ok && GetLastError()==ERROR_ALREADY_EXISTS) {
        DWORD a=GetFileAttributesW(w);
        ok=a!=INVALID_FILE_ATTRIBUTES && (a&FILE_ATTRIBUTE_DIRECTORY) && !(a&FILE_ATTRIBUTE_REPARSE_POINT);
    }
    free(w);return ok;
}
int64_t ab_read(Slice path,size_t n,uint64_t max) {
    clear_value();
    wchar_t *w=wide(path,n);
    if (!w) return -1;
    HANDLE fd=CreateFileW(w,GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_DELETE,NULL,OPEN_EXISTING,
                          FILE_ATTRIBUTE_NORMAL|FILE_FLAG_OPEN_REPARSE_POINT,NULL);
    DWORD e=GetLastError();free(w);
    if(fd==INVALID_HANDLE_VALUE) return e==ERROR_FILE_NOT_FOUND||e==ERROR_PATH_NOT_FOUND?-2:-1;
    BY_HANDLE_FILE_INFORMATION st;
    DWORD len=0;
    int ok=GetFileType(fd)==FILE_TYPE_DISK && GetFileInformationByHandle(fd,&st) &&
        !(st.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT)) &&
        st.nFileSizeHigh==0 && st.nFileSizeLow<=max && reserve(st.nFileSizeLow) &&
        (!st.nFileSizeLow || ReadFile(fd,value.p,st.nFileSizeLow,&len,NULL)) && len==st.nFileSizeLow;
    value.n=len;CloseHandle(fd);
    return ok?(int64_t)len:-1;
}
int32_t ab_save(Slice path,size_t n,Slice temp,size_t m,Slice data,size_t len,uint32_t exclusive) {
    wchar_t *w=wide(path,n),*t=wide(temp,m);
    if(!w||!t||len>UINT32_MAX||!private_acl()){free(w);free(t);return 0;}
    HANDLE f=CreateFileW(t,GENERIC_WRITE,0,&sa,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,NULL);
    int ok=0;
    if(f!=INVALID_HANDLE_VALUE) {
        DWORD put=0;
        ok=(!len||WriteFile(f,data,(DWORD)len,&put,NULL)) && put==len && FlushFileBuffers(f);
        if(!CloseHandle(f))ok=0;
        if(ok)ok=MoveFileExW(t,w,MOVEFILE_WRITE_THROUGH|(exclusive?0:MOVEFILE_REPLACE_EXISTING));
        if(!ok)DeleteFileW(t);
    }
    free(t);free(w);return ok;
}
int32_t ab_unlink(Slice path,size_t n) {
    wchar_t *w=wide(path,n);
    if(!w)return 0;
    int ok=DeleteFileW(w) || GetLastError()==ERROR_FILE_NOT_FOUND;
    free(w);return ok;
}
#else
uint32_t ab_pid(void) { return (uint32_t)getpid(); }
uint32_t ab_alive(uint32_t pid) { return pid>0 && pid<=INT_MAX && (!kill((pid_t)pid,0) || errno!=ESRCH); }
int64_t ab_path(void) {
    char p[PATH_MAX],out[PATH_MAX];
#ifdef __APPLE__
    uint32_t n=sizeof p;
    if (_NSGetExecutablePath(p,&n)) return -1;
#else
    ssize_t n=readlink("/proc/self/exe",p,sizeof p-1);
    if(n<1 || (size_t)n>=sizeof p-1)return -1;
    p[n]=0;
#endif
    return realpath(p,out)?result(out,strlen(out)):-1;
}
int32_t ab_mkdir(Slice path,size_t n) {
    char *p=cstring(path,n);
    if(!p)return 0;
    struct stat st;
    int ok=!mkdir(p,0700) || (errno==EEXIST && !lstat(p,&st) && S_ISDIR(st.st_mode));
    free(p);return ok;
}
int64_t ab_read(Slice path,size_t n,uint64_t max) {
    clear_value();
    char *p=cstring(path,n);
    if(!p)return -1;
    int fd=open(p,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
    int e=errno;free(p);
    if(fd<0)return e==ENOENT?-2:-1;
    struct stat st;
    int ok=!fstat(fd,&st) && S_ISREG(st.st_mode) && st.st_size>=0 && (uint64_t)st.st_size<=max && reserve((size_t)st.st_size);
    while(ok && value.n<(size_t)st.st_size){
        ssize_t got=read(fd,value.p+value.n,(size_t)st.st_size-value.n);
        if(got<0 && errno==EINTR)continue;
        if(got<=0){ok=0;break;}
        value.n+=(size_t)got;
    }
    close(fd);
    return ok?(int64_t)value.n:-1;
}
int32_t ab_save(Slice path,size_t n,Slice temp,size_t m,Slice data,size_t len,uint32_t exclusive) {
    char *p=cstring(path,n),*t=cstring(temp,m);
    if(!p||!t){free(p);free(t);return 0;}
    int fd=open(t,O_CREAT|O_WRONLY|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    int ok=fd>=0;
    if(ok){
        for(size_t at=0;at<len;){
            ssize_t sent=write(fd,data+at,len-at);
            if(sent<0 && errno==EINTR)continue;
            if(sent<=0){ok=0;break;}
            at+=(size_t)sent;
        }
        if(fsync(fd) || !ok)ok=0;
        if(close(fd))ok=0;
        if(ok)ok=exclusive?!link(t,p):!rename(t,p);
        if(!ok||exclusive)unlink(t);
        if(ok){
            char *slash=strrchr(p,'/');
            if(slash && slash>p)*slash=0;
            int parent=open(slash?(slash==p?"/":p):".",O_RDONLY|O_CLOEXEC|O_DIRECTORY);
            if(parent>=0){(void)fsync(parent);close(parent);}
        }
    }
    free(p);free(t);return ok;
}
int32_t ab_unlink(Slice path,size_t n) {
    char *p=cstring(path,n);
    if(!p)return 0;
    int ok=!unlink(p)||errno==ENOENT;
    free(p);return ok;
}
#endif

// Single-threaded event loop. SQLite owns the cross-process transaction.
// Only the caller supplies SQL. Parameters are always bound separately.
static sqlite3 *db;
static sqlite3_stmt *st;
static sqlite3 *latch;
int32_t ab_hold(void){
    if(latch||!db||st)return 0;
    latch=db;db=NULL;
    return 1;
}
void ab_release(void){
    if(latch)sqlite3_close(latch);
    latch=NULL;
}
void ab_finish(void){ if(st)sqlite3_finalize(st);st=NULL; }
void ab_close(void){ ab_finish(); if(db)sqlite3_close(db);db=NULL; }
int32_t ab_open(Slice path,size_t n,uint32_t ro) {
    if(db)return 0;
    char *p=cstring(path,n);
    if(!p)return 0;
#ifndef _WIN32
    int file=open(p,(ro?O_RDONLY:O_RDWR|O_CREAT)|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK,0600);
    struct stat info;
    if(file<0||fstat(file,&info)||!S_ISREG(info.st_mode)||info.st_uid!=getuid()||info.st_nlink!=1||
        (!ro && fchmod(file,0600))){
        if(file>=0)close(file);
        free(p);return 0;
    }
    // SQLite NOFOLLOW also checks ancestors. macOS aliases /var and /tmp
    // through /private. Resolve only after a no-follow, single-link open and
    // require both names to still refer to that same regular file.
    char *canonical=realpath(p,NULL);
    struct stat check;
    int matches=canonical && !lstat(p,&check) && S_ISREG(check.st_mode) &&
        check.st_dev==info.st_dev && check.st_ino==info.st_ino && check.st_nlink==1 &&
        !lstat(canonical,&check) && S_ISREG(check.st_mode) &&
        check.st_dev==info.st_dev && check.st_ino==info.st_ino && check.st_nlink==1;
    close(file);
    free(p);
    if(!matches){free(canonical);return 0;}
    p=canonical;
#else
    wchar_t *w=wide(path,n);
    if(!w || !private_acl()){free(p);free(w);return 0;}
    HANDLE f=CreateFileW(w,GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,&sa,
        ro?OPEN_EXISTING:OPEN_ALWAYS,FILE_FLAG_OPEN_REPARSE_POINT,NULL);
    BY_HANDLE_FILE_INFORMATION info;
    int valid=f!=INVALID_HANDLE_VALUE && GetFileInformationByHandle(f,&info) && info.nNumberOfLinks==1 &&
        !(info.dwFileAttributes&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DIRECTORY));
    if(f!=INVALID_HANDLE_VALUE)CloseHandle(f);
    free(w);
    if(!valid){free(p);return 0;}
#endif
    int options=ro?SQLITE_OPEN_READONLY:SQLITE_OPEN_READWRITE;
#ifdef SQLITE_OPEN_NOFOLLOW
    options|=SQLITE_OPEN_NOFOLLOW;
#endif
    int status=sqlite3_open_v2(p,&db,options,NULL);
    free(p);
    if(status!=SQLITE_OK){ab_close();return 0;}
    sqlite3_busy_timeout(db,5000);
    sqlite3_db_config(db,SQLITE_DBCONFIG_TRUSTED_SCHEMA,0,NULL);
    return 1;
}
int32_t ab_prepare(Slice sql,size_t n) {
    ab_finish();
    return db && n<=INT_MAX && sqlite3_prepare_v2(db,(const char*)sql,(int)n,&st,NULL)==SQLITE_OK && st;
}
int32_t ab_bind(uint32_t idx,Slice p,size_t n) {
    return st && n<=INT_MAX && sqlite3_bind_text(st,(int)idx,n?(const char*)p:"",(int)n,SQLITE_TRANSIENT)==SQLITE_OK;
}
int32_t ab_step(void) {
    if(!st)return -1;
    int r=sqlite3_step(st);
    return r==SQLITE_ROW?1:r==SQLITE_DONE?0:-1;
}
int64_t ab_col(uint32_t idx) {
    if(!st || idx>=(uint32_t)sqlite3_column_count(st))return -1;
    const unsigned char *s=sqlite3_column_text(st,(int)idx);
    return s?result(s,(size_t)sqlite3_column_bytes(st,(int)idx)):result("",0);
}
uint32_t ab_changes(void){ return db?(uint32_t)sqlite3_changes(db):0; }
#include "http.h"
#include "console.h"
#include "stream.h"
#include "listener.h"
#include "ledger.h"
#include "identity.h"
#include "normalization.h"
#include "certificate.h"
#include "interfaces.h"
#include "tls.h"
#include "entries.h"
