// Console, pipe and file metadata. Return -2 on EOF, -3 on idle.
#ifndef _WIN32
#include <termios.h>
#include <poll.h>
#endif
int32_t ab_kind(Slice path,size_t n) {
#ifdef _WIN32
    wchar_t *w=wide(path,n);
    if(!w)return -1;
    DWORD flags=GetFileAttributesW(w),err=GetLastError();
    free(w);
    if(flags==INVALID_FILE_ATTRIBUTES)return err==ERROR_FILE_NOT_FOUND || err==ERROR_PATH_NOT_FOUND?0:-1;
    if(flags&FILE_ATTRIBUTE_REPARSE_POINT)return -1;
    return (flags&FILE_ATTRIBUTE_DIRECTORY)?2:1;
#else
    char *p=cstring(path,n);
    if(!p)return -1;
    struct stat info;
    int ok=lstat(p,&info),err=errno;free(p);
    if(ok)return err==ENOENT?0:-1;
    if(S_ISREG(info.st_mode))return 1;
    if(S_ISDIR(info.st_mode))return 2;
    return -1;
#endif
}
// Preserve partial lines across polling intervals. Discard an oversized
// line through its newline, including any JSON-shaped tail.
static int64_t pipe_line(uint32_t limit,uint32_t timeout) {
    static uint8_t data[32768];
    static size_t pos,end,size,cap;
    static uint8_t *pending;
    static int skip;
#ifdef _WIN32
    HANDLE input=GetStdHandle(STD_INPUT_HANDLE);
#endif
    for(;;) {
        if(pos==end) {
#ifdef _WIN32
            if(timeout && GetFileType(input)==FILE_TYPE_PIPE) {
                DWORD ready=0;
                ULONGLONG start=GetTickCount64();
                while(PeekNamedPipe(input,NULL,0,NULL,&ready,NULL)&&!ready) {
                    if(GetTickCount64()-start>=timeout)return -3;
                    Sleep(2);
                }
            }
            DWORD n=0;
            if(!ReadFile(input,data,sizeof(data),&n,NULL))n=0;
#else
            if(timeout) {
                struct pollfd fd={.fd=STDIN_FILENO,.events=POLLIN};
                int ok=poll(&fd,1,(int)timeout);
                if(ok==0)return -3;
                if(ok<0&&errno==EINTR)continue;
                if(ok<0)return -2;
            }
            ssize_t n=read(STDIN_FILENO,data,sizeof(data));
            if(n<0&&errno==EINTR)continue;
            if(n<0)n=0;
#endif
            if(!n) {
                if(!size&&!skip)return -2;
                data[0]='\n';n=1;
            }
            pos=0;end=(size_t)n;
        }
        uint8_t *eol=memchr(data+pos,'\n',end-pos);
        size_t chunk=eol?(size_t)(eol-data-pos):end-pos;
        if(!skip&&chunk+size>limit)skip=1;
        if(!skip&&size+chunk>cap) {
            size_t need=(size+chunk)>limit/2?limit:2*(size+chunk);
            uint8_t *newbuf=realloc(pending,need);
            if(!newbuf)skip=1;
            else {cap=need;pending=newbuf;}
        }
        if(!skip&&chunk){memcpy(pending+size,data+pos,chunk);size+=chunk;}
        memset(data+pos,0,chunk);
        pos+=chunk;
        if(!eol)continue;
        pos++;
        if(size&&pending[size-1]=='\r')--size;
        int64_t rc=skip?-1:result(pending,size);
        if(pending){memset(pending,0,size);free(pending);}
        pending=NULL;size=cap=0;skip=0;
        return rc;
    }
}
int64_t ab_line(uint32_t limit,uint32_t secret,uint32_t timeout) {
    clear_value();
    if(limit==0 || limit>16777216)return -1;
    int64_t rc=-1;
#ifdef _WIN32
    HANDLE input=GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode=0;
    if(GetConsoleMode(input,&mode)) {
        if(timeout && WaitForSingleObject(input,timeout)==WAIT_TIMEOUT)return -3;
        if(secret&&!SetConsoleMode(input,mode&~ENABLE_ECHO_INPUT))return -1;
        wchar_t *line=calloc(limit+2,sizeof(*line));
        DWORD n=0;
        if(line&&ReadConsoleW(input,line,limit+1,&n,NULL)&&n<=limit&&n>0&&line[n-1]=='\n') {
            --n;
            if(n && line[n-1]=='\r')--n;
            rc=utf8(line,n);
        }
        if(line){SecureZeroMemory(line,(limit+2)*sizeof(*line));free(line);}
        if(secret)SetConsoleMode(input,mode);
        return rc;
    }
    if(!secret)return pipe_line(limit,timeout);
    if(secret)return -1;
    if(timeout && GetFileType(input)==FILE_TYPE_PIPE) {
        DWORD available=0;
        ULONGLONG start=GetTickCount64();
        do {
            if(!PeekNamedPipe(input,NULL,0,NULL,&available,NULL))return -2;
            if(available)break;
            Sleep(10);
        }while(GetTickCount64()-start<timeout);
        if(!available)return -3;
    }
#else
    if(!secret)return pipe_line(limit,timeout);
    if(timeout) {
        struct pollfd fd={.fd=STDIN_FILENO,.events=POLLIN};
        int ready=poll(&fd,1,(int)timeout);
        if(ready==0)return -3;
        if(ready<0)return -1;
    }
    struct termios before;
    if(secret) {
        if(tcgetattr(STDIN_FILENO,&before))return -1;
        struct termios silent=before;
        silent.c_lflag&=~(ECHO|ECHONL|ISIG);
        if(tcsetattr(STDIN_FILENO,TCSAFLUSH,&silent))return -1;
    }
#endif
    for(;;) {
        uint8_t byte=0;
#ifdef _WIN32
        DWORD got=0;
        if(!ReadFile(input,&byte,1,&got,NULL)&&GetLastError()!=ERROR_BROKEN_PIPE)break;
#else
        ssize_t got=read(STDIN_FILENO,&byte,1);
        if(got<0&&errno==EINTR)continue;
        if(got<0)break;
#endif
        if(!got || byte=='\n' || (secret && byte==3)) {
            if(value.n && value.p[value.n-1]=='\r')--value.n;
            rc=!got&&!value.n?-2:byte==3?-1:(int64_t)value.n;
            break;
        }
        if(value.n>=limit || (value.n==value.capacity && !reserve(value.n?2*value.n:256)))break;
        value.p[value.n++]=byte;
    }
#ifndef _WIN32
    if(secret)tcsetattr(STDIN_FILENO,TCSAFLUSH,&before);
#endif
    if(rc<0)clear_value();
    return rc;
}
