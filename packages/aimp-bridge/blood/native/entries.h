// Bounded directory enumeration. NUL separates names on both platforms.
// Directory handles are closed entirely within one call.
#ifndef _WIN32
#include <dirent.h>
#endif
static int append_entry(const char *p,size_t n) {
    if(!n || n>4096 || value.n+n+1>8388608)return 0;
    if(value.n+n+1>value.capacity && !reserve(value.capacity*2+n+256))return 0;
    memcpy(value.p+value.n,p,n);value.n+=n;value.p[value.n++]=0;
    return 1;
}
int64_t ab_entries(Slice path,size_t n) {
    clear_value();
    int ok=1;
#ifdef _WIN32
    wchar_t *dir=wide(path,n);
    if(!dir)return -1;
    size_t len=wcslen(dir);
    wchar_t *pattern=calloc(len+3,sizeof(wchar_t));
    if(!pattern){free(dir);return -1;}
    memcpy(pattern,dir,len*sizeof(wchar_t));free(dir);
    pattern[len]=L'\\';pattern[len+1]=L'*';
    WIN32_FIND_DATAW row;
    HANDLE h=FindFirstFileW(pattern,&row);free(pattern);
    if(h==INVALID_HANDLE_VALUE)return GetLastError()==ERROR_FILE_NOT_FOUND?0:-1;
    do {
        if(row.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)continue;
        char name[4096];
        int k=WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,row.cFileName,-1,name,sizeof name,NULL,NULL);
        if(k<2 || !append_entry(name,(size_t)(k-1))){ok=0;break;}
    } while(FindNextFileW(h,&row));
    if(GetLastError()!=ERROR_NO_MORE_FILES)ok=0;
    FindClose(h);
#else
    char *p=cstring(path,n);
    if(!p)return -1;
    int fd=open(p,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    free(p);if(fd<0)return -1;
    DIR *dir=fdopendir(fd);
    if(!dir){close(fd);return -1;}
    for(;;) {
        errno=0;
        struct dirent *row=readdir(dir);
        if(!row){if(errno)ok=0;break;}
        if(!append_entry(row->d_name,strlen(row->d_name))){ok=0;break;}
    }
    closedir(dir);
#endif
    if(!ok){clear_value();return -1;}
    return (int64_t)value.n;
}
