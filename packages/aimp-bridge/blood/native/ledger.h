// Restricted operations for rotating local journals.
int64_t ab_size(Slice path,size_t n) {
#ifdef _WIN32
    wchar_t *p=wide(path,n);
    if(!p)return -1;
    WIN32_FILE_ATTRIBUTE_DATA d;
    int ok=GetFileAttributesExW(p,GetFileExInfoStandard,&d);
    free(p);
    if(!ok||d.dwFileAttributes&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DIRECTORY))return -1;
    return (int64_t)(((uint64_t)d.nFileSizeHigh<<32)|d.nFileSizeLow);
#else
    char *p=cstring(path,n);
    struct stat st;
    if(!p)return -1;
    int ok=lstat(p,&st);free(p);
    return !ok&&S_ISREG(st.st_mode)?st.st_size:-1;
#endif
}
int32_t ab_move(Slice path,size_t n,Slice to,size_t m) {
#ifdef _WIN32
    wchar_t *p=wide(path,n),*t=wide(to,m);
    int ok=p&&t&&MoveFileExW(p,t,MOVEFILE_WRITE_THROUGH|MOVEFILE_REPLACE_EXISTING);
#else
    char *p=cstring(path,n),*t=cstring(to,m);
    int ok=p&&t&&rename(p,t)==0;
#endif
    free(p);free(t);return ok;
}
int32_t ab_append(Slice path,size_t n,Slice data,size_t length) {
    if(length>1048576)return 0;
#ifdef _WIN32
    wchar_t *p=wide(path,n);
    if(!p||!private_acl()){free(p);return 0;}
    HANDLE h=CreateFileW(p,FILE_APPEND_DATA|FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,&sa,OPEN_ALWAYS,FILE_FLAG_OPEN_REPARSE_POINT,NULL);
    free(p);
    if(h==INVALID_HANDLE_VALUE)return 0;
    DWORD written=0;
    BY_HANDLE_FILE_INFORMATION info;
    int ok=GetFileInformationByHandle(h,&info)&&!(info.dwFileAttributes&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DIRECTORY))&&
        info.nNumberOfLinks==1&&WriteFile(h,data,(DWORD)length,&written,NULL)&&written==length;
    CloseHandle(h);return ok;
#else
    char *p=cstring(path,n);
    if(!p)return 0;
    int fd=open(p,O_APPEND|O_NOFOLLOW|O_CLOEXEC|O_CREAT|O_NONBLOCK|O_WRONLY,0600);
    free(p);
    if(fd<0)return 0;
    struct stat st;
    int ok=!fstat(fd,&st)&&S_ISREG(st.st_mode)&&st.st_uid==geteuid()&&st.st_nlink==1&&
           !fchmod(fd,0600)&&write(fd,data,length)==(ssize_t)length;
    close(fd);return ok;
#endif
}
