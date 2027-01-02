// Native X.509 and EVP object handles. Only DER facts and byte strings
// cross the ABI. No interactive passphrase callback, disk or config loading.
#ifdef _WIN32
#undef X509_NAME
#undef X509_CERT_PAIR
#undef X509_EXTENSIONS
#undef X509_ATTRIBUTE
#undef PKCS7_SIGNER_INFO
#undef OCSP_REQUEST
#undef OCSP_RESPONSE
#endif
#include <openssl/ssl.h>
#include <openssl/pem.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>

static int no_prompt(char *p,int n,int rw,void *ctx) {
    (void)p;(void)n;(void)rw;(void)ctx;return 0;
}

static X509 *read_cert(Slice p,size_t n) {
    if(!n || n>65536 || memchr(p,0,n))return NULL;
    BIO *bio=BIO_new_mem_buf(p,(int)n);
    if(!bio)return NULL;
    X509 *cert=PEM_read_bio_X509(bio,NULL,no_prompt,NULL);
    BIO_free(bio);return cert;
}

static EVP_PKEY *read_pkey(Slice p,size_t n) {
    if(!n || n>65536 || memchr(p,0,n))return NULL;
    BIO *bio=BIO_new_mem_buf(p,(int)n);
    if(!bio)return NULL;
    EVP_PKEY *key=PEM_read_bio_PrivateKey(bio,NULL,no_prompt,NULL);
    BIO_free(bio);return key;
}

static int64_t cert_time(const ASN1_TIME *time) {
    ASN1_TIME *epoch=ASN1_TIME_set(NULL,0);
    int day=0,sec=0;
    int ok=epoch && ASN1_TIME_diff(&day,&sec,epoch,time);
    ASN1_TIME_free(epoch);
    return ok ? ((int64_t)day*86400+sec)*1000 : -1;
}

static int64_t key_info(X509 *cert,EVP_PKEY *key) {
    unsigned char fp[EVP_MAX_MD_SIZE],spki[EVP_MAX_MD_SIZE];
    unsigned n=0,k=0;
    if(!key || !EVP_PKEY_is_a(key,"RSA"))return -1;
    if(cert && (X509_digest(cert,EVP_sha256(),fp,&n)!=1 || n!=32))return -1;
    char buf[300];
    int length=snprintf(buf,sizeof(buf),"%d\n%lld\n%lld\n",EVP_PKEY_get_bits(key),
        cert?(long long)cert_time(X509_get0_notBefore(cert)):0LL,
        cert?(long long)cert_time(X509_get0_notAfter(cert)):0LL);
    if(length<0||length>80)return -1;
    for(unsigned i=0;i<n;i++)length+=snprintf(buf+length,4,"%02X%c",fp[i],i+1==n?'\n':':');
    // The SPKI hash covers the full DER including the algorithm identifier.
    if(!cert)buf[length++]='\n';
    {
        unsigned char *der=NULL;
        int len=i2d_PUBKEY(key,&der);
        int ok=len>0 && EVP_Digest(der,(size_t)len,spki,&k,EVP_sha256(),NULL)==1 && k==32;
        OPENSSL_free(der);
        if(!ok)return -1;
        for(unsigned i=0;i<k;i++)length+=snprintf(buf+length,3,"%02x",spki[i]);
    }
    return result(buf,(size_t)length);
}

int64_t ab_cert(Slice p,size_t n,uint32_t private_key) {
    ERR_clear_error();
    X509 *cert=private_key?NULL:read_cert(p,n);
    EVP_PKEY *key=cert?X509_get_pubkey(cert):private_key?read_pkey(p,n):NULL;
    int64_t out=key_info(cert,key);
    EVP_PKEY_free(key);X509_free(cert);ERR_clear_error();
    return out;
}

int64_t ab_rsa_oaep(uint32_t open_key,Slice p,size_t n,Slice data,size_t len) {
    ERR_clear_error();
    X509 *cert=open_key?NULL:read_cert(p,n);
    EVP_PKEY *key=cert?X509_get_pubkey(cert):open_key?read_pkey(p,n):NULL;
    EVP_PKEY_CTX *ctx=key&&EVP_PKEY_is_a(key,"RSA")?EVP_PKEY_CTX_new(key,NULL):NULL;
    int64_t ret=-1;
    unsigned char out[1024];
    size_t size=sizeof(out);
    if(ctx && (open_key?EVP_PKEY_decrypt_init(ctx):EVP_PKEY_encrypt_init(ctx))>0 &&
        EVP_PKEY_CTX_set_rsa_padding(ctx,RSA_PKCS1_OAEP_PADDING)>0 &&
        EVP_PKEY_CTX_set_rsa_oaep_md(ctx,EVP_sha256())>0 &&
        EVP_PKEY_CTX_set_rsa_mgf1_md(ctx,EVP_sha256())>0 &&
        (open_key?EVP_PKEY_decrypt(ctx,out,&size,data,len):EVP_PKEY_encrypt(ctx,out,&size,data,len))>0)
        ret=result(out,size);
    OPENSSL_cleanse(out,sizeof(out));
    EVP_PKEY_CTX_free(ctx);EVP_PKEY_free(key);X509_free(cert);ERR_clear_error();
    return ret;
}

int64_t ab_issue(Slice subject,size_t n,uint32_t bits,uint32_t ttl) {
    ERR_clear_error();
    if(n==0 || n>64 || !ttl || bits>4096 || bits<2048)return -1;
    int64_t ret=-1;
    EVP_PKEY *key=EVP_RSA_gen(bits);
    X509 *cert=X509_new();
    X509_NAME *name=cert?X509_get_subject_name(cert):NULL;
    BIO *out=BIO_new(BIO_s_mem());
    BIGNUM *serial=BN_new();
    if(key&&out&&name&&serial&&BN_rand(serial,127,BN_RAND_TOP_ONE,BN_RAND_BOTTOM_ANY) &&
        BN_to_ASN1_INTEGER(serial,X509_get_serialNumber(cert)) &&
        X509_set_version(cert,2) && X509_set_pubkey(cert,key) &&
        X509_gmtime_adj(X509_getm_notBefore(cert),-60) &&
        X509_gmtime_adj(X509_getm_notAfter(cert),(long)ttl) &&
        X509_NAME_add_entry_by_txt(name,"CN",MBSTRING_ASC,subject,(int)n,-1,0) &&
        X509_set_issuer_name(cert,name) && X509_sign(cert,key,EVP_sha256())>0 &&
        PEM_write_bio_PrivateKey(out,key,NULL,NULL,0,NULL,NULL)==1 && PEM_write_bio_X509(out,cert)==1) {
        char *text=NULL;
        long len=BIO_get_mem_data(out,&text);
        if(len>0) {ret=result(text,(size_t)len);OPENSSL_cleanse(text,(size_t)len);}
    }
    BN_free(serial);BIO_free(out);X509_free(cert);EVP_PKEY_free(key);ERR_clear_error();
    return ret;
}
