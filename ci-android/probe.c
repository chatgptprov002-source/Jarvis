#include <jni.h>
#include <stdint.h>
#include <unistd.h>
#include <string.h>
#include <stdio.h>
extern uint32_t jarvis_dp_abi_version(void);
extern void *jarvis_dp_open(const char*,uint8_t);
extern char *jarvis_dp_query(void*,const char*,const char*);
extern void jarvis_dp_string_free(char*);
extern void jarvis_dp_close(void*);
static int contains(const char *s,const char *p){return s&&strstr(s,p)!=0;}
JNIEXPORT jstring JNICALL Java_com_jarvis_ci_Probe_nativeProbe(JNIEnv *env,jclass cls,jstring path){
    (void)cls;
    if(geteuid()<10000||jarvis_dp_abi_version()!=1)return (*env)->NewStringUTF(env,"JARVIS_SANDBOX_FAIL uid or ABI");
    const char *p=(*env)->GetStringUTFChars(env,path,0);
    if(!p)return (*env)->NewStringUTF(env,"JARVIS_SANDBOX_FAIL state");
    void *h=jarvis_dp_open(p,1);
    (*env)->ReleaseStringUTFChars(env,path,p);
    if(!h)return (*env)->NewStringUTF(env,"JARVIS_SANDBOX_FAIL open");
    char *s=jarvis_dp_query(h,"snapshot","");
    char *cap=jarvis_dp_query(h,"capabilities","");
    char *folder=jarvis_dp_query(h,"folder","downloads");
    int ok=contains(s,"\"ok\":true")&&contains(s,"\"os\":\"android\"")&&contains(s,"\"adapter\":\"portable\"")&&
        contains(cap,"\"ok\":true")&&contains(cap,"\"provider_level\":\"posix\"")&&contains(cap,"\"permission_grant\":false")&&
        contains(cap,"\"hardware_id_available\":false")&&contains(folder,"\"folder\":null");
    char out[256];
    snprintf(out,sizeof(out),"%s uid=%u arch=%s events=%s storage=%s",ok?"JARVIS_SANDBOX_PASS":"JARVIS_SANDBOX_FAIL",(unsigned)geteuid(),
#if defined(__aarch64__)
        "arm64",
#elif defined(__x86_64__)
        "x86_64",
#else
        "other",
#endif
        contains(cap,"\"events\":\"subscribed\"")?"subscribed":"not_available",
        contains(cap,"\"storage\":\"saved\"")?"saved":"not_saved");
    if(s)jarvis_dp_string_free(s);if(cap)jarvis_dp_string_free(cap);if(folder)jarvis_dp_string_free(folder);jarvis_dp_close(h);
    return (*env)->NewStringUTF(env,out);
}
