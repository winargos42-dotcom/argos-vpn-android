#define _GNU_SOURCE
#include <jni.h>
#include <fcntl.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <signal.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>

// The one service worker owns the child. No plaintext config on disk or in argv.
// Only async-signal-safe operations between fork and exec, no JNI or heap access.
JNIEXPORT jint JNICALL Java_win_argosssss_vpn_Core_launch(JNIEnv *env, jclass type,
        jstring binary, jint tun, jbyteArray config) {
    (void)type;
    jsize n = (*env)->GetArrayLength(env, config);
    if (tun < 0 || n < 1 || n > 4096) return -1;
    char data[4096];
    (*env)->GetByteArrayRegion(env, config, 0, n, (jbyte*)data);
    if ((*env)->ExceptionCheck(env)) return -1;
    int input[2];
    if (pipe2(input, O_CLOEXEC)) return -1;
    ssize_t written = write(input[1], data, n);
    memset(data, 0, sizeof data);
    close(input[1]);
    if (written != n) { close(input[0]); return -1; }
    int source = fcntl(tun, F_DUPFD_CLOEXEC, 10);
    int nullfd = open("/dev/null", O_WRONLY | O_CLOEXEC);
    const char *path = (*env)->GetStringUTFChars(env, binary, NULL);
    pid_t owner = getpid(), child = -1;
    if (path && source >= 0 && nullfd >= 0) {
        char *const argv[] = {(char*)path, "run", "-format", "json", "-c", "stdin:", NULL};
        char *const vars[] = {"XRAY_TUN_FD=3", "PATH=/system/bin", "ANDROID_ROOT=/system",
                              "ANDROID_DATA=/data", "GOMAXPROCS=2", NULL};
        child = fork();
        if (child == 0) {
            if (prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) || getppid()!=owner ||
                dup2(input[0],0)<0 || dup2(nullfd,1)<0 || dup2(nullfd,2)<0 ||
                dup2(source,3)<0) _exit(125);
            execve(path, argv, vars);
            _exit(126);
        }
    }
    if (path) (*env)->ReleaseStringUTFChars(env, binary, path);
    if (source>=0) close(source);
    if (nullfd>=0) close(nullfd);
    close(input[0]);
    return child;
}

JNIEXPORT jboolean JNICALL Java_win_argosssss_vpn_Core_alive(JNIEnv *env, jclass type, jint child) {
    (void)env; (void)type;
    int status;
    if (child <= 0) return JNI_FALSE;
    pid_t r;
    do r=waitpid(child,&status,WNOHANG); while (r<0 && errno==EINTR);
    return r==0 ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT void JNICALL Java_win_argosssss_vpn_Core_stop(JNIEnv *env, jclass type, jint child) {
    (void)env; (void)type;
    if (child<=0) return;
    int status;
    pid_t r;
    do r=waitpid(child,&status,WNOHANG); while (r<0 && errno==EINTR);
    if (r==0) {
        kill(child,SIGKILL);
        while (waitpid(child,&status,0)<0 && errno==EINTR) {}
    }
}
