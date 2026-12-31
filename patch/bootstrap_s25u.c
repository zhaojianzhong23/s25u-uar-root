/*
 * bootstrap_s25u.c - post-exploit kernel-module loader for the S25U (SM-S9380,
 * kernel 6.6.127) CVE-2026-143204 root app.
 *
 * Executed as root from the 143204 root keeper shell:
 *     /data/user/0/com.uar.cve2026/bootstrap <flavor> <manager_package>
 *
 * flavor is one of: v9 | bakasu | finasu | nova | onesu
 * The matching ksud / kernelsu.ko / manager APK were staged next to this binary
 * by MainActivity before the exploit ran.
 *
 * Adapted from DFRoot's bootstrap_universal.c (same insmod + ksud late-load +
 * dynamic-manager sequence that is proven on the unified DFRoot builds).
 */
#include <dirent.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

#define BLKROSET   0x125d
#define ROOTDIR    "/data/user/0/com.uar.cve2026"
#define KSUD_STAGE ROOTDIR "/ksud"
#define KSUD       "/data/adb/ksud"
#define MODULES_DIR "/data/adb/modules"
#define KO_PATH    ROOTDIR "/kernelsu.ko"
#define MGR_APK    ROOTDIR "/ksumgr.apk"

static void logline(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    fflush(stdout);
}

static char *detect_kmi(void)
{
    static char kmi[32];
    struct utsname u;
    int major = 0, minor = 0, andr = 0;

    if (uname(&u) == 0) {
        sscanf(u.release, "%d.%d", &major, &minor);
        const char *m = strstr(u.release, "android");
        if (m) andr = atoi(m + 7);
    }
    if (andr <= 0) {
        FILE *f = popen("getprop ro.vendor.build.version.release", "r");
        if (f) {
            char rel[16] = {0};
            if (fgets(rel, sizeof(rel) - 1, f)) andr = atoi(rel);
            pclose(f);
        }
    }
    if (andr <= 0) andr = 15;

    switch (major) {
    case 5:
        if (minor == 15) snprintf(kmi, sizeof(kmi), "android%d-5.15", andr);
        else             snprintf(kmi, sizeof(kmi), "android%d-5.10", andr);
        break;
    case 6:
        if (minor == 6)       snprintf(kmi, sizeof(kmi), "android%d-6.6", andr);
        else if (minor == 1)  snprintf(kmi, sizeof(kmi), "android%d-6.1", andr);
        else if (minor == 12) snprintf(kmi, sizeof(kmi), "android%d-6.12", andr);
        else if (minor == 18) snprintf(kmi, sizeof(kmi), "android%d-6.18", andr);
        else                  snprintf(kmi, sizeof(kmi), "android%d-6.%d", andr, minor);
        break;
    default:
        snprintf(kmi, sizeof(kmi), "android%d-%d.%d", andr, major, minor);
        break;
    }
    return kmi;
}

static int adopt_zygote_env(void)
{
    FILE *f = popen("pidof zygote64 zygote", "r");
    if (!f) return -1;
    int pid = 0;
    fscanf(f, "%d", &pid);
    pclose(f);
    if (!pid) return -1;

    char path[32];
    snprintf(path, sizeof(path), "/proc/%d/environ", pid);
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    static char buf[16384];
    int n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = '\0';
    for (char *p = buf, *end = buf + n; p < end; p += strlen(p) + 1)
        putenv(p);
    return 0;
}

static int should_ro(const char *name)
{
    size_t len = strlen(name);
    if (!strcmp(name, "super"))  return 1;
    if (!strcmp(name, "misc"))   return 1;
    if (!strcmp(name, "steady")) return 1;
    if (len >= 2 && name[len - 2] == '_' &&
        (name[len - 1] == 'a' || name[len - 1] == 'b'))
        return 1;
    return 0;
}

static int set_partitions_ro(void)
{
    DIR *dir = opendir("/dev/block/by-name");
    if (!dir)
        return -1;

    struct dirent *ent;
    while ((ent = readdir(dir))) {
        if (!should_ro(ent->d_name))
            continue;

        char path[128];
        snprintf(path, sizeof(path), "/dev/block/by-name/%s", ent->d_name);

        int fd = open(path, O_RDONLY);
        if (fd < 0)
            continue;

        struct stat st;
        if (fstat(fd, &st) == 0 && S_ISBLK(st.st_mode)) {
            int on = 1;
            ioctl(fd, BLKROSET, &on);
        }
        close(fd);
    }

    closedir(dir);
    return 0;
}

static int manager_installed(const char *pkg)
{
    DIR *d = opendir("/data/app");
    if (!d) return 0;
    struct dirent *e;
    int found = 0;
    while ((e = readdir(d))) {
        if (strstr(e->d_name, pkg)) { found = 1; break; }
    }
    closedir(d);
    return found;
}

static int run_ctx(const char *ctx, char *const argv[])
{
    pid_t pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
        if (ctx) {
            int fd = open("/proc/self/attr/exec", O_WRONLY);
            if (fd >= 0) { write(fd, ctx, strlen(ctx)); close(fd); }
        }
        execv(argv[0], argv);
        _exit(127);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static void launch_manager(const char *mgr_pkg)
{
    if (access("/system/bin/monkey", X_OK) == 0) {
        char *argv[] = { "/system/bin/monkey", "-p", (char *)mgr_pkg,
                         "-c", "android.intent.category.LAUNCHER", "1", NULL };
        run_ctx("u:r:shell:s0", argv);
    } else {
        run_ctx("u:r:shell:s0", (char *[]){ "/system/bin/am", "start", "-a",
            "android.intent.action.MAIN", "-c", "android.intent.category.LAUNCHER",
            "-p", (char *)mgr_pkg, NULL });
    }
}

int main(int argc, char **argv)
{
    setenv("PATH", "/system/bin:/vendor/bin:/sbin:/bin:/usr/bin:/usr/sbin", 1);

    if (argc < 3) {
        logline("BOOT_FAIL usage: bootstrap <flavor> <manager_package>\n");
        return 2;
    }
    const char *flavor = argv[1];
    const char *su_manager = argv[2];

    /* the 143204 exploit leaves SELinux permissive; make sure it stays that way
     * while ksud loads the module. */
    int ef = open("/sys/fs/selinux/enforce", O_WRONLY);
    if (ef >= 0) { ssize_t w = write(ef, "0", 1); (void)w; close(ef); }

    logline("BOOT_START flavor=%s manager=%s kmi=%s\n",
            flavor, su_manager, detect_kmi());

    if (adopt_zygote_env() != 0)
        logline("BOOT_WARN adopt_zygote_env failed\n");
    if (set_partitions_ro() != 0)
        logline("BOOT_WARN set_partitions_ro failed\n");

    int is_bakasu  = (strcmp(flavor, "bakasu") == 0);
    int is_finasu  = (strcmp(flavor, "finasu") == 0);
    int is_nova    = (strcmp(flavor, "nova") == 0);
    int is_onesu   = (strcmp(flavor, "onesu") == 0);
    int is_v9      = (strcmp(flavor, "v9") == 0);
    if (!is_bakasu && !is_finasu && !is_nova && !is_onesu && !is_v9) {
        logline("BOOT_FAIL unknown flavor %s\n", flavor);
        return 2;
    }
    int use_samsung_ko = is_bakasu || is_nova || is_onesu || is_finasu;

    /* install the bundled manager if it is not present yet */
    if (access(MGR_APK, F_OK) == 0 && !manager_installed(su_manager)) {
        logline("BOOT pm install %s ...\n", su_manager);
        int irc = run_ctx("u:r:shell:s0",
                          (char *[]){ "/system/bin/pm", "install", "-r", MGR_APK, NULL });
        if (irc != 0)
            irc = run_ctx(NULL, (char *[]){ "/system/bin/pm", "install", "-r", MGR_APK, NULL });
        logline("BOOT pm install rc=%d\n", irc);
    }

    int ko_loaded = 0;
    int late_rc = -1;

    if (use_samsung_ko) {
        if (access(KO_PATH, F_OK) == 0) {
            logline("BOOT insmod %s\n", KO_PATH);
            int irc = run_ctx(NULL, (char *[]){ KSUD_STAGE, "insmod", KO_PATH, NULL });
            logline("BOOT insmod rc=%d\n", irc);
            if (irc == 0) ko_loaded = 1;
        } else {
            logline("BOOT_FAIL missing %s\n", KO_PATH);
        }

        if (is_finasu) {
            /* FinaSU ksud detects KMI itself and does not accept --kmi. */
            late_rc = run_ctx(NULL, (char *[]){ KSUD_STAGE, "late-load",
                "--package-name", su_manager, NULL });
        } else {
            late_rc = run_ctx(NULL, (char *[]){ KSUD_STAGE, "late-load", "--kmi",
                detect_kmi(), "--package-name", su_manager, NULL });
            if (late_rc != 0 && ko_loaded) {
                late_rc = run_ctx(NULL, (char *[]){ KSUD_STAGE, "late-load",
                    "--package-name", su_manager, NULL });
            }
        }
    } else {
        /* v9: Samsung ksud carries its own compatible ko; late-load alone. */
        late_rc = run_ctx(NULL, (char *[]){ KSUD_STAGE, "late-load",
            "--package-name", su_manager, NULL });
    }
    logline("BOOT late-load rc=%d ko_loaded=%d\n", late_rc, ko_loaded);

    if (late_rc == 0 || ko_loaded) {
        if ((is_bakasu || is_finasu || is_nova || is_onesu) && access(MGR_APK, F_OK) == 0) {
            int drc = run_ctx(NULL, (char *[]){ KSUD_STAGE, "kernel", "dynamic-manager",
                "set-apk", MGR_APK, NULL });
            logline("BOOT dynamic-manager rc=%d\n", drc);
        }
        launch_manager(su_manager);
        logline("BOOT_OK flavor=%s manager=%s\n", flavor, su_manager);
        return 0;
    }

    logline("BOOT_FAIL late-load rc=%d flavor=%s\n", late_rc, flavor);
    return 1;
}
