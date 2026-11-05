/*
 * vsigd -- a tiny vehicle-signal resource manager for QNX OS 8.0.
 *
 * It registers /dev/vsig in the pathname space; any client that open()s and
 * read()s it gets the current signal values.  On QNX that read() is a
 * message sent to this process, which is why a security policy must allow
 * clients to connect to vsigd's channel.
 *
 * After it has attached its path, vsigd calls secpol_transition_type() to
 * switch to its derived "run" type, dropping start-up privileges such as
 * pathspace.  This is the pattern the QNX System Security Guide recommends.
 *
 * Built twice for the privdrift demo:
 *   VSIG_V2 undefined: release 1.0 (the reviewed baseline)
 *   VSIG_V2 defined:   a feature branch that adds hardware timestamps,
 *                      a debug node and an upload helper -- each of which
 *                      silently needs new privileges.
 */
#include <errno.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/dispatch.h>
#include <sys/iofunc.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <secpol/secpol.h>

static resmgr_connect_funcs_t connect_funcs;
static resmgr_io_funcs_t io_funcs;
static iofunc_attr_t vsig_attr;
static unsigned reads;

#ifdef VSIG_V2
#define HPET_BASE 0xFED00000u   /* x86 HPET registers (present on QEMU pc) */
#define HPET_PERIOD 0x04u       /* high half of GCAP_ID: tick period in fs */
static volatile uint32_t *hpet;
static iofunc_attr_t debug_attr;
static void run_upload_helper(void);
#endif

static int render(char *buf, size_t len, const iofunc_attr_t *which)
{
    unsigned speed = 40 + (reads * 7) % 60;
    int temp = 21 + (int)(reads % 5);
#ifdef VSIG_V2
    if (which == &debug_attr) {
        /* Reading the debug node also pushes a diagnostics upload. */
        run_upload_helper();
        return snprintf(buf, len, "reads=%u pid=%d upload=done\n", reads, getpid());
    }
    uint32_t period_fs = hpet ? hpet[HPET_PERIOD / 4] : 0;
    return snprintf(buf, len, "speed_kph=%u batt_temp_c=%d hpet_period_fs=%u\n", speed, temp, period_fs);
#else
    (void)which;
    return snprintf(buf, len, "speed_kph=%u batt_temp_c=%d\n", speed, temp);
#endif
}

static int vsig_read(resmgr_context_t *ctp, io_read_t *msg, RESMGR_OCB_T *vocb)
{
    iofunc_ocb_t *ocb = (iofunc_ocb_t *)vocb;
    int status = iofunc_read_verify(ctp, msg, ocb, NULL);
    if (status != EOK) {
        return status;
    }
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE) {
        return ENOSYS;
    }
    /* Render on the first read after open, serve the rest of that snapshot
     * on later reads.  The buffer is shared by all opens, which is fine for
     * the demo's one-reader-at-a-time clients but not for concurrent ones. */
    static char buf[160];
    static int n;
    if (ocb->offset == 0) {
        reads++;
        n = render(buf, sizeof buf, ocb->attr);
        if (n < 0) {
            n = 0;
            return EIO;
        }
    }
    off_t off = ocb->offset;
    size_t nbytes = 0;
    if (off < n) {
        nbytes = (size_t)(n - off);
        if (nbytes > msg->i.nbytes) {
            nbytes = msg->i.nbytes;
        }
    }
    _IO_SET_READ_NBYTES(ctp, nbytes);
    if (nbytes == 0) {
        return _RESMGR_NPARTS(0);
    }
    SETIOV(ctp->iov, buf + off, nbytes);
    ocb->offset += nbytes;
    return _RESMGR_NPARTS(1);
}

#ifdef VSIG_V2
static void run_upload_helper(void)
{
    /* Spawn the upload helper as a derived type so the policy can give it
     * its own privileges.  Without a policy this is a no-op. */
    posix_spawnattr_t sa;
    posix_spawnattr_init(&sa);
    secpol_posix_spawnattr_settypeid(NULL, &sa, "upload", 0);
    char *argv[] = { "vsig-upload", NULL };
    pid_t pid;
    int rc = posix_spawn(&pid, "/system/bin/vsig-upload", NULL, &sa, argv, NULL);
    posix_spawnattr_destroy(&sa);
    if (rc == 0) {
        waitpid(pid, NULL, 0);
    } else {
        fprintf(stderr, "vsigd: spawn vsig-upload: %s\n", strerror(rc));
    }
}
#endif

int main(int argc, char **argv)
{
    (void)argc; (void)argv;
    dispatch_t *dpp = dispatch_create_channel(-1, DISPATCH_FLAG_NOLOCK);
    if (dpp == NULL) {
        perror("vsigd: dispatch_create_channel");
        return EXIT_FAILURE;
    }
    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &connect_funcs, _RESMGR_IO_NFUNCS, &io_funcs);
    io_funcs.read = vsig_read;

    iofunc_attr_init(&vsig_attr, S_IFCHR | 0444, NULL, NULL);
    if (resmgr_attach(dpp, NULL, "/dev/vsig", _FTYPE_ANY, 0, &connect_funcs, &io_funcs, &vsig_attr) == -1) {
        perror("vsigd: resmgr_attach /dev/vsig");
        return EXIT_FAILURE;
    }
#ifdef VSIG_V2
    iofunc_attr_init(&debug_attr, S_IFCHR | 0444, NULL, NULL);
    if (resmgr_attach(dpp, NULL, "/dev/vsig-debug", _FTYPE_ANY, 0, &connect_funcs, &io_funcs, &debug_attr) == -1) {
        perror("vsigd: resmgr_attach /dev/vsig-debug");
    }
    void *p = mmap_device_memory(NULL, 0x1000, PROT_READ | PROT_NOCACHE, 0, HPET_BASE);
    if (p == MAP_FAILED) {
        perror("vsigd: mmap_device_memory HPET");
    } else {
        hpet = p;
    }
#endif

    /* Drop start-up privileges: switch to the derived "run" type. */
    if (secpol_transition_type(NULL, NULL, 0) != 0 && errno != ENOTSUP) {
        perror("vsigd: secpol_transition_type");
    }

    dispatch_context_t *ctp = dispatch_context_alloc(dpp);
    if (ctp == NULL) {
        perror("vsigd: dispatch_context_alloc");
        return EXIT_FAILURE;
    }
    for (;;) {
        dispatch_context_t *n = dispatch_block(ctp);
        if (n == NULL) {
            perror("vsigd: dispatch_block");
            continue;
        }
        ctp = n;
        dispatch_handler(ctp);
    }
}
