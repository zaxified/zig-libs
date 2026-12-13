// SPDX-License-Identifier: MIT
//
// noracle -- libseccomp's user-notification API as a peer for
// `tools/notif_interop.zig`.
//
// Written against libseccomp's public API only (seccomp.h and the man pages
// seccomp_notify_alloc(3), seccomp_notify_receive(3), seccomp_notify_respond(3),
// seccomp_notify_id_valid(3), seccomp_notify_fd(3)); libseccomp's source is
// LGPL-2.1 and was not read. Links the system libseccomp (`-lseccomp`).
//
// Modes, driven by the Zig program; every answer is a line on stdout:
//
//   noracle sizes
//       "SIZES notif=N resp=N data=N act=0xHHHHHHHH": the UAPI struct sizes this
//       header was compiled with and SCMP_ACT_NOTIFY's word.
//
//   noracle target
//       The TARGET side: a libseccomp filter that notifies getppid(), loaded
//       here. Prints "FD n" (seccomp_notify_fd), then calls getppid(1,..,6) --
//       which waits for a supervisor -- and prints "RC value" (or "RC -errno").
//
//   noracle super PID FD
//       The SUPERVISOR side, for the listener descriptor FD of process PID
//       (taken with pidfd_getfd). Prints "RECV rc=.. id_valid=.. nr=.. pid=..
//       arch=0x.. args=a0,a1,..,a5", then reads ONE command line on stdin:
//         value N | errno N | continue     answer, then print
//                                          "RESPOND rc=..", "VALID_AFTER n" and
//                                          (a second answer) "RESPOND2 rc=.. errno=..";
//                                          libseccomp reports a failed ioctl as
//                                          -ECANCELED with the cause in errno
//         dead                             wait for the next line ("go"), then
//                                          print "VALID_DEAD n" and "RESPOND_DEAD rc=.. errno=.."
//                                          (the target was killed in between)

#define _GNU_SOURCE
#include <seccomp.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void die(const char *what) {
    fprintf(stderr, "noracle: %s (errno %d)\n", what, errno);
    exit(2);
}

static void line(char *buf, size_t n) {
    if (!fgets(buf, (int)n, stdin)) exit(0);
}

static int do_target(void) {
    scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_ALLOW);
    if (!ctx) die("seccomp_init");
    if (seccomp_rule_add(ctx, SCMP_ACT_NOTIFY, SCMP_SYS(getppid), 0) != 0) die("rule_add");
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) die("no_new_privs");
    // The supervisor is not an ancestor: let it take the descriptor.
    if (prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0) != 0) die("ptracer");
    if (seccomp_load(ctx) != 0) die("seccomp_load");
    int fd = seccomp_notify_fd(ctx);
    if (fd < 0) die("notify_fd");
    printf("FD %d\n", fd);
    fflush(stdout);
    long rc = syscall(SYS_getppid, 1L, 2L, 3L, 4L, 5L, 6L);
    if (rc < 0) rc = -errno;
    printf("RC %ld\n", rc);
    fflush(stdout);
    return 0;
}

static int do_super(int pid, int fd) {
    int pidfd = (int)syscall(SYS_pidfd_open, pid, 0);
    if (pidfd < 0) die("pidfd_open");
    int lfd = (int)syscall(SYS_pidfd_getfd, pidfd, fd, 0);
    if (lfd < 0) die("pidfd_getfd");
    struct seccomp_notif *req = NULL;
    struct seccomp_notif_resp *resp = NULL;
    if (seccomp_notify_alloc(&req, &resp) != 0) die("notify_alloc");

    int rc = seccomp_notify_receive(lfd, req);
    int valid = rc == 0 ? seccomp_notify_id_valid(lfd, req->id) : -1;
    printf("RECV rc=%d id_valid=%d nr=%d pid=%u arch=0x%x args=%llu,%llu,%llu,%llu,%llu,%llu\n", rc, valid,
           req->data.nr, req->pid, req->data.arch, (unsigned long long)req->data.args[0],
           (unsigned long long)req->data.args[1], (unsigned long long)req->data.args[2],
           (unsigned long long)req->data.args[3], (unsigned long long)req->data.args[4],
           (unsigned long long)req->data.args[5]);
    fflush(stdout);
    if (rc != 0) return 0;

    char cmd[64];
    line(cmd, sizeof cmd);
    if (strncmp(cmd, "dead", 4) == 0) {
        line(cmd, sizeof cmd); // "go": the target has been killed and reaped
        printf("VALID_DEAD %d\n", seccomp_notify_id_valid(lfd, req->id));
        resp->id = req->id;
        resp->val = 0;
        resp->error = 0;
        resp->flags = 0;
        errno = 0;
        int drc = seccomp_notify_respond(lfd, resp);
        printf("RESPOND_DEAD rc=%d errno=%d\n", drc, errno);
        fflush(stdout);
        return 0;
    }
    resp->id = req->id;
    resp->val = 0;
    resp->error = 0;
    resp->flags = 0;
    long n = 0;
    if (sscanf(cmd, "value %ld", &n) == 1) {
        resp->val = n;
    } else if (sscanf(cmd, "errno %ld", &n) == 1) {
        resp->error = (int32_t)-n;
    } else if (strncmp(cmd, "continue", 8) == 0) {
        resp->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
    } else {
        die("unknown command");
    }
    printf("RESPOND rc=%d\n", seccomp_notify_respond(lfd, resp));
    fflush(stdout);
    // The target may need a moment to leave the call; the answer is final either way.
    usleep(100 * 1000);
    printf("VALID_AFTER %d\n", seccomp_notify_id_valid(lfd, req->id));
    errno = 0;
    int rc2 = seccomp_notify_respond(lfd, resp);
    printf("RESPOND2 rc=%d errno=%d\n", rc2, errno);
    fflush(stdout);
    seccomp_notify_free(req, resp);
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "sizes") == 0) {
        printf("SIZES notif=%zu resp=%zu data=%zu act=0x%x\n", sizeof(struct seccomp_notif),
               sizeof(struct seccomp_notif_resp), sizeof(struct seccomp_data), (unsigned)SCMP_ACT_NOTIFY);
        return 0;
    }
    if (argc >= 2 && strcmp(argv[1], "target") == 0) return do_target();
    if (argc >= 4 && strcmp(argv[1], "super") == 0) return do_super(atoi(argv[2]), atoi(argv[3]));
    fprintf(stderr, "usage: noracle sizes | target | super PID FD\n");
    return 2;
}
