#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "ouroboros/platform/tcp_forwarder.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#define OURO_FWD_DEFAULT_MAX_CHILDREN    256
#define OURO_FWD_DEFAULT_IDLE_TIMEOUT_MS 300000

static volatile sig_atomic_t g_fwd_children = 0;

static void reap_children(int sig)
{
    (void)sig;
    int saved = errno;
    while (waitpid(-1, NULL, WNOHANG) > 0) {
        if (g_fwd_children > 0)
            g_fwd_children--;
    }
    errno = saved;
}

static int write_all(int fd, const char *p, size_t n)
{
    size_t off = 0;
    while (off < n) {
        ssize_t w = write(fd, p + off, n - off);
        if (w < 0 && errno == EINTR)
            continue;
        if (w <= 0)
            return -1;
        off += (size_t)w;
    }
    return 0;
}

static void pump(int a, int b, int idle_timeout_ms)
{
    struct pollfd pf[2];
    pf[0].fd = a;
    pf[1].fd = b;
    char buf[65536];
    for (;;) {
        pf[0].events = pf[1].events = POLLIN;
        pf[0].revents = pf[1].revents = 0;
        if (poll(pf, 2, idle_timeout_ms) <= 0)
            return;
        for (int i = 0; i < 2; i++) {
            if (pf[i].revents & (POLLIN | POLLHUP | POLLERR)) {
                int src = i == 0 ? a : b;
                int dst = i == 0 ? b : a;
                ssize_t n = read(src, buf, sizeof(buf));
                if (n <= 0)
                    return;
                if (write_all(dst, buf, (size_t)n) != 0)
                    return;
            }
        }
    }
}

static int connect_uds(const char *path)
{
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

int ouro_tcp_forwarder_run(const ouro_tcp_forwarder_config_t *cfg)
{
    if (!cfg || !cfg->uds_path || !cfg->uds_path[0] ||
        cfg->listen_port <= 0 || cfg->listen_port >= 65536)
        return 1;

    int max_children = cfg->max_children > 0 ? cfg->max_children : OURO_FWD_DEFAULT_MAX_CHILDREN;
    int idle_ms = cfg->idle_timeout_ms > 0 ? cfg->idle_timeout_ms : OURO_FWD_DEFAULT_IDLE_TIMEOUT_MS;

    signal(SIGCHLD, reap_children);
    signal(SIGPIPE, SIG_IGN);

    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) {
        perror("socket");
        return 1;
    }
    int one = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons((uint16_t)cfg->listen_port);
    if (bind(lfd, (struct sockaddr *)&a, sizeof(a)) != 0 || listen(lfd, 64) != 0) {
        perror("bind/listen");
        close(lfd);
        return 1;
    }

    for (;;) {
        int c = accept(lfd, NULL, NULL);
        if (c < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (g_fwd_children >= max_children) {
            close(c);
            continue;
        }
        sigset_t chld, prev;
        sigemptyset(&chld);
        sigaddset(&chld, SIGCHLD);
        sigprocmask(SIG_BLOCK, &chld, &prev);
        pid_t pid = fork();
        if (pid == 0) {
            sigprocmask(SIG_SETMASK, &prev, NULL);
            close(lfd);
            int u = connect_uds(cfg->uds_path);
            if (u >= 0) {
                pump(c, u, idle_ms);
                close(u);
            }
            close(c);
            _exit(0);
        }
        if (pid > 0)
            g_fwd_children++;
        sigprocmask(SIG_SETMASK, &prev, NULL);
        close(c);
    }
    close(lfd);
    return 0;
}
