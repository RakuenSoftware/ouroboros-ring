/* pty.c: bounded POSIX PTY session multiplexer. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "ouroboros/platform/pty.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#ifdef __APPLE__
#include <util.h>
#else
#include <pty.h>
#endif

#define OURO_PTY_READ_CHUNK 4096

typedef struct {
    int used;
    int ready;
    char id[128];
    int master_fd;
    pid_t pid;
    int wake_pipe[2];
    unsigned char *input;
    size_t input_len;
    int pend_rows, pend_cols;
    int resize_pending;
    int streaming;
    int killing;
    ouro_pty_cleanup_fn cleanup_fn;
    void *cleanup_ctx;
} pty_sess_t;

static pty_sess_t g_sessions[OURO_PTY_MAX_SESSIONS];
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;

static int find_locked(const char *id)
{
    for (int i = 0; i < OURO_PTY_MAX_SESSIONS; i++) {
        if (g_sessions[i].used && strcmp(g_sessions[i].id, id) == 0)
            return i;
    }
    return -1;
}

static int alloc_locked(void)
{
    for (int i = 0; i < OURO_PTY_MAX_SESSIONS; i++) {
        if (!g_sessions[i].used)
            return i;
    }
    return -1;
}

static void slot_free_locked(pty_sess_t *s)
{
    if (s->master_fd >= 0)
        close(s->master_fd);
    if (s->wake_pipe[0] >= 0)
        close(s->wake_pipe[0]);
    if (s->wake_pipe[1] >= 0)
        close(s->wake_pipe[1]);
    if (s->pid > 0) {
        kill(s->pid, SIGKILL);
        waitpid(s->pid, NULL, 0);
    }
    ouro_pty_cleanup_fn fn = s->cleanup_fn;
    void *ctx = s->cleanup_ctx;
    free(s->input);
    memset(s, 0, sizeof(*s));
    if (fn)
        fn(ctx);
}

int ouro_pty_ensure(const char *id, const char *shell_cmd, int rows, int cols,
                    ouro_pty_cleanup_fn cleanup_fn, void *cleanup_ctx, char *err, size_t errn)
{
    if (err && errn)
        err[0] = '\0';
    if (!id || !id[0] || !shell_cmd || !shell_cmd[0]) {
        if (err && errn)
            snprintf(err, errn, "missing session id or command");
        return -1;
    }

    pthread_mutex_lock(&g_lock);
    if (find_locked(id) >= 0) {
        pthread_mutex_unlock(&g_lock);
        return 0;
    }
    int idx = alloc_locked();
    if (idx < 0) {
        pthread_mutex_unlock(&g_lock);
        if (err && errn)
            snprintf(err, errn, "too many PTY sessions");
        return -1;
    }
    pty_sess_t *s = &g_sessions[idx];
    memset(s, 0, sizeof(*s));
    s->used = 1;
    s->master_fd = -1;
    s->wake_pipe[0] = s->wake_pipe[1] = -1;
    s->cleanup_fn = cleanup_fn;
    s->cleanup_ctx = cleanup_ctx;
    snprintf(s->id, sizeof(s->id), "%s", id);
    pthread_mutex_unlock(&g_lock);

    if (rows <= 0)
        rows = 50;
    if (cols <= 0)
        cols = 220;

    int wp[2];
    if (pipe(wp) != 0) {
        if (err && errn)
            snprintf(err, errn, "pipe failed");
        goto fail_unalloc;
    }
    fcntl(wp[0], F_SETFL, O_NONBLOCK);
    fcntl(wp[1], F_SETFL, O_NONBLOCK);

    struct winsize ws = {0};
    ws.ws_row = (unsigned short)rows;
    ws.ws_col = (unsigned short)cols;

    int master = -1;
    pid_t pid = forkpty(&master, NULL, NULL, &ws);
    if (pid < 0) {
        close(wp[0]);
        close(wp[1]);
        if (err && errn)
            snprintf(err, errn, "forkpty failed");
        goto fail_unalloc;
    }
    if (pid == 0) {
        execl("/bin/sh", "sh", "-c", shell_cmd, (char *)NULL);
        _exit(127);
    }

    pthread_mutex_lock(&g_lock);
    s->master_fd = master;
    s->pid = pid;
    s->wake_pipe[0] = wp[0];
    s->wake_pipe[1] = wp[1];
    s->pend_rows = rows;
    s->pend_cols = cols;
    if (s->killing) {
        slot_free_locked(s);
        pthread_mutex_unlock(&g_lock);
        if (err && errn)
            snprintf(err, errn, "session killed during setup");
        return -1;
    }
    s->ready = 1;
    pthread_mutex_unlock(&g_lock);
    return 0;

fail_unalloc:
    pthread_mutex_lock(&g_lock);
    slot_free_locked(s);
    pthread_mutex_unlock(&g_lock);
    return -1;
}

int ouro_pty_input(const char *id, const unsigned char *data, size_t len)
{
    if (!id || !data || len == 0)
        return -1;
    pthread_mutex_lock(&g_lock);
    int idx = find_locked(id);
    if (idx < 0 || !g_sessions[idx].ready) {
        pthread_mutex_unlock(&g_lock);
        return -1;
    }
    pty_sess_t *s = &g_sessions[idx];
    if (s->input_len + len > OURO_PTY_INPUT_CAP) {
        pthread_mutex_unlock(&g_lock);
        return -1;
    }
    unsigned char *grown = (unsigned char *)realloc(s->input, s->input_len + len);
    if (!grown) {
        pthread_mutex_unlock(&g_lock);
        return -1;
    }
    s->input = grown;
    memcpy(s->input + s->input_len, data, len);
    s->input_len += len;
    if (s->wake_pipe[1] >= 0) {
        ssize_t wr = write(s->wake_pipe[1], "x", 1);
        (void)wr;
    }
    pthread_mutex_unlock(&g_lock);
    return 0;
}

int ouro_pty_resize(const char *id, int rows, int cols)
{
    if (!id || rows <= 0 || cols <= 0)
        return -1;
    pthread_mutex_lock(&g_lock);
    int idx = find_locked(id);
    if (idx < 0 || !g_sessions[idx].ready) {
        pthread_mutex_unlock(&g_lock);
        return -1;
    }
    pty_sess_t *s = &g_sessions[idx];
    s->pend_rows = rows;
    s->pend_cols = cols;
    s->resize_pending = 1;
    if (s->wake_pipe[1] >= 0) {
        ssize_t wr = write(s->wake_pipe[1], "x", 1);
        (void)wr;
    }
    pthread_mutex_unlock(&g_lock);
    return 0;
}

static void pump_apply_locked(pty_sess_t *s)
{
    if (s->input_len > 0 && s->master_fd >= 0) {
        ssize_t w = write(s->master_fd, s->input, s->input_len);
        if (w > 0) {
            size_t rem = s->input_len - (size_t)w;
            if (rem > 0)
                memmove(s->input, s->input + w, rem);
            s->input_len = rem;
        }
    }
    if (s->resize_pending && s->master_fd >= 0) {
        struct winsize ws = {0};
        ws.ws_row = (unsigned short)s->pend_rows;
        ws.ws_col = (unsigned short)s->pend_cols;
        (void)ioctl(s->master_fd, TIOCSWINSZ, &ws);
        if (s->pid > 0)
            kill(s->pid, SIGWINCH);
        s->resize_pending = 0;
    }
}

int ouro_pty_stream(const char *id, ouro_pty_data_fn on_data, ouro_pty_heartbeat_fn on_heartbeat,
                    void *ctx)
{
    if (!id || !on_data)
        return -1;
    pthread_mutex_lock(&g_lock);
    int idx = find_locked(id);
    if (idx < 0 || !g_sessions[idx].ready || g_sessions[idx].streaming) {
        pthread_mutex_unlock(&g_lock);
        return -1;
    }
    pty_sess_t *s = &g_sessions[idx];
    s->streaming = 1;
    int master = s->master_fd;
    int wake = s->wake_pipe[0];
    pthread_mutex_unlock(&g_lock);

    unsigned char rbuf[OURO_PTY_READ_CHUNK];
    for (;;) {
        struct pollfd pfds[2];
        pfds[0].fd = master;
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        pfds[1].fd = wake;
        pfds[1].events = POLLIN;
        pfds[1].revents = 0;
        int pr = poll(pfds, 2, OURO_PTY_HEARTBEAT_MS);
        if (pr < 0) {
            if (errno == EINTR)
                continue;
            break;
        }

        pthread_mutex_lock(&g_lock);
        int killing = s->killing;
        pthread_mutex_unlock(&g_lock);
        if (killing)
            break;

        if (pr == 0) {
            if (on_heartbeat && on_heartbeat(ctx) != 0)
                break;
            continue;
        }

        if (pfds[1].revents & POLLIN) {
            char drain[256];
            while (read(wake, drain, sizeof(drain)) > 0)
                ;
            pthread_mutex_lock(&g_lock);
            pump_apply_locked(s);
            pthread_mutex_unlock(&g_lock);
        }

        if (pfds[0].revents & (POLLIN | POLLHUP)) {
            ssize_t n = read(master, rbuf, sizeof(rbuf));
            if (n <= 0)
                break;
            if (on_data(rbuf, (size_t)n, ctx) != 0)
                break;
        } else if (pfds[0].revents & POLLERR) {
            break;
        }
    }

    pthread_mutex_lock(&g_lock);
    s->streaming = 0;
    if (s->killing)
        slot_free_locked(s);
    pthread_mutex_unlock(&g_lock);
    return 0;
}

void ouro_pty_kill(const char *id)
{
    if (!id)
        return;
    pthread_mutex_lock(&g_lock);
    int idx = find_locked(id);
    if (idx < 0) {
        pthread_mutex_unlock(&g_lock);
        return;
    }
    pty_sess_t *s = &g_sessions[idx];
    if (!s->ready) {
        s->killing = 1;
        pthread_mutex_unlock(&g_lock);
        return;
    }
    if (s->streaming) {
        s->killing = 1;
        if (s->pid > 0)
            kill(s->pid, SIGKILL);
        if (s->wake_pipe[1] >= 0) {
            ssize_t wr = write(s->wake_pipe[1], "x", 1);
            (void)wr;
        }
        pthread_mutex_unlock(&g_lock);
        return;
    }
    slot_free_locked(s);
    pthread_mutex_unlock(&g_lock);
}
