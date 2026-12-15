#include "ouroboros/connection/tcp_listener.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

struct ouro_tcp_listener {
    ouro_tcp_listener_config_t cfg;
    int listen_fd;
    int bound_port;
    volatile int running;
    pthread_t accept_thread;
    int accept_started;

    pthread_mutex_t mu;
    pthread_cond_t cv;
    int live;

    /* OURO_TCP_MODE_QUEUED_POOL state */
    pthread_t *workers;
    int workers_started;
    int *queue_fds;
    char (*queue_peers)[INET_ADDRSTRLEN];
    size_t queue_head;
    size_t queue_len;
    size_t queue_cap;
};

typedef struct {
    ouro_tcp_listener_t *l;
    int fd;
    char peer[INET_ADDRSTRLEN];
} detached_arg_t;

static void apply_socket_opts(const ouro_tcp_listener_config_t *cfg, int fd)
{
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    if (cfg->io_timeout_s > 0) {
        struct timeval tv = {.tv_sec = cfg->io_timeout_s, .tv_usec = 0};
        (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    }
    if (cfg->tcp_nodelay) {
        int one = 1;
        (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    }
}

static void slot_finished(ouro_tcp_listener_t *l)
{
    pthread_mutex_lock(&l->mu);
    if (l->live > 0)
        l->live--;
    pthread_cond_broadcast(&l->cv);
    pthread_mutex_unlock(&l->mu);
}

static void *detached_worker(void *raw)
{
    detached_arg_t arg = *(detached_arg_t *)raw;
    free(raw);
    arg.l->cfg.handler(arg.fd, arg.peer, arg.l->cfg.user_ctx);
    close(arg.fd);
    slot_finished(arg.l);
    return NULL;
}

static int spawn_detached_worker(ouro_tcp_listener_t *l, int fd, const char *peer)
{
    detached_arg_t *arg = malloc(sizeof(*arg));
    if (!arg)
        return -1;
    arg->l = l;
    arg->fd = fd;
    snprintf(arg->peer, sizeof(arg->peer), "%s", peer ? peer : "");

    pthread_attr_t attr;
    pthread_attr_t *attrp = NULL;
    int attr_init = pthread_attr_init(&attr) == 0;
    if (attr_init && l->cfg.worker_stack_size > 0) {
        if (pthread_attr_setstacksize(&attr, l->cfg.worker_stack_size) == 0)
            attrp = &attr;
    }

    pthread_t tid;
    int rc = pthread_create(&tid, attrp, detached_worker, arg);
    if (attr_init)
        pthread_attr_destroy(&attr);
    if (rc != 0) {
        free(arg);
        return -1;
    }
    pthread_detach(tid);
    return 0;
}

static void *pool_worker(void *raw)
{
    ouro_tcp_listener_t *l = (ouro_tcp_listener_t *)raw;
    for (;;) {
        pthread_mutex_lock(&l->mu);
        while (l->queue_len == 0 && l->running)
            pthread_cond_wait(&l->cv, &l->mu);
        if (l->queue_len == 0 && !l->running) {
            pthread_mutex_unlock(&l->mu);
            break;
        }
        int fd = l->queue_fds[l->queue_head];
        char peer[INET_ADDRSTRLEN];
        memcpy(peer, l->queue_peers[l->queue_head], sizeof(peer));
        l->queue_head = (l->queue_head + 1) % l->queue_cap;
        l->queue_len--;
        pthread_mutex_unlock(&l->mu);

        l->cfg.handler(fd, peer, l->cfg.user_ctx);
        close(fd);

        pthread_mutex_lock(&l->mu);
        if (l->live > 0)
            l->live--;
        pthread_mutex_unlock(&l->mu);
    }
    return NULL;
}

static int enqueue_conn(ouro_tcp_listener_t *l, int fd, const char *peer)
{
    int queued = 0;
    pthread_mutex_lock(&l->mu);
    if (l->running && l->live < l->cfg.max_workers && l->queue_len < l->queue_cap) {
        size_t tail = (l->queue_head + l->queue_len) % l->queue_cap;
        l->queue_fds[tail] = fd;
        snprintf(l->queue_peers[tail], INET_ADDRSTRLEN, "%s", peer ? peer : "");
        l->queue_len++;
        l->live++;
        queued = 1;
        pthread_cond_signal(&l->cv);
    }
    pthread_mutex_unlock(&l->mu);
    return queued ? 0 : -1;
}

static void *accept_loop(void *raw)
{
    ouro_tcp_listener_t *l = (ouro_tcp_listener_t *)raw;
    while (l->running) {
        if (l->cfg.mode == OURO_TCP_MODE_SLOT_PER_ACCEPT) {
            pthread_mutex_lock(&l->mu);
            while (l->running && l->live >= l->cfg.max_workers)
                pthread_cond_wait(&l->cv, &l->mu);
            if (!l->running) {
                pthread_mutex_unlock(&l->mu);
                break;
            }
            l->live++;
            pthread_mutex_unlock(&l->mu);
        }

        struct sockaddr_in addr;
        socklen_t addrlen = sizeof(addr);
        int fd = accept(l->listen_fd, (struct sockaddr *)&addr, &addrlen);
        if (fd < 0) {
            if (l->cfg.mode == OURO_TCP_MODE_SLOT_PER_ACCEPT)
                slot_finished(l);
            if (!l->running)
                break;
            if (errno == EINTR)
                continue;
            if (l->cfg.mode == OURO_TCP_MODE_SLOT_PER_ACCEPT)
                break;
            continue;
        }

        apply_socket_opts(&l->cfg, fd);
        char peer[INET_ADDRSTRLEN] = "";
        if (!inet_ntop(AF_INET, &addr.sin_addr, peer, sizeof(peer)))
            peer[0] = '\0';

        if (l->cfg.mode == OURO_TCP_MODE_SLOT_PER_ACCEPT) {
            if (spawn_detached_worker(l, fd, peer) != 0) {
                l->cfg.handler(fd, peer, l->cfg.user_ctx);
                close(fd);
                slot_finished(l);
            }
        } else {
            if (enqueue_conn(l, fd, peer) != 0)
                close(fd);
        }
    }
    return NULL;
}

ouro_tcp_listen_rc_t ouro_tcp_listener_start(const ouro_tcp_listener_config_t *cfg,
                                             ouro_tcp_listener_t **out)
{
    if (!cfg || !cfg->handler || !out || cfg->port < 0 || cfg->port > 65535)
        return OURO_TCP_LISTEN_ERROR;
    *out = NULL;

    ouro_tcp_listener_t *l = calloc(1, sizeof(*l));
    if (!l)
        return OURO_TCP_LISTEN_ERROR;
    l->cfg = *cfg;
    if (l->cfg.backlog <= 0)
        l->cfg.backlog = 64;
    if (l->cfg.max_workers <= 0)
        l->cfg.max_workers = 16;
    if (l->cfg.queue_cap <= 0)
        l->cfg.queue_cap = l->cfg.max_workers;
    l->listen_fd = -1;
    pthread_mutex_init(&l->mu, NULL);
    pthread_cond_init(&l->cv, NULL);

    ouro_tcp_listen_rc_t rc = OURO_TCP_LISTEN_ERROR;
    l->listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (l->listen_fd < 0)
        goto fail;
    fcntl(l->listen_fd, F_SETFD, FD_CLOEXEC);
    int opt = 1;
    (void)setsockopt(l->listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(l->cfg.bind_any ? INADDR_ANY : INADDR_LOOPBACK);
    sa.sin_port = htons((uint16_t)l->cfg.port);
    if (bind(l->listen_fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        if (errno == EADDRINUSE)
            rc = OURO_TCP_LISTEN_EADDRINUSE;
        goto fail;
    }
    if (listen(l->listen_fd, l->cfg.backlog) < 0)
        goto fail;

    struct sockaddr_in bound;
    socklen_t blen = sizeof(bound);
    if (getsockname(l->listen_fd, (struct sockaddr *)&bound, &blen) == 0)
        l->bound_port = ntohs(bound.sin_port);
    else
        l->bound_port = l->cfg.port;

    l->running = 1;

    if (l->cfg.mode == OURO_TCP_MODE_QUEUED_POOL) {
        l->queue_cap = (size_t)l->cfg.queue_cap;
        l->workers = calloc((size_t)l->cfg.max_workers, sizeof(pthread_t));
        l->queue_fds = calloc(l->queue_cap, sizeof(int));
        l->queue_peers = calloc(l->queue_cap, sizeof(*l->queue_peers));
        if (!l->workers || !l->queue_fds || !l->queue_peers)
            goto fail;

        pthread_attr_t attr;
        pthread_attr_t *attrp = NULL;
        int attr_init = pthread_attr_init(&attr) == 0;
        if (attr_init && l->cfg.worker_stack_size > 0) {
            if (pthread_attr_setstacksize(&attr, l->cfg.worker_stack_size) == 0)
                attrp = &attr;
        }
        for (int i = 0; i < l->cfg.max_workers; i++) {
            if (pthread_create(&l->workers[i], attrp, pool_worker, l) != 0) {
                if (attr_init)
                    pthread_attr_destroy(&attr);
                goto fail;
            }
            l->workers_started++;
        }
        if (attr_init)
            pthread_attr_destroy(&attr);
    }

    if (pthread_create(&l->accept_thread, NULL, accept_loop, l) != 0)
        goto fail;
    l->accept_started = 1;

    *out = l;
    return OURO_TCP_LISTEN_OK;

fail:
    ouro_tcp_listener_stop(l);
    return rc;
}

int ouro_tcp_listener_bound_port(const ouro_tcp_listener_t *l)
{
    return (l && l->running) ? l->bound_port : 0;
}

void ouro_tcp_listener_stats(ouro_tcp_listener_t *l, int *limit_out, int *live_out, int *queued_out)
{
    if (!l) {
        if (limit_out)
            *limit_out = 0;
        if (live_out)
            *live_out = 0;
        if (queued_out)
            *queued_out = 0;
        return;
    }
    pthread_mutex_lock(&l->mu);
    if (limit_out)
        *limit_out = l->cfg.max_workers;
    if (live_out)
        *live_out = l->live;
    if (queued_out)
        *queued_out = (int)l->queue_len;
    pthread_mutex_unlock(&l->mu);
}

void ouro_tcp_listener_stop(ouro_tcp_listener_t *l)
{
    if (!l)
        return;
    pthread_mutex_lock(&l->mu);
    l->running = 0;
    pthread_cond_broadcast(&l->cv);
    pthread_mutex_unlock(&l->mu);

    if (l->listen_fd >= 0) {
        shutdown(l->listen_fd, SHUT_RDWR);
        close(l->listen_fd);
        l->listen_fd = -1;
    }
    if (l->accept_started) {
        pthread_join(l->accept_thread, NULL);
        l->accept_started = 0;
    }
    if (l->cfg.mode == OURO_TCP_MODE_QUEUED_POOL) {
        pthread_mutex_lock(&l->mu);
        pthread_cond_broadcast(&l->cv);
        pthread_mutex_unlock(&l->mu);
        for (int i = 0; i < l->workers_started; i++)
            pthread_join(l->workers[i], NULL);
        l->workers_started = 0;
    } else {
        pthread_mutex_lock(&l->mu);
        while (l->live > 0)
            pthread_cond_wait(&l->cv, &l->mu);
        pthread_mutex_unlock(&l->mu);
    }

    free(l->workers);
    free(l->queue_fds);
    free(l->queue_peers);
    pthread_cond_destroy(&l->cv);
    pthread_mutex_destroy(&l->mu);
    free(l);
}
