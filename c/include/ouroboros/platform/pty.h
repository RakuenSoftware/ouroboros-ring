/*
 * ouroboros/platform/pty.h — Bounded POSIX PTY session multiplexer.
 *
 * Manages up to OURO_PTY_MAX_SESSIONS concurrent forkpty() child processes
 * with self-pipe wakeups, bounded async input buffering, TIOCSWINSZ resize
 * + SIGWINCH delivery, non-blocking poll() streaming with heartbeats, and
 * race-free setup/kill teardown.
 */
#ifndef OUROBOROS_PLATFORM_PTY_H
#define OUROBOROS_PLATFORM_PTY_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OURO_PTY_MAX_SESSIONS 16
#define OURO_PTY_INPUT_CAP    (64 * 1024)
#define OURO_PTY_HEARTBEAT_MS 15000

/* Optional cleanup hook called under slot teardown (e.g. to tear down tmux). */
typedef void (*ouro_pty_cleanup_fn)(void *ctx);

/* Stream output callback: return 0 to continue, non-zero to stop streaming. */
typedef int (*ouro_pty_data_fn)(const unsigned char *data, size_t len, void *ctx);

/* Heartbeat callback invoked every OURO_PTY_HEARTBEAT_MS when idle:
 * return 0 to continue, non-zero to stop streaming. */
typedef int (*ouro_pty_heartbeat_fn)(void *ctx);

/* Ensure a PTY session with `id` is running `shell_cmd` (via /bin/sh -c)
 * at initial size (rows, cols). If already live, returns 0 immediately.
 * Optional cleanup_fn(cleanup_ctx) is invoked if teardown happens (including
 * on kill or setup race). */
int ouro_pty_ensure(const char *id, const char *shell_cmd, int rows, int cols,
                    ouro_pty_cleanup_fn cleanup_fn, void *cleanup_ctx, char *err, size_t errn);

/* Enqueue input bytes for a live PTY session and wake the pump. */
int ouro_pty_input(const char *id, const unsigned char *data, size_t len);

/* Request a window resize (TIOCSWINSZ + SIGWINCH) on a live PTY session. */
int ouro_pty_resize(const char *id, int rows, int cols);

/* Run the blocking poll() stream pump for `id` until EOF, kill, or callback
 * returns non-zero. Only one streamer may own a session at a time. */
int ouro_pty_stream(const char *id, ouro_pty_data_fn on_data, ouro_pty_heartbeat_fn on_heartbeat,
                    void *ctx);

/* Terminate and free session `id` (safe to call concurrently with ensure/stream). */
void ouro_pty_kill(const char *id);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_PLATFORM_PTY_H */
