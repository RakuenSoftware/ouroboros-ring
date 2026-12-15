/* process.c: POSIX process spawning, bounded capture, and signal helpers. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <ouroboros/platform/process.h>

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif

#define OURO_EXEC_PIPE_DEFAULT_TIMEOUT_MS 120000
#define OURO_EXEC_PIPE_EXIT_GRACE_MS      2000

static long monotonic_ms(void)
{
   struct timespec ts;
   clock_gettime(CLOCK_MONOTONIC, &ts);
   return (long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int reap_bounded(pid_t pid, int budget_ms)
{
   long deadline = monotonic_ms() + budget_ms;
   for (;;)
   {
      pid_t w = waitpid(pid, NULL, WNOHANG);
      if (w == pid || w < 0)
         return 1;
      if (monotonic_ms() >= deadline)
         return 0;
      struct timespec ts = {.tv_sec = 0, .tv_nsec = 10 * 1000000L};
      nanosleep(&ts, NULL);
   }
}

pid_t ouro_spawn_daemon(const char *const argv[])
{
   if (!argv || !argv[0])
      return -1;

   pid_t pid = fork();
   if (pid < 0)
      return -1;

   if (pid > 0)
   {
      waitpid(pid, NULL, 0);
      return pid;
   }

   pid_t daemon_pid = fork();
   if (daemon_pid < 0)
      _exit(1);
   if (daemon_pid > 0)
      _exit(0);

   setsid();

   int devnull = open("/dev/null", O_RDWR);
   if (devnull >= 0)
   {
      dup2(devnull, STDIN_FILENO);
      dup2(devnull, STDOUT_FILENO);
      dup2(devnull, STDERR_FILENO);
      if (devnull > STDERR_FILENO)
         close(devnull);
   }

   execvp(argv[0], (char *const *)argv);
   _exit(127);
}

int ouro_exec_capture_cancellable(const char *cmd, char **out, size_t *out_len, int timeout_ms,
                                  ouro_process_cancel_fn_t cancel_fn, void *cancel_ctx)
{
   if (!cmd || !out)
      return -1;

   int pipefd[2];
   if (pipe(pipefd) < 0)
      return -1;

   pid_t pid = fork();
   if (pid < 0)
   {
      close(pipefd[0]);
      close(pipefd[1]);
      return -1;
   }

   if (pid == 0)
   {
      setpgid(0, 0);
      close(pipefd[0]);
      dup2(pipefd[1], STDOUT_FILENO);
      dup2(pipefd[1], STDERR_FILENO);
      close(pipefd[1]);
      execl("/bin/sh", "sh", "-c", cmd, (char *)NULL);
      _exit(127);
   }

   setpgid(pid, pid);
   close(pipefd[1]);

   if (timeout_ms > 0 || cancel_fn)
   {
      int flags = fcntl(pipefd[0], F_GETFL, 0);
      if (flags >= 0)
         fcntl(pipefd[0], F_SETFL, flags | O_NONBLOCK);
   }

   size_t cap = 4096;
   size_t len = 0;
   char *buf = malloc(cap);
   if (!buf)
   {
      close(pipefd[0]);
      kill(pid, SIGKILL);
      waitpid(pid, NULL, 0);
      return -1;
   }

   int timed_out = 0;
   int elapsed_ms = 0;
   const int poll_interval_ms = 10;
   const struct timespec poll_ts = {0, poll_interval_ms * 1000000L};

   for (;;)
   {
      if (len + 1024 > cap)
      {
         cap *= 2;
         char *tmp = realloc(buf, cap);
         if (!tmp)
            break;
         buf = tmp;
      }
      ssize_t n = read(pipefd[0], buf + len, cap - len - 1);
      if (n > 0)
      {
         len += (size_t)n;
         continue;
      }
      if (n == 0)
         break;
      if (errno == EAGAIN || errno == EWOULDBLOCK)
      {
         int status = 0;
         pid_t w = waitpid(pid, &status, WNOHANG);
         if (w > 0)
         {
            for (;;)
            {
               if (len + 1024 > cap)
               {
                  cap *= 2;
                  char *tmp = realloc(buf, cap);
                  if (!tmp)
                     break;
                  buf = tmp;
               }
               ssize_t r = read(pipefd[0], buf + len, cap - len - 1);
               if (r <= 0)
                  break;
               len += (size_t)r;
            }
            close(pipefd[0]);
            buf[len] = '\0';
            *out = buf;
            if (out_len)
               *out_len = len;
            return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
         }
         if (timeout_ms > 0 && elapsed_ms >= timeout_ms)
         {
            timed_out = 1;
            break;
         }
         if (cancel_fn && cancel_fn(cancel_ctx))
            break;
         nanosleep(&poll_ts, NULL);
         elapsed_ms += poll_interval_ms;
         continue;
      }
      break;
   }
   close(pipefd[0]);

   if (timed_out)
   {
      kill(-pid, SIGTERM);
      const struct timespec grace = {0, 100 * 1000000L};
      nanosleep(&grace, NULL);
      if (waitpid(pid, NULL, WNOHANG) == 0)
      {
         kill(-pid, SIGKILL);
         waitpid(pid, NULL, 0);
      }
      buf[len] = '\0';
      *out = buf;
      if (out_len)
         *out_len = len;
      return -1;
   }

   if (cancel_fn && cancel_fn(cancel_ctx))
   {
      kill(-pid, SIGTERM);
      const struct timespec grace = {0, 100 * 1000000L};
      nanosleep(&grace, NULL);
      if (waitpid(pid, NULL, WNOHANG) == 0)
      {
         kill(-pid, SIGKILL);
         waitpid(pid, NULL, 0);
      }
      buf[len] = '\0';
      *out = buf;
      if (out_len)
         *out_len = len;
      return -1;
   }

   int status = 0;
   waitpid(pid, &status, 0);
   buf[len] = '\0';
   *out = buf;
   if (out_len)
      *out_len = len;
   return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

int ouro_exec_capture(const char *cmd, char **out, size_t *out_len, int timeout_ms)
{
   return ouro_exec_capture_cancellable(cmd, out, out_len, timeout_ms, NULL, NULL);
}

int ouro_exec_pipe(const char *cmd, const char *input, size_t input_len, char **out,
                   size_t *out_len, int timeout_ms)
{
   if (!cmd || !out)
      return -1;

   int stdin_pipe[2];
   int stdout_pipe[2];
   if (pipe(stdin_pipe) < 0 || pipe(stdout_pipe) < 0)
      return -1;

   pid_t pid = fork();
   if (pid < 0)
   {
      close(stdin_pipe[0]);
      close(stdin_pipe[1]);
      close(stdout_pipe[0]);
      close(stdout_pipe[1]);
      return -1;
   }

   if (pid == 0)
   {
      setpgid(0, 0);
      close(stdin_pipe[1]);
      close(stdout_pipe[0]);
      dup2(stdin_pipe[0], STDIN_FILENO);
      dup2(stdout_pipe[1], STDOUT_FILENO);
      dup2(stdout_pipe[1], STDERR_FILENO);
      close(stdin_pipe[0]);
      close(stdout_pipe[1]);
      execl("/bin/sh", "sh", "-c", cmd, (char *)NULL);
      _exit(127);
   }

   setpgid(pid, pid);
   close(stdin_pipe[0]);
   close(stdout_pipe[1]);

   struct sigaction old_pipe, ignore_pipe;
   memset(&ignore_pipe, 0, sizeof(ignore_pipe));
   ignore_pipe.sa_handler = SIG_IGN;
   sigemptyset(&ignore_pipe.sa_mask);
   int restore_pipe = sigaction(SIGPIPE, &ignore_pipe, &old_pipe) == 0;

   if (input && input_len > 0)
   {
      size_t off = 0;
      while (off < input_len)
      {
         ssize_t n = write(stdin_pipe[1], input + off, input_len - off);
         if (n <= 0)
            break;
         off += (size_t)n;
      }
   }
   close(stdin_pipe[1]);

   if (restore_pipe)
      sigaction(SIGPIPE, &old_pipe, NULL);

   size_t cap = 4096;
   size_t len = 0;
   char *buf = malloc(cap);
   if (!buf)
   {
      close(stdout_pipe[0]);
      kill(pid, SIGKILL);
      waitpid(pid, NULL, 0);
      return -1;
   }

   const int effective_timeout = timeout_ms > 0 ? timeout_ms : OURO_EXEC_PIPE_DEFAULT_TIMEOUT_MS;
   struct timespec start_ts;
   clock_gettime(CLOCK_MONOTONIC, &start_ts);
   int timed_out = 0;
   for (;;)
   {
      struct timespec now_ts;
      clock_gettime(CLOCK_MONOTONIC, &now_ts);
      long elapsed_ms = (now_ts.tv_sec - start_ts.tv_sec) * 1000 +
                        (now_ts.tv_nsec - start_ts.tv_nsec) / 1000000;
      long remaining = (long)effective_timeout - elapsed_ms;
      if (remaining <= 0)
      {
         timed_out = 1;
         break;
      }
      struct pollfd pfd = {.fd = stdout_pipe[0], .events = POLLIN};
      int pr = poll(&pfd, 1, (int)(remaining > 1000 ? 1000 : remaining));
      if (pr < 0)
      {
         if (errno == EINTR)
            continue;
         break;
      }
      if (pr == 0)
         continue;
      ssize_t n = read(stdout_pipe[0], buf + len, cap - len - 1);
      if (n <= 0)
         break;
      len += (size_t)n;
      if (len + 1024 > cap)
      {
         cap *= 2;
         char *tmp = realloc(buf, cap);
         if (!tmp)
            break;
         buf = tmp;
      }
   }
   close(stdout_pipe[0]);
   buf[len] = '\0';

   if (timed_out)
   {
      kill(-pid, SIGKILL);
      kill(pid, SIGKILL);
      waitpid(pid, NULL, 0);
      free(buf);
      *out = NULL;
      if (out_len)
         *out_len = 0;
      return -1;
   }

   int status = 0;
   int reaped = 0;
   for (int waited_ms = 0; waited_ms < OURO_EXEC_PIPE_EXIT_GRACE_MS; waited_ms += 20)
   {
      pid_t r = waitpid(pid, &status, WNOHANG);
      if (r == pid)
      {
         reaped = 1;
         break;
      }
      if (r < 0)
         break;
      struct timespec nap = {.tv_sec = 0, .tv_nsec = 20 * 1000000L};
      nanosleep(&nap, NULL);
   }
   if (!reaped)
   {
      kill(-pid, SIGKILL);
      kill(pid, SIGKILL);
      waitpid(pid, &status, 0);
      free(buf);
      *out = NULL;
      if (out_len)
         *out_len = 0;
      return -1;
   }

   *out = buf;
   if (out_len)
      *out_len = len;
   return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

int ouro_exec_capture_argv(const char *const argv[], const char *cwd, char *const envp[],
                           char **out_buf, size_t max_out, int timeout_ms, int inherit_fd,
                           int target_fd)
{
   if (!out_buf)
      return -1;
   *out_buf = NULL;
   if (!argv || !argv[0])
      return -1;

   int pipefd[2];
   if (pipe(pipefd) != 0)
      return -1;

   pid_t pid = fork();
   if (pid < 0)
   {
      close(pipefd[0]);
      close(pipefd[1]);
      return -1;
   }

   if (pid == 0)
   {
      sigset_t empty;
      sigemptyset(&empty);
      sigprocmask(SIG_SETMASK, &empty, NULL);
      if (cwd && cwd[0] && chdir(cwd) != 0)
         _exit(127);
      close(pipefd[0]);
      dup2(pipefd[1], STDOUT_FILENO);
      dup2(pipefd[1], STDERR_FILENO);
      close(pipefd[1]);
      if (inherit_fd >= 0 && target_fd >= 0)
      {
         if (inherit_fd != target_fd)
         {
            if (dup2(inherit_fd, target_fd) < 0)
               _exit(127);
         }
         else if (fcntl(target_fd, F_SETFD, 0) < 0)
         {
            _exit(127);
         }
      }
      if (envp)
      {
         extern char **environ;
         environ = (char **)envp;
      }
      execvp(argv[0], (char *const *)argv);
      _exit(127);
   }

   close(pipefd[1]);

   char *buf = malloc(max_out + 1);
   if (!buf)
   {
      close(pipefd[0]);
      kill(pid, SIGKILL);
      waitpid(pid, NULL, 0);
      return -1;
   }

   long deadline = (timeout_ms > 0) ? monotonic_ms() + timeout_ms : 0;
   int timed_out = 0;
   size_t total = 0;
   while (total < max_out)
   {
      int wait_ms = -1;
      if (deadline)
      {
         long remaining = deadline - monotonic_ms();
         if (remaining <= 0)
         {
            timed_out = 1;
            break;
         }
         wait_ms = (remaining > INT_MAX) ? INT_MAX : (int)remaining;
      }
      struct pollfd pfd = {.fd = pipefd[0], .events = POLLIN};
      int pr = poll(&pfd, 1, wait_ms);
      if (pr == 0)
      {
         timed_out = 1;
         break;
      }
      if (pr < 0)
      {
         if (errno == EINTR)
            continue;
         break;
      }
      if (!(pfd.revents & (POLLIN | POLLHUP | POLLERR)))
         continue;
      ssize_t n = read(pipefd[0], buf + total, max_out - total);
      if (n < 0)
      {
         if (errno == EINTR)
            continue;
         break;
      }
      if (n == 0)
         break;
      total += (size_t)n;
   }
   close(pipefd[0]);
   buf[total] = '\0';
   *out_buf = buf;

   if (timed_out)
   {
      kill(pid, SIGKILL);
      reap_bounded(pid, 2000);
      return OURO_EXEC_TIMEOUT;
   }

   int status = 0;
   if (deadline)
   {
      for (;;)
      {
         pid_t w = waitpid(pid, &status, WNOHANG);
         if (w == pid)
            break;
         if (w < 0)
            return -1;
         if (monotonic_ms() >= deadline)
         {
            kill(pid, SIGKILL);
            reap_bounded(pid, 2000);
            return OURO_EXEC_TIMEOUT;
         }
         struct timespec ts = {.tv_sec = 0, .tv_nsec = 10 * 1000000L};
         nanosleep(&ts, NULL);
      }
   }
   else
   {
      waitpid(pid, &status, 0);
   }
   return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

int ouro_get_exe_path(char *buf, size_t size)
{
   if (!buf || size == 0)
      return -1;
#if defined(__linux__)
   ssize_t len = readlink("/proc/self/exe", buf, size - 1);
   if (len <= 0)
      return -1;
   buf[len] = '\0';
   return 0;
#elif defined(__APPLE__)
   uint32_t cap = (uint32_t)size;
   if (_NSGetExecutablePath(buf, &cap) != 0)
      return -1;
   return 0;
#else
   (void)buf;
   (void)size;
   return -1;
#endif
}

int ouro_setenv(const char *name, const char *value)
{
   if (!name)
      return -1;
   return setenv(name, value ? value : "", 1);
}

unsigned int ouro_getuid(void)
{
   return (unsigned int)getuid();
}

void ouro_signal_term(ouro_signal_handler_t handler)
{
   signal(SIGTERM, handler);
}

void ouro_signal_int(ouro_signal_handler_t handler)
{
   signal(SIGINT, handler);
}

int ouro_signal_send_term(int pid)
{
   return kill(pid, SIGTERM);
}

int ouro_spawn_detached_shell(const char *cmd)
{
   if (!cmd || !cmd[0])
      return -1;
   pid_t pid = fork();
   if (pid < 0)
      return -1;
   if (pid > 0)
   {
      waitpid(pid, NULL, 0);
      return 0;
   }
   pid_t worker = fork();
   if (worker < 0)
      _exit(1);
   if (worker > 0)
      _exit(0);
   setsid();
   int devnull = open("/dev/null", O_RDWR);
   if (devnull >= 0)
   {
      dup2(devnull, STDIN_FILENO);
      dup2(devnull, STDOUT_FILENO);
      dup2(devnull, STDERR_FILENO);
      if (devnull > STDERR_FILENO)
         close(devnull);
   }
   execl("/bin/sh", "sh", "-c", cmd, (char *)NULL);
   _exit(127);
}
