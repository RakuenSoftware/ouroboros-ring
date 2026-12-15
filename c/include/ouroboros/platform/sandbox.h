/* sandbox.h: Linux user+mount+network namespace sandbox for subprocess execution. */
#ifndef OUROBOROS_PLATFORM_SANDBOX_H
#define OUROBOROS_PLATFORM_SANDBOX_H 1

#include <stddef.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C"
{
#endif

   typedef enum
   {
      OURO_SANDBOX_MODE_OFF = 0,
      OURO_SANDBOX_MODE_WORKSPACE_ONLY = 1,
      OURO_SANDBOX_MODE_ALLOWLIST = 2,
   } ouro_sandbox_mode_t;

#define OURO_SANDBOX_MAX_ALLOW_PATHS 16
#define OURO_SANDBOX_MAX_PATH_LEN    512

   typedef struct
   {
      ouro_sandbox_mode_t mode;
      char *const *child_environment;
      int child_environment_replace;
      int network_isolated;
      char allow_paths[OURO_SANDBOX_MAX_ALLOW_PATHS][OURO_SANDBOX_MAX_PATH_LEN];
      int allow_path_count;
   } ouro_sandbox_config_t;

   typedef void (*ouro_sandbox_audit_hook_fn)(const char *program, ouro_sandbox_mode_t mode,
                                              int network_isolated, const char *verdict,
                                              const char *reason);

   typedef void (*ouro_sandbox_bind_fn)(const char *sandbox_root, const char *abs_path);

   typedef struct
   {
      /* Called inside the child mount namespace to bind consumer-specific runtime paths. */
      void (*extra_binds)(const char *sandbox_root, ouro_sandbox_bind_fn bind_abs,
                          ouro_sandbox_bind_fn bind_parent, void *ctx);
      void *extra_binds_ctx;
      /* Called inside the child to install child_environment. NULL uses default overlay. */
      int (*install_env)(char *const *env, int replace);
      /* Called inside the child when !child_environment_replace to prepare PATH. */
      void (*prepare_child_path)(void);
      /* Temp directory prefix under /tmp (default "ouro-sandbox-"). */
      const char *tmp_prefix;
   } ouro_sandbox_hooks_t;

   void ouro_sandbox_set_hooks(const ouro_sandbox_hooks_t *hooks);
   void ouro_sandbox_set_audit_hook(ouro_sandbox_audit_hook_fn fn);
   void ouro_sandbox_set_available_override_for_test(int (*fn)(const char **reason));
   int ouro_sandbox_effective_mode(const ouro_sandbox_config_t *cfg);
   void ouro_sandbox_set_mode_override_for_test(int mode);

   int ouro_sandbox_detect_container(void);
   int ouro_sandbox_available(const char **reason);
   void ouro_sandbox_command_program(const char *cmd, char *out, size_t out_len);

   pid_t ouro_sandbox_exec(const ouro_sandbox_config_t *cfg, const char *cmd, int out_fd,
                           int err_fd, const char *workspace);
   pid_t ouro_sandbox_exec_with_readonly(const ouro_sandbox_config_t *cfg, const char *cmd,
                                         int out_fd, int err_fd, const char *workspace,
                                         const char *read_only_path, const char *write_path);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_PLATFORM_SANDBOX_H */
