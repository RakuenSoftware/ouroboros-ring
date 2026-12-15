/* path.h: portable path and filesystem utilities. */
#ifndef OUROBOROS_PLATFORM_PATH_H
#define OUROBOROS_PLATFORM_PATH_H 1

#include <stddef.h>

#ifdef __cplusplus
extern "C"
{
#endif

   /* Returns the user's home directory (caller must not free).
    * POSIX: $HOME. Windows: %USERPROFILE%. */
   const char *ouro_home_dir(void);

   /* Returns the native path separator ('/' on POSIX, '\\' on Windows). */
   char ouro_path_sep(void);

   /* Existing-path containment after filesystem symlink/junction resolution.
    * Returns 1 if |path| lies within the existing directory |root|, 0 on
    * refusal or error. */
   int ouro_path_is_beneath(const char *root, const char *path);

   /* Create all directories in |path| (like mkdir -p). Returns 0 or -1. */
   int ouro_mkdir_p(const char *path, int mode);

   /* Portable unlink. Returns 0 on success, -1 on error. */
   int ouro_unlink(const char *path);

   /* Set permissions on a path (chmod on POSIX; no-op on Windows). */
   int ouro_set_permissions(const char *path, int mode);

   /* Get parent process ID. */
   int ouro_getppid(void);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_PLATFORM_PATH_H */
