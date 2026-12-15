/* hardware.h: local and remote (SSH) NVIDIA/AMD GPU inventory probe (POSIX). */
#ifndef OUROBOROS_PLATFORM_HARDWARE_H
#define OUROBOROS_PLATFORM_HARDWARE_H 1

#include <stddef.h>

#ifdef __cplusplus
extern "C"
{
#endif

#define OURO_HARDWARE_MAX_GPUS 16

   typedef struct
   {
      int index;
      char name[128];
      char vendor[32];
      int vram_mb;
   } ouro_hardware_gpu_t;

   typedef struct
   {
      int count;
      ouro_hardware_gpu_t gpus[OURO_HARDWARE_MAX_GPUS];
      char error[256];
   } ouro_hardware_gpu_list_t;

   /* Single-quote-free shell probe emitting "<index>, <name>, <vram_mb>, <vendor>" CSV. */
   extern const char *const OURO_HARDWARE_GPU_PROBE_CMD;

   int ouro_hardware_parse_gpu_csv_list(const char *csv, const char *vendor_hint,
                                        ouro_hardware_gpu_list_t *out);
   int ouro_hardware_list_local(ouro_hardware_gpu_list_t *out);
   int ouro_hardware_list_remote(const char *ssh_bin, const char *ssh_target, int port,
                                 ouro_hardware_gpu_list_t *out);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_PLATFORM_HARDWARE_H */
