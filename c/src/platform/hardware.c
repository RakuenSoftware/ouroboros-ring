#include "ouroboros/platform/hardware.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

const char *const OURO_HARDWARE_GPU_PROBE_CMD =
    "out=$(nvidia-smi --query-gpu=index,name,memory.total --format=csv,noheader,nounits "
    "2>/dev/null); "
    "if [ -n \"$out\" ]; then echo \"$out\" | awk 'NF{print $0\", nvidia\"}'; else "
    "i=0; for d in /sys/class/drm/card[0-9]*; do "
    "[ -e \"$d/device/vendor\" ] || continue; "
    "[ \"$(cat \"$d/device/vendor\" 2>/dev/null)\" = \"0x1002\" ] || continue; "
    "n=$(cat \"$d/device/product_name\" 2>/dev/null); [ -n \"$n\" ] || n=\"AMD GPU\"; "
    "b=$(cat \"$d/device/mem_info_vram_total\" 2>/dev/null); [ -n \"$b\" ] || b=0; "
    "printf \"%s, %s, %s, amd\\n\" \"$i\" \"$n\" \"$((b/1048576))\"; "
    "i=$((i+1)); done; fi";

static char *trim_ws(char *s)
{
   while (*s && isspace((unsigned char)*s))
      s++;
   size_t len = strlen(s);
   while (len > 0 && isspace((unsigned char)s[len - 1]))
      s[--len] = '\0';
   return s;
}

int ouro_hardware_parse_gpu_csv_list(const char *csv, const char *vendor_hint,
                                     ouro_hardware_gpu_list_t *out)
{
   if (!out)
      return 0;
   memset(out, 0, sizeof(*out));
   if (!csv)
      return 0;

   char buf[8192];
   snprintf(buf, sizeof(buf), "%s", csv);
   char *saveptr = NULL;
   char *line = strtok_r(buf, "\r\n", &saveptr);
   while (line && out->count < OURO_HARDWARE_MAX_GPUS)
   {
      char *first = strchr(line, ',');
      char *vend_c = strrchr(line, ',');
      if (first && vend_c && vend_c > first)
      {
         *vend_c = '\0';
         char *vendor = trim_ws(vend_c + 1);
         char *vram_c = strrchr(line, ',');
         if (vram_c && vram_c > first)
         {
            *vram_c = '\0';
            char *vram = trim_ws(vram_c + 1);
            *first = '\0';
            char *idx = trim_ws(line);
            char *name = trim_ws(first + 1);
            char *e = NULL;
            long mb = strtol(vram, &e, 10);
            if (mb > 0 && mb <= 1024L * 1024L && name[0])
            {
               ouro_hardware_gpu_t *g = &out->gpus[out->count++];
               g->index = (int)strtol(idx, NULL, 10);
               g->vram_mb = (int)mb;
               snprintf(g->name, sizeof(g->name), "%s", name);
               const char *v =
                   (vendor && vendor[0]) ? vendor : (vendor_hint ? vendor_hint : "unknown");
               snprintf(g->vendor, sizeof(g->vendor), "%s", v);
            }
         }
      }
      line = strtok_r(NULL, "\r\n", &saveptr);
   }
   return out->count;
}

static int read_stream_gpus(FILE *fp, ouro_hardware_gpu_list_t *out)
{
   char csv[8192] = {0};
   size_t pos = 0;
   while (pos + 1 < sizeof(csv) && fgets(csv + pos, (int)(sizeof(csv) - pos), fp))
      pos = strlen(csv);
   return ouro_hardware_parse_gpu_csv_list(csv, NULL, out);
}

int ouro_hardware_list_local(ouro_hardware_gpu_list_t *out)
{
   if (!out)
      return 0;
   memset(out, 0, sizeof(*out));
   FILE *fp = popen(OURO_HARDWARE_GPU_PROBE_CMD, "r");
   if (!fp)
   {
      snprintf(out->error, sizeof(out->error), "could not run local GPU probe");
      return 0;
   }
   read_stream_gpus(fp, out);
   pclose(fp);
   return out->count;
}

static int ssh_target_ok(const char *t)
{
   if (!t || !t[0] || strlen(t) >= 256)
      return 0;
   for (const char *p = t; *p; p++)
      if (!isalnum((unsigned char)*p) && !strchr("@._-:", *p))
         return 0;
   return 1;
}

int ouro_hardware_list_remote(const char *ssh_bin, const char *ssh_target, int port,
                              ouro_hardware_gpu_list_t *out)
{
   if (!out)
      return 0;
   memset(out, 0, sizeof(*out));
   if (!ssh_target_ok(ssh_target))
   {
      snprintf(out->error, sizeof(out->error), "invalid ssh target");
      return 0;
   }
   const char *bin = (ssh_bin && ssh_bin[0]) ? ssh_bin : "ssh";
   char port_flag[24] = "";
   if (port > 0)
      snprintf(port_flag, sizeof(port_flag), "-p %d ", port);

   char cmd[9216];
   snprintf(cmd, sizeof(cmd),
            "%s -o BatchMode=yes -o ConnectTimeout=8 -o StrictHostKeyChecking=accept-new %s%s '%s'",
            bin, port_flag, ssh_target, OURO_HARDWARE_GPU_PROBE_CMD);
   FILE *fp = popen(cmd, "r");
   if (!fp)
   {
      snprintf(out->error, sizeof(out->error), "could not launch ssh to %s", ssh_target);
      return 0;
   }
   read_stream_gpus(fp, out);
   int rc = pclose(fp);
   if (out->count == 0 && rc != 0)
      snprintf(out->error, sizeof(out->error), "ssh probe of %s failed (unreachable or auth)",
               ssh_target);
   return out->count;
}
