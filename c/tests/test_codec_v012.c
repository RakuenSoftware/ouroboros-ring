#include "ouroboros/codec/schedule.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
   struct tm tm = {0};
   tm.tm_year = 126;
   tm.tm_mon = 0;
   tm.tm_mday = 15;
   tm.tm_hour = 14;
   tm.tm_min = 30;
   tm.tm_wday = 4;

   assert(ouro_cron_matches("30 14 15 1 *", &tm) == 1);
   assert(ouro_cron_matches("*/15 * * * *", &tm) == 1);
   assert(ouro_cron_matches("0 14 * * *", &tm) == 0);
   assert(ouro_cron_matches("bad", &tm) == -1);
   assert(ouro_interval_schedule_matches("every 30m", &tm) == 1);
   assert(ouro_schedule_matches("every 10m", &tm) == 1);
   printf("test_codec_v012: PASS\n");
   return 0;
}
