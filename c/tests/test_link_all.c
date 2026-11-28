#include <ouroboros/codec/base64.h>
#include <ouroboros/connection/control.h>
#include <ouroboros/host.h>
#include <ouroboros/region.h>

#include <assert.h>
#include <stdio.h>

int main(void)
{
   ouro_io_control_t io_ctrl;
   assert(ouro_io_control_init_timeout(&io_ctrl, 1000, 50, NULL, NULL) == OURO_OK);
   assert(ouro_codec_base64_capacity(3, OURO_BASE64_STANDARD) == 5);
   assert(ouro_host_create(NULL, NULL, NULL, NULL) != OURO_HOST_OK);
   puts("test_link_all: ring, codec, and connection headers and archives link cleanly together");
   return 0;
}
