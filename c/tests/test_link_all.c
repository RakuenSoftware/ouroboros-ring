#include <ouroboros/codec/base64.h>
#include <ouroboros/connection/control.h>
#include <ouroboros/connection/ws.h>
#include <ouroboros/host.h>
#include <ouroboros/module_client.h>
#include <ouroboros/region.h>
#ifdef OURO_TEST_WITH_AUDIT
#include <ouroboros/audit/worm.h>
#endif

#include <assert.h>
#include <stdio.h>

int main(void)
{
   ouro_io_control_t io_ctrl;
   assert(ouro_io_control_init_timeout(&io_ctrl, 1000, 50, NULL, NULL) == OURO_OK);
   assert(ouro_ws_is_upgrade("") == 0);
   assert(ouro_codec_base64_capacity(3, OURO_BASE64_STANDARD) == 5);
   assert(ouro_host_create(NULL, NULL, NULL, NULL) != OURO_HOST_OK);
   assert(ouro_module_client_pool_call_cancellable(NULL, 0, 0, 0, 0, NULL, 0, NULL, 0, NULL, NULL,
                                                   NULL) == OURO_MODULE_CALL_INVALID_ARGUMENT);
#ifdef OURO_TEST_WITH_AUDIT
   unsigned char z[32] = {0};
   char hex[65];
   ouro_worm_hex32(z, hex);
   assert(hex[0] == '0' && hex[64] == '\0');
#endif
   puts("test_link_all: ring, codec, connection, and audit headers and archives link cleanly");
   return 0;
}
