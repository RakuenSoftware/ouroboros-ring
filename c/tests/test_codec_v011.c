#include "ouroboros/codec/fnv.h"

#include <assert.h>
#include <stdio.h>

int main(void)
{
   uint64_t h1 = ouro_fnv1a64("hello", 5);
   uint64_t h2 = ouro_fnv1a64("world", 5);
   assert(h1 != h2 && h1 != 0);
   printf("test_codec_v011: PASS\n");
   return 0;
}
