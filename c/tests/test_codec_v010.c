#include "ouroboros/codec/opt.h"
#include "ouroboros/codec/text.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void test_opt_parse(void)
{
   ouro_opt_parsed_t t;
   const char *bools[] = {"verbose", NULL};
   char *argv[] = {"--host=localhost", "--port", "8080", "--verbose", "pos1", "pos2"};
   ouro_opt_parse(6, argv, bools, &t);
   assert(strcmp(ouro_opt_get(&t, "host"), "localhost") == 0);
   assert(ouro_opt_get_int(&t, "port", 0) == 8080);
   assert(ouro_opt_has(&t, "verbose") == 1);
   assert(ouro_opt_get_flag(&t, "verbose") == 1);
   assert(ouro_opt_has(&t, "missing") == 0);
   assert(t.pos_count == 2);
   assert(strcmp(ouro_opt_pos(&t, 0), "pos1") == 0);
   assert(strcmp(ouro_opt_pos(&t, 1), "pos2") == 0);
}

static void test_str_appendf(void)
{
   char buf[32];
   int pos = 0;
   buf[0] = '\0';
   pos = ouro_str_appendf(buf, pos, (int)sizeof(buf), "hello %s %d", "world", 42);
   assert(strcmp(buf, "hello world 42") == 0);
   assert(pos == (int)strlen("hello world 42"));
}

static void test_read_stream_limited(void)
{
   FILE *f = tmpfile();
   assert(f != NULL);
   fputs("abcde", f);
   rewind(f);
   size_t len = 0;
   char *s = ouro_read_stream_limited(f, 10, &len);
   assert(s != NULL);
   assert(len == 5);
   assert(strcmp(s, "abcde") == 0);
   free(s);

   rewind(f);
   char *too_big = ouro_read_stream_limited(f, 3, &len);
   assert(too_big == NULL);
   fclose(f);
}

static void test_text_utf8_and_tokenize(void)
{
   const char *euro = "price \xe2\x82\xac" "10";
   assert(ouro_utf8_is_valid(euro) == 1);

   char partial[] = {'a', 'b', (char)0xe2, (char)0x82, '\0'};
   ouro_utf8_trim_partial(partial);
   assert(strcmp(partial, "ab") == 0);

   char bad[] = {'o', 'k', (char)0xff, '!', '\0'};
   assert(ouro_utf8_sanitize(bad) == 1);
   assert(ouro_utf8_is_valid(bad) == 1);

   assert(ouro_utf8_chunk_len("a\xe2\x82\xac" "b", 5, 3) == 1);
   assert(ouro_utf8_chunk_len("a\xe2\x82\xac" "b", 5, 4) == 4);

   char *parts[8];
   int np = ouro_split_camel_case("parseHTTPResponse", parts, 8);
   assert(np == 3);
   assert(strcmp(parts[0], "parse") == 0);
   assert(strcmp(parts[1], "HTTP") == 0);
   assert(strcmp(parts[2], "Response") == 0);
   for (int i = 0; i < np; i++)
      free(parts[i]);

   char *toks[16];
   int n = ouro_tokenize_for_search("the server_tls handler", toks, 16);
   assert(n == 3);
   assert(strcmp(toks[0], "server") == 0);
   assert(strcmp(toks[1], "tls") == 0);
   assert(strcmp(toks[2], "handler") == 0);
   for (int i = 0; i < n; i++)
      free(toks[i]);
}

int main(void)
{
   test_opt_parse();
   test_str_appendf();
   test_read_stream_limited();
   test_text_utf8_and_tokenize();
   return 0;
}
