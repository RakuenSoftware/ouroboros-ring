/* test_platform_v012.c: unit tests for v0.12.0 ouroboros-platform additions. */
#ifdef OURO_TEST_UNIX
#include "ouroboros/platform/blob_store.h"
#include "ouroboros/platform/process.h"
#include "ouroboros/platform/pty.h"
#include <stdlib.h>
#include <unistd.h>
#endif

#include <assert.h>
#include <stdio.h>
#include <string.h>

#ifdef OURO_TEST_UNIX
static int count_visit(const char *sha, long long size_bytes, long long mtime_sec, void *ctx)
{
    (void)sha;
    (void)mtime_sec;
    assert(size_bytes == 5);
    int *n = (int *)ctx;
    (*n)++;
    return 0;
}

static void test_blob_store(void)
{
    char tmpl[] = "/tmp/ouro-blob-XXXXXX";
    char *dir = mkdtemp(tmpl);
    assert(dir != NULL);

    const char *sha = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
    assert(ouro_blob_store_exists(dir, sha) == 0);
    assert(ouro_blob_store_put_hex(dir, sha, "hello", 5) == 0);
    assert(ouro_blob_store_exists(dir, sha) == 1);
    assert(ouro_blob_store_size(dir, sha) == 5);

    void *buf = NULL;
    size_t n = 0;
    assert(ouro_blob_store_read(dir, sha, &buf, &n) == 0);
    assert(n == 5 && memcmp(buf, "hello", 5) == 0);
    free(buf);

    int visited = 0;
    assert(ouro_blob_store_foreach(dir, count_visit, &visited) == 1);
    assert(visited == 1);

    assert(ouro_blob_store_unlink(dir, sha) == 0);
    assert(ouro_blob_store_exists(dir, sha) == 0);
}

static int pty_on_data(const unsigned char *data, size_t len, void *ctx)
{
    (void)data;
    size_t *total = (size_t *)ctx;
    *total += len;
    return 0;
}

static void test_pty(void)
{
    char err[128] = {0};
    assert(ouro_pty_ensure("test-pty-1", "echo hello-pty", 24, 80, NULL, NULL, err, sizeof(err)) ==
           0);
    size_t total = 0;
    assert(ouro_pty_stream("test-pty-1", pty_on_data, NULL, &total) == 0);
    assert(total > 0);
    ouro_pty_kill("test-pty-1");
}

static void test_detached_shell(void)
{
    assert(ouro_spawn_detached_shell("true") == 0);
}
#endif

int main(void)
{
#ifdef OURO_TEST_UNIX
    test_blob_store();
    test_pty();
    test_detached_shell();
#endif
    printf("test_platform_v012: PASS\n");
    return 0;
}
