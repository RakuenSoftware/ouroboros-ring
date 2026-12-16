#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef OURO_TEST_OPENSSL
#include "ouroboros/connection/oidc_login.h"
#include "ouroboros/connection/ws.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sys/socket.h>
#include <unistd.h>

static void test_oidc_login_and_store(void)
{
    ouro_oidc_login_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.issuer, sizeof(cfg.issuer), "https://idp.example.com");
    snprintf(cfg.client_id, sizeof(cfg.client_id), "client-123");
    snprintf(cfg.authorize_url, sizeof(cfg.authorize_url), "https://idp.example.com/authorize");
    snprintf(cfg.token_url, sizeof(cfg.token_url), "https://idp.example.com/oauth/token");
    snprintf(cfg.redirect_uri, sizeof(cfg.redirect_uri), "https://app.example.com/callback");
    snprintf(cfg.scope, sizeof(cfg.scope), "openid profile");

    assert(ouro_oidc_login_config_valid(&cfg) == 1);

    char host[128], path[256];
    assert(ouro_oidc_token_url_split(cfg.token_url, host, sizeof(host), path, sizeof(path)) ==
           OURO_OIDC_LOGIN_OK);
    assert(strcmp(host, "idp.example.com") == 0);
    assert(strcmp(path, "/oauth/token") == 0);
    assert(ouro_oidc_token_url_split("http://idp.example.com/token", host, sizeof(host), path,
                                     sizeof(path)) == OURO_OIDC_LOGIN_INVALID);

    ouro_oidc_login_pending_t pending;
    char auth_url[OURO_OIDC_LOGIN_URL_MAX];
    assert(ouro_oidc_login_start(&cfg, "target-a", 42, &pending, auth_url, sizeof(auth_url)) ==
           OURO_OIDC_LOGIN_OK);
    assert(strlen(pending.state) == OURO_OIDC_LOGIN_SECRET_LEN);
    assert(strlen(pending.code_verifier) == OURO_OIDC_LOGIN_SECRET_LEN);
    assert(strlen(pending.nonce) == OURO_OIDC_LOGIN_SECRET_LEN);
    assert(strcmp(pending.target_id, "target-a") == 0);
    assert(pending.scope_id == 42);
    assert(strstr(auth_url, "code_challenge_method=S256") != NULL);
    assert(strstr(auth_url, pending.state) != NULL);

    assert(ouro_oidc_login_check_state(&pending, pending.state) == OURO_OIDC_LOGIN_OK);
    assert(ouro_oidc_login_check_state(&pending, "wrong") == OURO_OIDC_LOGIN_STATE_MISMATCH);
    assert(ouro_oidc_login_check_nonce_value(&pending, pending.nonce) == OURO_OIDC_LOGIN_OK);
    assert(ouro_oidc_login_check_nonce_value(&pending, "wrong") == OURO_OIDC_LOGIN_NONCE_MISMATCH);

    char qs[512];
    snprintf(qs, sizeof(qs), "code=abc123&state=%s", pending.state);
    ouro_oidc_login_callback_t cb;
    assert(ouro_oidc_login_callback_parse(qs, &cb) == OURO_OIDC_LOGIN_OK);
    assert(strcmp(cb.code, "abc123") == 0);
    assert(strcmp(cb.state, pending.state) == 0);
    ouro_oidc_login_callback_clear(&cb);

    /* Duplicate key rejected */
    snprintf(qs, sizeof(qs), "code=a&code=b&state=%s", pending.state);
    assert(ouro_oidc_login_callback_parse(qs, &cb) == OURO_OIDC_LOGIN_INVALID);

    /* IdP error surfaced */
    snprintf(qs, sizeof(qs), "error=access_denied&state=%s", pending.state);
    assert(ouro_oidc_login_callback_parse(qs, &cb) == OURO_OIDC_LOGIN_IDP_ERROR);
    assert(strcmp(cb.idp_error, "access_denied") == 0);

    /* Pending store: put, count, take (single-use), sweep */
    ouro_oidc_login_store_t *store = ouro_oidc_login_store_create();
    assert(store != NULL);
    assert(ouro_oidc_login_store_put(store, &pending, 1000, 300) == OURO_OIDC_STORE_OK);
    assert(ouro_oidc_login_store_count(store, 1000) == 1);

    ouro_oidc_login_pending_t out;
    assert(ouro_oidc_login_store_take(store, pending.state, 1100, &out) == OURO_OIDC_STORE_OK);
    assert(strcmp(out.nonce, pending.nonce) == 0);
    assert(out.scope_id == 42);
    /* Single-use: second take fails */
    assert(ouro_oidc_login_store_take(store, pending.state, 1100, &out) ==
           OURO_OIDC_STORE_NOT_FOUND);

    /* Expiry sweep */
    assert(ouro_oidc_login_store_put(store, &pending, 2000, 10) == OURO_OIDC_STORE_OK);
    assert(ouro_oidc_login_store_sweep(store, 2020) == 1);
    assert(ouro_oidc_login_store_count(store, 2020) == 0);

    ouro_oidc_login_pending_clear(&pending);
    ouro_oidc_login_pending_clear(&out);
    ouro_oidc_login_store_destroy(store);
}

typedef struct {
    int listen_fd;
    int done;
} ws_srv_t;

static void *ws_server_thread(void *arg)
{
    ws_srv_t *s = (ws_srv_t *)arg;
    int cfd = accept(s->listen_fd, NULL, NULL);
    assert(cfd >= 0);

    char req[2048];
    ssize_t n = read(cfd, req, sizeof(req) - 1);
    assert(n > 0);
    req[n] = '\0';
    assert(ouro_ws_is_upgrade(req) == 1);
    assert(ouro_ws_handshake(cfd, req) == 0);

    char msg[256];
    int r = ouro_ws_recv(cfd, msg, sizeof(msg), 2000);
    assert(r == 5);
    assert(strcmp(msg, "hello") == 0);

    assert(ouro_ws_send(cfd, OURO_WS_OP_TEXT, "world", 5) == 0);
    assert(ouro_ws_send(cfd, OURO_WS_OP_CLOSE, "", 0) == 0);
    close(cfd);
    s->done = 1;
    return NULL;
}

static void test_ws_client_roundtrip(void)
{
    /* Refuse bearer over cleartext to non-loopback host */
    assert(ouro_ws_client_open("http://example.com:8080", "/ws", "secret", NULL, 1000) == NULL);

    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    assert(lfd >= 0);
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    assert(bind(lfd, (struct sockaddr *)&sin, sizeof(sin)) == 0);
    assert(listen(lfd, 4) == 0);
    socklen_t slen = sizeof(sin);
    assert(getsockname(lfd, (struct sockaddr *)&sin, &slen) == 0);
    int port = ntohs(sin.sin_port);

    ws_srv_t srv = {.listen_fd = lfd, .done = 0};
    pthread_t th;
    assert(pthread_create(&th, NULL, ws_server_thread, &srv) == 0);

    char base_url[64];
    snprintf(base_url, sizeof(base_url), "http://127.0.0.1:%d", port);
    ouro_ws_client_t *cli = ouro_ws_client_open(base_url, "/events", "tok-loopback", NULL, 2000);
    assert(cli != NULL);

    assert(ouro_ws_client_send(cli, OURO_WS_OP_TEXT, "hello", 5) == 0);

    char buf[256];
    int n = ouro_ws_client_read(cli, buf, sizeof(buf));
    assert(n == 5);
    assert(strcmp(buf, "world") == 0);

    /* Next read sees close frame -> returns 0 */
    assert(ouro_ws_client_read(cli, buf, sizeof(buf)) == 0);
    ouro_ws_client_close(cli);

    pthread_join(th, NULL);
    close(lfd);
    assert(srv.done == 1);
}
#endif

int main(void)
{
#ifdef OURO_TEST_OPENSSL
    test_oidc_login_and_store();
    test_ws_client_roundtrip();
#endif
    printf("test_connection_v014: PASS\n");
    return 0;
}
