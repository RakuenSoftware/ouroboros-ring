#include <assert.h>
#include <stdio.h>
#include <string.h>

#ifdef OURO_TEST_UNIX
#include "ouroboros/connection/socket.h"
#include "ouroboros/connection/tcp_listener.h"
#include <unistd.h>

static void echo_handler(int fd, const char *peer_ip, void *ctx)
{
    (void)peer_ip;
    int *hits = (int *)ctx;
    char buf[32];
    ssize_t n = read(fd, buf, sizeof(buf));
    if (n > 0) {
        (void)write(fd, buf, (size_t)n);
        if (hits)
            (*hits)++;
    }
}

static void test_tcp_listener(void)
{
    int hits = 0;
    ouro_tcp_listener_config_t cfg = {
        .port = 0,
        .bind_any = 0,
        .backlog = 8,
        .max_workers = 4,
        .queue_cap = 4,
        .io_timeout_s = 5,
        .tcp_nodelay = 1,
        .mode = OURO_TCP_MODE_QUEUED_POOL,
        .handler = echo_handler,
        .user_ctx = &hits,
    };
    ouro_tcp_listener_t *l = NULL;
    assert(ouro_tcp_listener_start(&cfg, &l) == OURO_TCP_LISTEN_OK);
    int port = ouro_tcp_listener_bound_port(l);
    assert(port > 0);

    char pstr[16];
    snprintf(pstr, sizeof(pstr), "%d", port);
    int cfd = ouro_socket_connect("127.0.0.1", pstr, 5000);
    assert(cfd >= 0);
    assert(write(cfd, "ping", 4) == 4);
    char out[16] = {0};
    assert(read(cfd, out, 4) == 4);
    assert(memcmp(out, "ping", 4) == 0);
    ouro_socket_close(cfd);

    ouro_tcp_listener_stop(l);
    assert(hits == 1);
}
#endif

#ifdef OURO_TEST_OPENSSL
#include "ouroboros/connection/mtls_client.h"
#include "ouroboros/connection/pki.h"

static void test_rsa_pki_and_mtls(void)
{
    char ca_cert[4096], ca_key[4096];
    assert(ouro_pki_rsa_ca_generate("test-ca", 86400, ca_cert, sizeof(ca_cert),
                                    ca_key, sizeof(ca_key)) == 0);

    char fp[OURO_PKI_FP_HEX_CAP];
    assert(ouro_pki_cert_fingerprint_sha256(ca_cert, fp, sizeof(fp)) == 0);
    assert(strlen(fp) == 64);

    char issuer[256], serial[128];
    assert(ouro_pki_cert_metadata(ca_cert, issuer, sizeof(issuer), serial, sizeof(serial)) == 0);
    assert(strstr(issuer, "test-ca") != NULL);
    assert(serial[0] != '\0');

    char csr[4096], key[4096], leaf_cert[4096];
    assert(ouro_pki_rsa_generate_csr("client-1", csr, sizeof(csr), key, sizeof(key)) == 0);
    assert(ouro_pki_rsa_csr_validate(csr) == 0);
    assert(ouro_pki_rsa_sign_csr(ca_cert, ca_key, csr, "client-1", 3600, 0,
                                 "1.3.6.1.4.1.55555.9.1", "test-marker",
                                 leaf_cert, sizeof(leaf_cert)) == 0);
    assert(ouro_pki_verify_cert_chain(ca_cert, leaf_cert) == 1);
    assert(ouro_mtls_cert_has_exact_role(leaf_cert, 0) == 1);
    assert(ouro_mtls_cert_has_exact_role(leaf_cert, 1) == 0);
    assert(ouro_mtls_cert_expires_within(leaf_cert, 7200) == 1);
    assert(ouro_mtls_cert_expires_within(leaf_cert, 60) == 0);

    char srv_cert[4096], srv_key[4096];
    assert(ouro_pki_rsa_issue_server_cert(ca_cert, ca_key, "127.0.0.1", 3600,
                                          srv_cert, sizeof(srv_cert),
                                          srv_key, sizeof(srv_key)) == 0);
    assert(ouro_mtls_cert_has_exact_role(srv_cert, 1) == 1);

    SSL_CTX *sctx = ouro_mtls_server_ctx(ca_cert, srv_cert, srv_key, "test-mtls");
    assert(sctx != NULL);
    SSL_CTX_free(sctx);

    SSL_CTX *cctx = ouro_mtls_client_ctx(ca_cert, leaf_cert, key);
    assert(cctx != NULL);
    SSL_CTX_free(cctx);
}
#endif

int main(void)
{
#ifdef OURO_TEST_UNIX
    test_tcp_listener();
#endif
#ifdef OURO_TEST_OPENSSL
    test_rsa_pki_and_mtls();
#endif
    return 0;
}
