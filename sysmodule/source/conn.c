#include <errno.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <mbedtls/net_sockets.h>

#include "ssl.h"

#define PEEK_MAX 16384

static const int suites[] = {
    /* chacha first, no aes hardware */
    MBEDTLS_TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    MBEDTLS_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    MBEDTLS_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    MBEDTLS_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
    MBEDTLS_TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
    MBEDTLS_TLS_RSA_WITH_AES_128_GCM_SHA256,
    MBEDTLS_TLS_RSA_WITH_AES_128_CBC_SHA,
    0
};

/* also limits cert curves, so p384 stays */
static const uint16_t groups[] = {
    MBEDTLS_SSL_IANA_TLS_GROUP_SECP256R1,
    MBEDTLS_SSL_IANA_TLS_GROUP_X25519,
    MBEDTLS_SSL_IANA_TLS_GROUP_SECP384R1,
    0
};

mbedtls_ms_time_t mbedtls_ms_time(void)
{
    return osGetTime();
}

int mbedtls_hardware_poll(void *p, unsigned char *out, size_t len, size_t *olen)
{
    *olen = R_SUCCEEDED(PS_GenerateRandomBytes(out, len)) ? len : 0;
    return *olen ? 0 : -1;
}

static int entropy(void *p, unsigned char *out, size_t len)
{
    return R_SUCCEEDED(PS_GenerateRandomBytes(out, len)) ? 0 : MBEDTLS_ERR_CTR_DRBG_ENTROPY_SOURCE_FAILED;
}

void conn_free(ctx *c)
{
    mbedtls_ssl_free(&c->ssl);
    mbedtls_ssl_config_free(&c->conf);
    mbedtls_ctr_drbg_free(&c->drbg);
    mbedtls_x509_crt_free(&c->user_roots);
    free(c->peek);
    free(c);
}

static int bio_send(void *p, const unsigned char *buf, size_t len)
{
    int r = soc_send(((ctx *)p)->fd, buf, len);
    if (r == -EAGAIN)
        return MBEDTLS_ERR_SSL_WANT_WRITE;
    return r < 0 ? MBEDTLS_ERR_NET_SEND_FAILED : r;
}

static int bio_recv(void *p, unsigned char *buf, size_t len)
{
    int r = soc_recv(((ctx *)p)->fd, buf, len);
    if (r == -EAGAIN)
        return MBEDTLS_ERR_SSL_WANT_READ;
    if (r == 0)
        return MBEDTLS_ERR_NET_CONN_RESET;
    return r < 0 ? MBEDTLS_ERR_NET_RECV_FAILED : r;
}

/* would-block for non-blocking sockets, otherwise sleep-poll */
static Result wait_io(ctx *c, int ret, Result wouldblock)
{
    if (soc_nonblocking(c->fd))
        return wouldblock;
    int events = ret == MBEDTLS_ERR_SSL_WANT_WRITE ? POLLOUT : POLLIN;
    for (int ms = 1; !c->destroyed; ms = ms < 8 ? ms * 2 : 8) {
        int ev = soc_poll(c->fd, events);
        if (ev)
            return ev < 0 ? ERR_SYSCALL : 0;
        svcSleepThread(ms * 1000000LL);
    }
    return ERR_SYSCALL;
}

static Result tls_error(int ret)
{
    if (ret == MBEDTLS_ERR_X509_CERT_VERIFY_FAILED)
        return ERR_UNTRUSTED;
    if (ret == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY)
        return ERR_EOF;
    if (ret == MBEDTLS_ERR_NET_CONN_RESET || ret == MBEDTLS_ERR_NET_RECV_FAILED || ret == MBEDTLS_ERR_NET_SEND_FAILED)
        return ERR_SYSCALL;
    return ERR_GENERIC;
}

static int verify_cb(void *p, mbedtls_x509_crt *crt, int depth, uint32_t *flags)
{
    ctx *c = p;
    if (*flags)
        c->verify_errors |= *flags;
    /* apply SSLOpt: bit 0/4 names, bit 1 root ca, bit 2 dates (off by default on stock) */
    if (!(c->opt & 0x11))
        *flags &= ~MBEDTLS_X509_BADCERT_CN_MISMATCH;
    if (!(c->opt & 0x02))
        *flags &= ~MBEDTLS_X509_BADCERT_NOT_TRUSTED;
    if (!(c->opt & 0x04))
        *flags &= ~(MBEDTLS_X509_BADCERT_EXPIRED | MBEDTLS_X509_BADCERT_FUTURE);
    return 0;
}

static Result setup(ctx *c)
{
    int ret;
    if ((ret = mbedtls_ctr_drbg_seed(&c->drbg, entropy, NULL, NULL, 0)) ||
        (ret = mbedtls_ssl_config_defaults(&c->conf, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM,
                                           MBEDTLS_SSL_PRESET_DEFAULT)))
        return tls_error(ret);

    /* bit 9 forces success, and with no verify bits set stock skips verification */
    c->verify = !(c->opt & 0x200) && (c->opt & 0x3F);
    mbedtls_ssl_conf_authmode(&c->conf, c->verify ? MBEDTLS_SSL_VERIFY_REQUIRED : MBEDTLS_SSL_VERIFY_NONE);
    mbedtls_ssl_conf_rng(&c->conf, mbedtls_ctr_drbg_random, &c->drbg);
    mbedtls_ssl_conf_ciphersuites(&c->conf, suites);
    mbedtls_ssl_conf_groups(&c->conf, groups);
    certs_setup(c);

    if ((ret = mbedtls_ssl_setup(&c->ssl, &c->conf)) ||
        (c->host[0] && (ret = mbedtls_ssl_set_hostname(&c->ssl, c->host))))
        return tls_error(ret);
    mbedtls_ssl_set_verify(&c->ssl, verify_cb, c);
    mbedtls_ssl_set_bio(&c->ssl, c, bio_send, bio_recv, NULL);
    session_load(c);
    c->setup = true;
    return 0;
}

static Result start(ctx *c)
{
    Result rc = 0;
    if (c->connected)
        return 0;
    if (!c->setup && (rc = setup(c)))
        return rc;

    for (;;) {
        int ret = mbedtls_ssl_handshake(&c->ssl);
        if (!ret)
            break;
        if (ret != MBEDTLS_ERR_SSL_WANT_READ && ret != MBEDTLS_ERR_SSL_WANT_WRITE)
            return tls_error(ret);
        if ((rc = wait_io(c, ret, ERR_WOULDBLOCK_HS)))
            return rc;
    }

    c->connected = true;
    session_store(c);
    return 0;
}

static Result tls_read(ctx *c, u8 *buf, u32 len, bool peek, u32 *out)
{
    Result rc;
    *out = 0;
    if (!c->connected)
        return ERR_GENERIC;

    if (c->peek_off < c->peek_len) {
        u32 n = c->peek_len - c->peek_off;
        *out = n < len ? n : len;
        memcpy(buf, c->peek + c->peek_off, *out);
        if (!peek)
            c->peek_off += *out;
        return 0;
    }
    if (peek) {
        if (!c->peek && !(c->peek = malloc(PEEK_MAX)))
            return ERR_GENERIC;
        len = len < PEEK_MAX ? len : PEEK_MAX;
    }

    for (;;) {
        int ret = mbedtls_ssl_read(&c->ssl, peek ? c->peek : buf, len);
        if (ret > 0) {
            if (peek) {
                memcpy(buf, c->peek, ret);
                c->peek_off = 0;
                c->peek_len = ret;
            }
            *out = ret;
            return 0;
        }
        if (ret == 0)
            return ERR_EOF;
        if (ret != MBEDTLS_ERR_SSL_WANT_READ && ret != MBEDTLS_ERR_SSL_WANT_WRITE)
            return tls_error(ret);
        if ((rc = wait_io(c, ret, ERR_WOULDBLOCK_RD)))
            return rc;
    }
}

static Result tls_write(ctx *c, const u8 *buf, u32 len, u32 *out)
{
    Result rc;
    *out = 0;
    if (!c->connected)
        return ERR_GENERIC;

    while (*out < len) {
        int ret = mbedtls_ssl_write(&c->ssl, buf + *out, len - *out);
        if (ret > 0) {
            *out += ret;
            continue;
        }
        if (ret != MBEDTLS_ERR_SSL_WANT_READ && ret != MBEDTLS_ERR_SSL_WANT_WRITE)
            return tls_error(ret);
        if ((rc = wait_io(c, ret, ERR_WOULDBLOCK_WR)))
            return *out ? 0 : rc;
    }
    return 0;
}

/* commands on a connection session */
static void handle_command(ctx *c, u32 *cmdbuf)
{
    u32 hdr = cmdbuf[0], cmd = hdr >> 16, n = 0;

    if (handle_common(cmdbuf))
        return;
    if (c->destroyed) {
        cmdbuf[0] = HDR(cmd, 1, 0);
        cmdbuf[1] = ERR_GENERIC;
        return;
    }

    switch (hdr) {
    /* socket and ps ipc clobber cmdbuf, so replies are written last */
    case HDR(0x13, 1, 0): /* StartConnection */
        n = start(c);
        cmdbuf[0] = HDR(0x13, 1, 0);
        cmdbuf[1] = n;
        return;

    case HDR(0x14, 1, 0): /* StartConnectionGetOut */
        n = start(c);
        cmdbuf[0] = HDR(0x14, 3, 0);
        cmdbuf[1] = n;
        cmdbuf[2] = cmdbuf[3] = 0;
        return;

    case HDR(0x15, 2, 2): /* Read */
    case HDR(0x16, 2, 2): /* ReadPeek */
    case HDR(0x17, 2, 2): { /* Write */
        u32 size = cmdbuf[2];
        u8 *buf = (u8 *)cmdbuf[4];
        Result rc = cmd == 0x17 ? tls_write(c, buf, size, &n) : tls_read(c, buf, size, cmd == 0x16, &n);
        cmdbuf[0] = hdr;
        cmdbuf[1] = rc;
        cmdbuf[2] = n;
        cmdbuf[3] = IPC_Desc_Buffer(size, cmd == 0x17 ? IPC_BUFFER_R : IPC_BUFFER_W);
        cmdbuf[4] = (u32)buf;
        return;
    }

    case HDR(0x18, 2, 0): /* ContextSetRootCertChain */
        cmdbuf[1] = chain_exists(cmdbuf[2]) ? 0 : ERR_NO_CHAIN;
        if (!cmdbuf[1])
            c->root_chain = cmdbuf[2];
        cmdbuf[0] = HDR(0x18, 1, 0);
        return;

    case HDR(0x19, 2, 0): /* ContextSetClientCert: client certs aren't supported */
    case HDR(0x1A, 2, 0): /* SetCrlStore: ignored by stock too */
        cmdbuf[0] = HDR(cmd, 1, 0);
        cmdbuf[1] = 0;
        return;

    case HDR(0x1B, 2, 0): /* ContextClearOpt */
        c->opt &= ~cmdbuf[2];
        cmdbuf[0] = HDR(0x1B, 1, 0);
        cmdbuf[1] = 0;
        return;

    case HDR(0x1C, 3, 4): { /* ContextGetProtocolCipher */
        u32 psize = cmdbuf[2], csize = cmdbuf[3];
        char *proto = (char *)cmdbuf[5], *cipher = (char *)cmdbuf[7];
        if (c->connected) {
            strlcpy(proto, "TLSv12", psize);
            strlcpy(cipher, mbedtls_ssl_get_ciphersuite(&c->ssl), csize);
        }
        cmdbuf[0] = HDR(0x1C, 1, 4);
        cmdbuf[1] = c->connected ? 0 : ERR_GENERIC;
        cmdbuf[2] = IPC_Desc_Buffer(psize, IPC_BUFFER_W);
        cmdbuf[3] = (u32)proto;
        cmdbuf[4] = IPC_Desc_Buffer(csize, IPC_BUFFER_W);
        cmdbuf[5] = (u32)cipher;
        return;
    }

    case HDR(0x1D, 1, 0): /* GetCertVerificationErrors (mbedtls flags, not stock's encoding) */
        cmdbuf[0] = HDR(0x1D, 2, 0);
        cmdbuf[1] = 0;
        cmdbuf[2] = c->verify_errors;
        return;

    case HDR(0x1F, 2, 2): /* ContextInitSharedmem: unused by http, just drop the handle */
        svcCloseHandle(cmdbuf[4]);
        cmdbuf[0] = HDR(0x1F, 1, 0);
        cmdbuf[1] = 0;
        return;

    case HDR(0x20, 2, 2): /* AddEVPolicyID: no ev checks */
        cmdbuf[0] = HDR(0x20, 1, 2);
        cmdbuf[1] = 0;
        cmdbuf[2] = cmdbuf[3];
        cmdbuf[3] = cmdbuf[4];
        return;
    }

    cmdbuf[0] = HDR(cmd, 1, 0);
    cmdbuf[1] = cmd < 0x13 ? ERR_WRONG_SESSION : ERR_INVALID_CMD;
}

typedef struct {
    Handle session;
    ctx *c;
} worker_args;

static void worker(void *p)
{
    worker_args a = *(worker_args *)p;
    free(p);
    u32 *cmdbuf = getThreadCommandBuffer();

    /* reply to InitializeConnectionSession, main didn't */
    cmdbuf[0] = HDR(0x12, 1, 0);
    cmdbuf[1] = 0;
    for (Handle reply = a.session;; reply = a.session) {
        s32 idx;
        if (R_FAILED(svcReplyAndReceive(&idx, &a.session, 1, reply)))
            break;
        handle_command(a.c, cmdbuf);
    }
    svcCloseHandle(a.session);
    ctx_destroy(a.c->handle);
    ctx_put(a.c);
}

Result conn_bind(Handle session, ctx *c)
{
    worker_args *a = malloc(sizeof *a);
    s32 prio = 0x30;
    svcGetThreadPriority(&prio, CUR_THREAD_HANDLE);
    if (a) {
        *a = (worker_args){ session, c };
        if (threadCreate(worker, a, 0x8000, prio, -2, true))
            return 0;
    }
    free(a);
    return ERR_GENERIC;
}
