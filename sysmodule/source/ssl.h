#pragma once

#include <3ds.h>
#include <mbedtls/ssl.h>
#include <mbedtls/ctr_drbg.h>

/* result codes, see 3dbrew SSL_Services */
#define ERR_GENERIC        ((Result)0xD8A0B801)
#define ERR_WOULDBLOCK_RD  ((Result)0xD840B802)
#define ERR_WOULDBLOCK_WR  ((Result)0xD840B803)
#define ERR_SYSCALL        ((Result)0xD8A0B805)
#define ERR_EOF            ((Result)0xD8A0B806)
#define ERR_WOULDBLOCK_HS  ((Result)0xD840B807)
#define ERR_UNTRUSTED      ((Result)0xD8A0B814)
#define ERR_NO_CHAIN       ((Result)0xD8A0B836)
#define ERR_BAD_CERT_ID    ((Result)0xD8E0B839)
#define ERR_WRONG_SESSION  ((Result)0xD960BBF4)
#define ERR_INVALID_CMD    ((Result)0xD900182F)

/* ipc header usable in case labels */
#define HDR(cmd, normal, translate) (((cmd) << 16) | ((normal) << 6) | (translate))

typedef struct ctx {
    struct ctx *next;
    u32 handle;
    int refs;
    bool destroyed, bound;
    Handle owner;

    int fd;
    u32 opt;
    char host[256];
    u32 root_chain;

    bool setup, connected, verify, use_system_roots;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_x509_crt user_roots;
    u32 verify_errors;

    u8 *peek;
    size_t peek_len, peek_off;
} ctx;

extern LightLock g_lock;

/* main.c */
u32 next_handle(void);
void ctx_put(ctx *c);
Result ctx_destroy(u32 handle);
bool handle_common(u32 *cmdbuf);

/* conn.c */
void conn_free(ctx *c);
Result conn_bind(Handle session, ctx *c);

/* certs.c */
void certs_init(void);
Result chain_create(Handle owner, u32 *out);
Result chain_destroy(u32 handle);
bool chain_exists(u32 handle);
Result chain_add(u32 handle, const void *der, u32 len, u32 *out);
Result chain_remove(u32 handle, u32 cert);
void chains_drop_owner(Handle owner);
void certs_setup(ctx *c);
void session_load(ctx *c);
void session_store(ctx *c);

/* soc.c */
Result soc_setup(void);
int soc_poll(int fd, int events);
bool soc_nonblocking(int fd);
int soc_recv(int fd, void *buf, size_t len);
int soc_send(int fd, const void *buf, size_t len);
