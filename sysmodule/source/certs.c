#include <stdlib.h>
#include <string.h>
#include <mbedtls/platform.h>
#include <mbedtls/x509_crt.h>

#include "ssl.h"
#include "ca_bundle.h"

#define MAX_CHAINS 16
#define MAX_CERTS 32
#define MAX_SESSIONS 16

typedef struct {
    u32 handle;
    u8 *der; /* NULL: system store */
    u32 len;
} cert;

typedef struct {
    u32 handle;
    Handle owner;
    int n;
    cert certs[MAX_CERTS];
} chain;

static chain chains[MAX_CHAINS];

static struct {
    char host[256];
    mbedtls_ssl_session s;
    u64 used;
} sessions[MAX_SESSIONS];

/* subject of each bundled root */
static struct { u16 off, len; } subjects[256];

void certs_init(void)
{
    for (unsigned i = 0; i < ca_bundle_count && i < 256; i++) {
        const u8 *der = ca_bundle_der + ca_bundle_entries[i].offset;
        mbedtls_x509_crt crt;
        mbedtls_x509_crt_init(&crt);
        if (mbedtls_x509_crt_parse_der_nocopy(&crt, der, ca_bundle_entries[i].length) == 0) {
            subjects[i].off = crt.subject_raw.p - der;
            subjects[i].len = crt.subject_raw.len;
        }
        mbedtls_x509_crt_free(&crt);
    }
    for (int i = 0; i < MAX_SESSIONS; i++)
        mbedtls_ssl_session_init(&sessions[i].s);
}

static chain *find(u32 handle)
{
    for (int i = 0; i < MAX_CHAINS; i++)
        if (chains[i].handle == handle)
            return &chains[i];
    return NULL;
}

static void chain_free(chain *ch)
{
    for (int i = 0; i < ch->n; i++)
        free(ch->certs[i].der);
    memset(ch, 0, sizeof *ch);
}

Result chain_create(Handle owner, u32 *out)
{
    LightLock_Lock(&g_lock);
    chain *ch = find(0);
    if (ch) {
        ch->handle = *out = next_handle();
        ch->owner = owner;
    }
    LightLock_Unlock(&g_lock);
    return ch ? 0 : ERR_GENERIC;
}

Result chain_destroy(u32 handle)
{
    LightLock_Lock(&g_lock);
    chain *ch = handle ? find(handle) : NULL;
    if (ch)
        chain_free(ch);
    LightLock_Unlock(&g_lock);
    return ch ? 0 : ERR_NO_CHAIN;
}

bool chain_exists(u32 handle)
{
    LightLock_Lock(&g_lock);
    bool ok = handle && find(handle);
    LightLock_Unlock(&g_lock);
    return ok;
}

Result chain_add(u32 handle, const void *der, u32 len, u32 *out)
{
    u8 *copy = NULL;
    if (der) {
        copy = malloc(len);
        if (!copy)
            return ERR_GENERIC;
        memcpy(copy, der, len);
    }

    LightLock_Lock(&g_lock);
    chain *ch = handle ? find(handle) : NULL;
    Result rc = !ch ? ERR_NO_CHAIN : ch->n == MAX_CERTS ? ERR_GENERIC : 0;
    if (!rc)
        ch->certs[ch->n++] = (cert){ *out = next_handle(), copy, len };
    LightLock_Unlock(&g_lock);

    if (rc)
        free(copy);
    return rc;
}

Result chain_remove(u32 handle, u32 cert_handle)
{
    Result rc = ERR_NO_CHAIN;
    LightLock_Lock(&g_lock);
    chain *ch = handle ? find(handle) : NULL;
    for (int i = 0; ch && i < ch->n; i++) {
        if (ch->certs[i].handle == cert_handle) {
            free(ch->certs[i].der);
            ch->certs[i] = ch->certs[--ch->n];
            rc = 0;
            break;
        }
    }
    LightLock_Unlock(&g_lock);
    return rc;
}

void chains_drop_owner(Handle owner)
{
    LightLock_Lock(&g_lock);
    for (int i = 0; i < MAX_CHAINS; i++)
        if (chains[i].handle && chains[i].owner == owner)
            chain_free(&chains[i]);
    LightLock_Unlock(&g_lock);
}

static void add_candidate(mbedtls_x509_crt **list, const u8 *der, size_t len)
{
    if (!*list && (*list = mbedtls_calloc(1, sizeof **list)))
        mbedtls_x509_crt_init(*list);
    if (*list)
        mbedtls_x509_crt_parse_der_nocopy(*list, der, len);
}

/* roots are parsed only when they match an issuer */
static int find_issuers(void *p, const mbedtls_x509_crt *child, mbedtls_x509_crt **out)
{
    ctx *c = p;
    const mbedtls_x509_buf *iss = &child->issuer_raw;
    mbedtls_x509_crt *list = NULL;

    for (const mbedtls_x509_crt *r = &c->user_roots; r && r->raw.p; r = r->next)
        if (r->subject_raw.len == iss->len && !memcmp(r->subject_raw.p, iss->p, iss->len))
            add_candidate(&list, r->raw.p, r->raw.len);

    for (unsigned i = 0; c->use_system_roots && i < ca_bundle_count && i < 256; i++) {
        const u8 *der = ca_bundle_der + ca_bundle_entries[i].offset;
        if (subjects[i].len == iss->len && !memcmp(der + subjects[i].off, iss->p, iss->len))
            add_candidate(&list, der, ca_bundle_entries[i].length);
    }

    if (list && !list->raw.p) {
        mbedtls_free(list);
        list = NULL;
    }
    *out = list;
    return 0;
}

void certs_setup(ctx *c)
{
    LightLock_Lock(&g_lock);
    chain *ch = c->root_chain ? find(c->root_chain) : NULL;
    /* stock fails without a chain, we use the system store */
    c->use_system_roots = !ch || !ch->n;
    for (int i = 0; ch && i < ch->n; i++) {
        if (ch->certs[i].der)
            mbedtls_x509_crt_parse_der(&c->user_roots, ch->certs[i].der, ch->certs[i].len);
        else
            c->use_system_roots = true;
    }
    LightLock_Unlock(&g_lock);
    mbedtls_ssl_conf_ca_cb(&c->conf, find_issuers, c);
}

/* session resumption by host, only for sessions verified against the system store */
void session_load(ctx *c)
{
    if (!c->host[0] || (c->verify && !c->use_system_roots))
        return;
    LightLock_Lock(&g_lock);
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (sessions[i].used && !strcmp(sessions[i].host, c->host)) {
            mbedtls_ssl_set_session(&c->ssl, &sessions[i].s);
            sessions[i].used = osGetTime();
            break;
        }
    }
    LightLock_Unlock(&g_lock);
}

void session_store(ctx *c)
{
    if (!c->host[0] || !c->verify || !c->use_system_roots || mbedtls_ssl_get_verify_result(&c->ssl))
        return;
    LightLock_Lock(&g_lock);
    int slot = 0;
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (sessions[i].used && !strcmp(sessions[i].host, c->host)) {
            slot = i;
            break;
        }
        if (sessions[i].used < sessions[slot].used)
            slot = i;
    }
    mbedtls_ssl_session_free(&sessions[slot].s);
    mbedtls_ssl_session_init(&sessions[slot].s);
    sessions[slot].used = 0;
    if (mbedtls_ssl_get_session(&c->ssl, &sessions[slot].s) == 0) {
        strcpy(sessions[slot].host, c->host);
        sessions[slot].used = osGetTime();
    }
    LightLock_Unlock(&g_lock);
}
