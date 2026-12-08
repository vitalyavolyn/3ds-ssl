#include <stdlib.h>
#include <string.h>

#include "ssl.h"

#define MAX_SESSIONS 32

LightLock g_lock;
static ctx *ctxs;
static u32 last_handle;

/* sysmodules get no heap from the loader */
extern char *fake_heap_start, *fake_heap_end;
extern u32 __ctru_heap, __ctru_heap_size;

void __system_allocateHeaps(void)
{
    for (u32 size = 0x180000; size >= 0x80000 && !__ctru_heap_size; size -= 0x40000)
        if (R_SUCCEEDED(svcControlMemory(&__ctru_heap, OS_HEAP_AREA_BEGIN, 0, size, MEMOP_ALLOC,
                                         MEMPERM_READ | MEMPERM_WRITE)))
            __ctru_heap_size = size;
    if (!__ctru_heap_size)
        svcBreak(USERBREAK_PANIC);
    fake_heap_start = (char *)__ctru_heap;
    fake_heap_end = fake_heap_start + __ctru_heap_size;
}

/* ps and soc may not be up yet */
static void retry(Result (*init)(void))
{
    for (int i = 0; i < 200 && R_FAILED(init()); i++)
        svcSleepThread(20 * 1000000LL);
}

void __appInit(void)
{
    srvInit();
    retry(psInit);
    retry(soc_setup);
}

void __appExit(void)
{
    socExit();
    psExit();
    srvExit();
}

u32 next_handle(void)
{
    return ++last_handle;
}

/* refs: one for the handle, one for the connection thread */

static ctx *ctx_get(u32 handle)
{
    LightLock_Lock(&g_lock);
    ctx *c = ctxs;
    while (c && (c->handle != handle || c->destroyed))
        c = c->next;
    if (c)
        c->refs++;
    LightLock_Unlock(&g_lock);
    return c;
}

void ctx_put(ctx *c)
{
    LightLock_Lock(&g_lock);
    bool last = --c->refs == 0;
    for (ctx **p = &ctxs; last && *p; p = &(*p)->next)
        if (*p == c) {
            *p = c->next;
            break;
        }
    LightLock_Unlock(&g_lock);
    if (last)
        conn_free(c);
}

Result ctx_destroy(u32 handle)
{
    LightLock_Lock(&g_lock);
    ctx *c = ctxs;
    while (c && (c->handle != handle || c->destroyed))
        c = c->next;
    if (c)
        c->destroyed = true;
    LightLock_Unlock(&g_lock);
    if (c)
        ctx_put(c);
    return 0;
}

static void drop_owner(Handle owner)
{
    for (;;) {
        u32 handle = 0;
        LightLock_Lock(&g_lock);
        for (ctx *c = ctxs; c && !handle; c = c->next)
            if (c->owner == owner && !c->destroyed && !c->bound)
                handle = c->handle;
        LightLock_Unlock(&g_lock);
        if (!handle)
            break;
        ctx_destroy(handle);
    }
    chains_drop_owner(owner);
}

/* commands valid on any session */
bool handle_common(u32 *cmdbuf)
{
    switch (cmdbuf[0]) {
    case HDR(0x10, 0, 0): /* SeedRNG */
        cmdbuf[0] = HDR(0x10, 1, 0);
        cmdbuf[1] = 0;
        return true;

    case HDR(0x11, 1, 2): { /* GenerateRandomData */
        u32 size = cmdbuf[1], *buf = (u32 *)cmdbuf[3];
        Result rc = PS_GenerateRandomBytes(buf, size); /* clobbers cmdbuf */
        cmdbuf[0] = HDR(0x11, 1, 2);
        cmdbuf[1] = rc;
        cmdbuf[2] = IPC_Desc_Buffer(size, IPC_BUFFER_W);
        cmdbuf[3] = (u32)buf;
        return true;
    }

    case HDR(0x1E, 1, 0): /* DestroyContext */
        cmdbuf[1] = ctx_destroy(cmdbuf[1]);
        return true;
    }
    return false;
}

/* true if the session went to a connection thread */
static bool handle_main(Handle session, u32 *cmdbuf)
{
    u32 hdr = cmdbuf[0], cmd = hdr >> 16, out = 0;

    if (handle_common(cmdbuf))
        return false;

    switch (hdr) {
    case HDR(0x1, 0, 2): /* Initialize */
        cmdbuf[0] = HDR(0x1, 1, 0);
        cmdbuf[1] = 0;
        return false;

    case HDR(0x2, 3, 2): { /* CreateContext */
        u32 host_size = cmdbuf[3], host = cmdbuf[5];
        ctx *c = calloc(1, sizeof *c);
        if (c) {
            mbedtls_ssl_init(&c->ssl);
            mbedtls_ssl_config_init(&c->conf);
            mbedtls_ctr_drbg_init(&c->drbg);
            mbedtls_x509_crt_init(&c->user_roots);
            c->refs = 1;
            c->owner = session;
            c->fd = cmdbuf[1];
            c->opt = cmdbuf[2] | 0x1B;
            strlcpy(c->host, (const char *)host, host_size < sizeof c->host ? host_size : sizeof c->host);
            LightLock_Lock(&g_lock);
            c->handle = next_handle();
            c->next = ctxs;
            ctxs = c;
            LightLock_Unlock(&g_lock);
        }
        cmdbuf[0] = HDR(0x2, 2, 2);
        cmdbuf[1] = c ? 0 : ERR_GENERIC;
        cmdbuf[2] = c ? c->handle : 0;
        cmdbuf[3] = IPC_Desc_Buffer(host_size, IPC_BUFFER_R);
        cmdbuf[4] = host;
        return false;
    }

    case HDR(0x3, 0, 0): /* CreateRootCertChain */
        cmdbuf[0] = HDR(0x3, 2, 0);
        cmdbuf[1] = chain_create(session, &out);
        cmdbuf[2] = out;
        return false;

    case HDR(0x4, 1, 0): /* DestroyRootCertChain */
        cmdbuf[1] = chain_destroy(cmdbuf[1]);
        return false;

    case HDR(0x5, 2, 2): /* AddTrustedRootCA */
        cmdbuf[0] = HDR(0x5, 2, 2);
        cmdbuf[1] = chain_add(cmdbuf[1], (const void *)cmdbuf[4], cmdbuf[2], &out);
        cmdbuf[2] = out;
        return false;

    case HDR(0x6, 2, 0): /* RootCertChainAddDefaultCert: any nintendo default means the mozilla store */
        cmdbuf[1] = cmdbuf[2] - 1 < 0xB ? chain_add(cmdbuf[1], NULL, 0, &out) : ERR_BAD_CERT_ID;
        cmdbuf[2] = out;
        return false;

    case HDR(0x7, 2, 0): /* RootCertChainRemoveCert */
        cmdbuf[0] = HDR(0x7, 1, 0);
        cmdbuf[1] = chain_remove(cmdbuf[1], cmdbuf[2]);
        return false;

    /* the crl-store and client cert commands are accepted and ignored */
    case HDR(0x8, 0, 0):
    case HDR(0xE, 1, 0):
        cmdbuf[0] = HDR(cmd, 2, 0);
        cmdbuf[1] = 0;
        cmdbuf[2] = next_handle();
        return false;

    case HDR(0xA, 2, 2):
        cmdbuf[0] = HDR(0xA, 2, 2);
        cmdbuf[1] = 0;
        cmdbuf[2] = next_handle();
        return false;

    case HDR(0xD, 2, 4):
        cmdbuf[0] = HDR(0xD, 2, 4);
        cmdbuf[1] = 0;
        cmdbuf[2] = next_handle();
        return false;

    case HDR(0x9, 1, 0):
    case HDR(0xC, 2, 0):
    case HDR(0xF, 1, 0):
        cmdbuf[0] = HDR(cmd, 1, 0);
        cmdbuf[1] = 0;
        return false;

    case HDR(0x12, 1, 2): { /* InitializeConnectionSession */
        ctx *c = ctx_get(cmdbuf[1]);
        if (c && !c->bound) {
            c->bound = true;
            if (conn_bind(session, c) == 0)
                return true; /* the thread replies */
            c->bound = false;
        }
        if (c)
            ctx_put(c);
        cmdbuf[0] = HDR(0x12, 1, 0);
        cmdbuf[1] = ERR_GENERIC;
        return false;
    }
    }

    cmdbuf[0] = HDR(cmd, 1, 0);
    cmdbuf[1] = cmd >= 0x13 && cmd <= 0x20 ? ERR_WRONG_SESSION : ERR_INVALID_CMD;
    return false;
}

int main(void)
{
    Handle handles[2 + MAX_SESSIONS]; /* notifications, port, sessions */
    int n = 2;
    Handle reply = 0;
    u32 *cmdbuf = getThreadCommandBuffer();

    LightLock_Init(&g_lock);
    certs_init();
    if (R_FAILED(srvEnableNotification(&handles[0])) || R_FAILED(srvRegisterService(&handles[1], "ssl:C", MAX_SESSIONS)))
        svcBreak(USERBREAK_PANIC);

    for (;;) {
        if (!reply)
            cmdbuf[0] = 0xFFFF0000;
        s32 idx = -1;
        Result rc = svcReplyAndReceive(&idx, handles, n, reply);

        if (rc == (Result)0xC920181A) { /* session closed */
            if (idx == -1)
                for (idx = 2; idx < n && handles[idx] != reply; idx++)
                    ;
            reply = 0;
            if (idx >= 2 && idx < n) {
                drop_owner(handles[idx]);
                svcCloseHandle(handles[idx]);
                handles[idx] = handles[--n];
            }
            continue;
        }
        reply = 0;
        if (R_FAILED(rc)) {
            svcSleepThread(10000000LL);
            continue;
        }

        if (idx == 0) {
            u32 id = 0;
            srvReceiveNotification(&id);
            if (id == 0x100) /* termination */
                break;
        } else if (idx == 1) {
            Handle s = 0;
            if (R_SUCCEEDED(svcAcceptSession(&s, handles[1])) && n < 2 + MAX_SESSIONS)
                handles[n++] = s;
            else if (s)
                svcCloseHandle(s);
        } else if (handle_main(handles[idx], cmdbuf)) {
            handles[idx] = handles[--n];
        } else {
            reply = handles[idx];
        }
    }

    srvUnregisterService("ssl:C");
    return 0;
}
