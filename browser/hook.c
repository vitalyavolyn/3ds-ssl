/* written over curl's openssl connect code in the browser's oss.cro, see notes/browser-re.md.
   SKATER is the new 3ds browser (curl 7.45), SPIDER the old 3ds one (curl 7.20) */
typedef unsigned int u32;
typedef int s32;
typedef unsigned short u16;
typedef unsigned char u8;

#ifdef SPIDER
#define SSL_OF(conn, i) ((conn) + 0xd0 + (i) * 20) /* +1 state, +4 ctx, +16 connecting_state */
#define SOCK_OF(conn, i) (((s32 *)((conn) + 0xc8))[i])
#define HOST_OF(conn) (*(const char **)((conn) + 0x7c))
#define BROWSER_SOC ((volatile u32 *)0x3dbf7c) /* browser's soc:U session: u8 ready, u32 handle */
#else
#define SSL_OF(conn, i) ((conn) + 0x18c + (i) * 28)
#define SOCK_OF(conn, i) (((s32 *)((conn) + 0x168))[i])
#define HOST_OF(conn) (*(const char **)((conn) + 0x98))
#define RECV_OF(conn, i) (((void **)((conn) + 0x17c))[i])
#define SEND_OF(conn, i) (((void **)((conn) + 0x184))[i])
#define BROWSER_SOC ((volatile u32 *)0x3e8d18)
#define RECV_PEER_SLOT (0xdf7c0 - 0x23828) /* oss.cro's import of wkcNetRecvPeer, from blob_start */
#endif

extern char blob_start[] __attribute__((visibility("hidden")));

#define WOULDBLOCK_RD 0xD840B802
#define WOULDBLOCK_WR 0xD840B803
#define SSL_EOF       0xD8A0B806
#define WOULDBLOCK_HS 0xD840B807
#define UNTRUSTED     0xD8A0B814

#define CURLE_SSL_CONNECT_ERROR        35
#define CURLE_PEER_FAILED_VERIFICATION 51
#define CURLE_SEND_ERROR               55
#define CURLE_RECV_ERROR               56
#define CURLE_AGAIN                    81

static inline u32 *cmdbuf(void)
{
    u32 *tls;
    __asm__ volatile("mrc p15, 0, %0, c13, c0, 3" : "=r"(tls));
    return tls + 0x20;
}

static s32 ipc(u32 handle)
{
    register u32 r0 __asm__("r0") = handle;
    __asm__ volatile("svc 0x32" : "+r"(r0) : : "r1", "r2", "r3", "r12", "memory");
    return (s32)r0 < 0 ? (s32)r0 : (s32)cmdbuf()[1];
}

static void close_handle(u32 handle)
{
    register u32 r0 __asm__("r0") = handle;
    __asm__ volatile("svc 0x23" : "+r"(r0) : : "r1", "r2", "r3", "r12", "memory");
}

static void sleep_1ms(void)
{
    register u32 r0 __asm__("r0") = 1000000;
    register u32 r1 __asm__("r1") = 0;
    __asm__ volatile("svc 0x0A" : "+r"(r0), "+r"(r1) : : "r2", "r3", "r12", "memory");
}

static s32 connect_srv(u32 *out)
{
    u32 name[2] = { 0x3a767273, 0 }; /* "srv:" */
    register u32 r0 __asm__("r0") = 0;
    register u32 r1 __asm__("r1") = (u32)name;
    __asm__ volatile("svc 0x2D" : "+r"(r0), "+r"(r1) : : "r2", "r3", "r12", "memory");
    *out = r1;
    if ((s32)r0 < 0)
        return r0;
    u32 *c = cmdbuf();
    c[0] = 0x10002; /* RegisterClient */
    c[1] = 0x20;
    return ipc(*out);
}

static s32 get_service(u32 srv, u32 name_lo, u32 name_hi, u32 len, u32 *out)
{
    u32 *c = cmdbuf();
    c[0] = 0x50100; /* GetServiceHandle */
    c[1] = name_lo;
    c[2] = name_hi;
    c[3] = len;
    c[4] = 0;
    s32 rc = ipc(srv);
    *out = rc ? 0 : c[3];
    return rc;
}

/* curl's socket to a soc fd. the old browser hands out real fds, the new one peer.cro slots */
static s32 soc_fd(s32 slot)
{
#ifdef SPIDER
    return slot;
#else
    u8 *recv = (u8 *)(*(u32 *)(blob_start + RECV_PEER_SLOT) & ~1);
    u16 h1 = *(u16 *)(recv + 0xC), h2 = *(u16 *)(recv + 0xE);
    if ((h1 & 0xF800) != 0xF000 || (h2 & 0xF800) != 0xF800 || (u32)slot >= 64)
        return -1;
    s32 off = (h1 & 0x7FF) << 12 | (h2 & 0x7FF) << 1;
    if (off & 0x400000)
        off -= 0x800000;
    u8 *get = recv + 0xC + 4 + off;
    if (*(u16 *)get != 0x2800 || *(u16 *)(get + 0xE) != 0x4902)
        return -1;
    return (*(s32 **)(get + 0x18))[slot];
#endif
}

static u32 str_len(const char *s)
{
    u32 n = 0;
    while (s[n])
        n++;
    return n;
}

static s32 open_tls(s32 slot, const char *host, u32 *out)
{
    u32 srv = 0, ssl = 0, sess = 0, ctx = 0;
    u32 *c = cmdbuf();
    s32 fd = soc_fd(slot);
    s32 rc = fd >= 0 && (BROWSER_SOC[0] & 0xFF) ? connect_srv(&srv) : -1;

    if (!rc) {
        c[0] = 0x230040; /* AddGlobalSocket */
        c[1] = fd;
        rc = ipc(BROWSER_SOC[1]);
    }
    if (!rc)
        rc = get_service(srv, 0x3a6c7373, 0x43, 5, &ssl); /* "ssl:C" */
    if (!rc) {
        u32 len = str_len(host) + 1;
        c[0] = 0x200C2; /* CreateContext */
        c[1] = fd;
        c[2] = 0x4; /* also check cert dates, stock only does on request */
        c[3] = len;
        c[4] = len << 4 | 0xA;
        c[5] = (u32)host;
        rc = ipc(ssl);
        ctx = c[2];
    }
    if (!rc)
        rc = get_service(srv, 0x3a6c7373, 0x43, 5, &sess);
    if (!rc) {
        c[0] = 0x120042; /* InitializeConnectionSession */
        c[1] = ctx;
        c[2] = 0x20;
        rc = ipc(sess);
    }

    if (ssl)
        close_handle(ssl);
    if (srv)
        close_handle(srv);
    if (rc && sess) {
        close_handle(sess);
        sess = 0;
    }
    *out = sess;
    return rc;
}

static s32 transfer(u8 *conn, s32 idx, u32 cmd, void *buf, u32 len, s32 *res)
{
    u32 *c = cmdbuf();
    c[0] = cmd << 16 | 0x82;
    c[1] = 0;
    c[2] = len;
    c[3] = len << 4 | (cmd == 0x17 ? 0xA : 0xC);
    c[4] = (u32)buf;
    *res = ipc(*(u32 *)(SSL_OF(conn, idx) + 4));
    return *res ? -1 : (s32)c[2];
}

#ifdef SPIDER
/* curl 7.20: Curl_ossl_recv(conn, idx, buf, len, bool *wouldblock), and Curl_ossl_send(conn, idx, mem, len)
   which returns 0 when it would block */
s32 hook_recv(u8 *conn, s32 idx, void *buf, u32 len, u8 *wouldblock)
{
    s32 res;
    s32 n = transfer(conn, idx, 0x15, buf, len, &res);
    *wouldblock = n < 0 && (u32)res == WOULDBLOCK_RD;
    return n < 0 && (u32)res == SSL_EOF ? 0 : n;
}

s32 hook_send(u8 *conn, s32 idx, const void *buf, u32 len)
{
    s32 res;
    s32 n = transfer(conn, idx, 0x17, (void *)buf, len, &res);
    return n < 0 && (u32)res == WOULDBLOCK_WR ? 0 : n;
}

/* replaces the browser's cert info step after a connection, which reads the openssl handle.
   ssl:C already verified the cert, so just report that */
s32 hook_certinfo(u8 *data, u8 *conn)
{
    *(u32 *)(data + 0x22c) = 0;
    return 0;
}
#else
/* curl 7.45: conn->recv/send(conn, idx, buf, len, CURLcode *err) */
s32 hook_recv(u8 *conn, s32 idx, void *buf, u32 len, u16 *err)
{
    s32 res;
    s32 n = transfer(conn, idx, 0x15, buf, len, &res);
    if (n >= 0)
        return n;
    if ((u32)res == SSL_EOF)
        return 0;
    *err = (u32)res == WOULDBLOCK_RD ? CURLE_AGAIN : CURLE_RECV_ERROR;
    return -1;
}

s32 hook_send(u8 *conn, s32 idx, const void *buf, u32 len, u16 *err)
{
    s32 res;
    s32 n = transfer(conn, idx, 0x17, (void *)buf, len, &res);
    if (n >= 0)
        return n;
    *err = (u32)res == WOULDBLOCK_WR ? CURLE_AGAIN : CURLE_SEND_ERROR;
    return -1;
}
#endif

/* entry (a thumb stub on the new browser, which calls it with a thumb bl), then offsets for
   patch_oss.py: close, recv, send, certinfo */
__asm__(".section .text.entry, \"ax\"\n"
        ".global blob_start\n"
        ".hidden blob_start\n"
        "blob_start:\n"
#ifdef SPIDER
        ".arm\n"
        "b hook_connect\n"
        "nop\n"
#else
        ".thumb\n"
        "bx pc\n"
        "nop\n"
        ".arm\n"
        "b hook_connect\n"
#endif
        ".word hook_close - blob_start\n"
        ".word hook_recv - blob_start\n"
        ".word hook_send - blob_start\n"
#ifdef SPIDER
        ".word hook_certinfo - blob_start\n"
#else
        ".word 0\n"
#endif
        );

/* replaces ossl_connect_common(conn, sockindex, nonblocking, done) */
s32 hook_connect(u8 *conn, s32 idx, u32 nonblocking, u8 *done)
{
    u8 *ssl = SSL_OF(conn, idx);
    u32 *sess = (u32 *)(ssl + 4);

    if (ssl[1] == 2) { /* ssl_connection_complete */
        *done = 1;
        return 0;
    }
    if (!*sess && open_tls(SOCK_OF(conn, idx), HOST_OF(conn), sess))
        return CURLE_SSL_CONNECT_ERROR;

    for (;;) {
        u32 *c = cmdbuf();
        c[0] = 0x130040; /* StartConnection */
        c[1] = 0;
        s32 rc = ipc(*sess);
        if (!rc)
            break;
        if ((u32)rc != WOULDBLOCK_HS) {
            close_handle(*sess);
            *sess = 0;
            return (u32)rc == UNTRUSTED ? CURLE_PEER_FAILED_VERIFICATION : CURLE_SSL_CONNECT_ERROR;
        }
        if (nonblocking) {
            ssl[16] = 2; /* ssl_connect_2_reading */
            *done = 0;
            return 0;
        }
        sleep_1ms();
    }

    ssl[1] = 2;
    ssl[16] = 0;
#ifndef SPIDER
    RECV_OF(conn, idx) = (void *)hook_recv;
    SEND_OF(conn, idx) = (void *)hook_send;
#endif
    *done = 1;
    return 0;
}

/* replaces Curl_ossl_close(conn, sockindex) */
void hook_close(u8 *conn, s32 idx)
{
    u32 *sess = (u32 *)(SSL_OF(conn, idx) + 4);
    if (*sess) {
        close_handle(*sess);
        *sess = 0;
    }
}
