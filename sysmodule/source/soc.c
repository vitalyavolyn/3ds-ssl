/* raw soc fds (from AddGlobalSocket), not newlib ones */
#include <errno.h>
#include <malloc.h>
#include <poll.h>
#include <sys/socket.h>

#include "ssl.h"

extern Handle SOCU_handle;
s32 _net_convert_error(s32 ret);
ssize_t soc_recvfrom(int fd, void *buf, size_t len, int flags, struct sockaddr *addr, socklen_t *addrlen);
ssize_t soc_sendto(int fd, const void *buf, size_t len, int flags, const struct sockaddr *addr, socklen_t addrlen);

Result soc_setup(void)
{
    return socInit(memalign(0x1000, 0x10000), 0x10000);
}

/* non-blocking poll; returns revents or -errno */
int soc_poll(int fd, int events)
{
    struct pollfd pfd = { fd, events, 0 };
    u32 *cmdbuf = getThreadCommandBuffer();
    u32 *sbuf = getThreadStaticBuffers();
    u32 saved[2] = { sbuf[0], sbuf[1] };

    cmdbuf[0] = HDR(0x14, 2, 4);
    cmdbuf[1] = 1;
    cmdbuf[2] = 0;
    cmdbuf[3] = IPC_Desc_CurProcessId();
    cmdbuf[5] = IPC_Desc_StaticBuffer(sizeof pfd, 10);
    cmdbuf[6] = (u32)&pfd;
    sbuf[0] = IPC_Desc_StaticBuffer(sizeof pfd, 0);
    sbuf[1] = (u32)&pfd;

    Result rc = svcSendSyncRequest(SOCU_handle);
    sbuf[0] = saved[0];
    sbuf[1] = saved[1];
    if (R_FAILED(rc))
        return -EIO;
    int ret = cmdbuf[1] ? (int)cmdbuf[1] : _net_convert_error(cmdbuf[2]);
    return ret < 0 ? ret : pfd.revents;
}

bool soc_nonblocking(int fd)
{
    u32 *cmdbuf = getThreadCommandBuffer();
    cmdbuf[0] = HDR(0x13, 3, 2);
    cmdbuf[1] = fd;
    cmdbuf[2] = 3; /* F_GETFL */
    cmdbuf[3] = 0;
    cmdbuf[4] = IPC_Desc_CurProcessId();
    if (R_FAILED(svcSendSyncRequest(SOCU_handle)) || cmdbuf[1])
        return false;
    int flags = _net_convert_error(cmdbuf[2]);
    return flags > 0 && (flags & 4); /* 3ds O_NONBLOCK */
}

/* bytes or -errno, never blocks the shared soc session */
int soc_recv(int fd, void *buf, size_t len)
{
    int ev = soc_poll(fd, POLLIN);
    if (ev <= 0)
        return ev ? ev : -EAGAIN;
    int r = soc_recvfrom(fd, buf, len, MSG_DONTWAIT, NULL, NULL);
    return r < 0 ? -errno : r;
}

int soc_send(int fd, const void *buf, size_t len)
{
    int ev = soc_poll(fd, POLLOUT);
    if (ev <= 0)
        return ev ? ev : -EAGAIN;
    int r = soc_sendto(fd, buf, len, MSG_DONTWAIT, NULL, 0);
    return r < 0 ? -errno : r;
}
