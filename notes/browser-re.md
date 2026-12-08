# how the browser patch works

The New 3DS browser (SKATER) doesn't use `ssl:C` for HTTPS. It has its own libcurl 7.45.0 and
OpenSSL 1.0 in `oss.cro`, and only asks `ssl:C` for random numbers. Its ClientHello offers TLS 1.2
but only RSA and DHE-RSA key exchange, no ECDHE, no ECDSA and no SNI, so new root certs wouldn't
help. The patch takes curl's TLS away from OpenSSL and hands it to the sysmodule.

Offsets are from the start of `oss.cro` in the EUR browser.

## curl

I found curl's OpenSSL backend through its error strings, e.g. "SSL read: %s, errno %d" is referenced
from `ossl_recv`. The code is Thumb.

| offset | function |
|---|---|
| 0x23828 | ossl_connect_common(conn, sockindex, nonblocking, done), followed by steps 1-3 up to 0x24328 |
| 0x24328 | ossl_recv |
| 0x243c8 | ossl_send |
| 0x4fe30 | Curl_ossl_close |

`struct connectdata`: hostname pointer at 0x98, sockets at 0x168, recv and send function pointers at
0x17c and 0x184, per-socket TLS state at 0x18c (28 bytes each: state at +1, OpenSSL's context at +4, its
handle at +8, connect step at +16). Enums are one byte, and `CURLcode` is stored as 16 bits.

## the patch

The browser is an applet, and Luma doesn't load plugins into applets, but LayeredFS works and Luma
skips the CRO hash checks. So the patch is a modified `oss.cro.lex` (LZ11).

`tools/patch_oss.py` writes the hook over 0x23828-0x24328, which is dead once the hook is in, and points
`Curl_ossl_close` at it. Five relocations land in that range, so it sets them to R_ARM_NONE.

`browser/hook.c` has to be position independent with no relocations, libc or globals, since CRO code is
read-only. It's ARM behind a Thumb stub because Thumb-1 can't read the TLS register. Its only state is
the `ssl:C` session handle, kept where OpenSSL's context was.

## the socket

`ssl:C` needs a real SOC socket passed through `SOCU:AddGlobalSocket`. Two things are in the way.

A socket only exists on the `soc:U` session that created it, and a fresh session gets 0xD8E07006. The
browser keeps its session in code.bin at 0x3e8d18 (a byte saying it's set up, then the handle), found
through the IPC wrapper for `socket()`.

curl's socket numbers aren't SOC sockets either. curl goes through `wkcNetSocketPeer` and friends in
`peer.cro`, which hand out slots 0-63 and keep a table of real fds in heap memory. The hook finds the
table at runtime: `oss.cro` holds `wkcNetRecvPeer`'s address at 0xdf7c0, the first `bl` in that function
goes to the slot lookup, and the lookup's literal pool has the table address. Each step checks the
instructions it expects.

## the old 3ds browser

The Old 3DS browser (spider) has the same setup with an older curl (7.20) and ARM code instead of
Thumb. Its `oss.cro` isn't compressed and lives at `romfs/cro/oss.cro`. Offsets in that file:

| offset | function |
|---|---|
| 0x91920 | ossl_connect_common, with steps 2 and 3 inlined up to 0x921cc |
| 0x1abdc | Curl_ossl_close |
| 0x1ace4 | Curl_ossl_recv(conn, idx, buf, len, bool *wouldblock) |
| 0x1af7c | Curl_ossl_send(conn, idx, mem, len), returns 0 when it would block |
| 0x1adbc | the browser's cert info step, reads the OpenSSL handle after the first data |

Some of these have a `nop` and an index multiply in front of the `push`, which is the real entry.

curl 7.20 has no recv/send function pointers, so the patch branches those functions into the hook
directly. The cert info step crashed on the missing OpenSSL handle, so it's replaced with one that just
reports the cert as verified, which it was, by the sysmodule.

`struct connectdata`: hostname at 0x7c, sockets at 0xc8, TLS state at 0xd0 (20 bytes each, same fields).
The browser's `soc:U` session is at 0x3dbf7c in code.bin. Peer lives in code.bin here and passes fds
straight through, so curl's sockets are real SOC fds.
