# 3ds-ssl

The 3DS's TLS stack stops at TLS 1.1 and trusts a handful of old root certs, so most of the web just errors out.
This swaps it for Mbed TLS: a replacement `ssl` sysmodule for Luma3DS, plus a patch that makes the
browser use it, on both the New 3DS and the o3ds. The browser gets TLS 1.2, ECDHE, ECDSA certs, SNI and current Mozilla roots.

Tested on a New 3DS and an Old 3DS (both EUR) with Luma 13.4. My site (Let's Encrypt) and Wikipedia load in the browser,
and Pretendo (friends, Miiverse) keeps working through the new module. A full handshake costs about 50-230 ms of CPU on a New 3DS at 804 MHz, a resumed one
about 1 ms.

## what's in here

- `sysmodule/` – the `ssl:C` replacement. Every title that talks to `ssl:C` gets modern TLS: the HTTP
  service, Pretendo, homebrew.
- `browser/` – the browser doesn't use `ssl:C`, it has its own libcurl + OpenSSL 1.0 in `oss.cro`. This
  is ~1.3 KB of code that gets written over curl's OpenSSL connect, so the browser's connections go
  through the sysmodule instead. You need both.
- `notes/browser-re.md` – everything I found reversing the browser

## install

1. In Luma's config (hold Select on boot) turn on "Enable loading external FIRMs and system modules"
   and "Enable game patching".
2. Copy `ssl.cxi` to `/luma/sysmodules/0004013000002F02.cxi`.
3. Dump the browser's `oss.cro`: in GodMode9 go to `[1:] SYSNAND CTRNAND/title/00040030/`, open the
   browser's folder (table below), mount the biggest `.app` in `content` and copy the file to the SD
   card. It's `romfs/oss.cro.lex` on a New 3DS and `romfs/cro/oss.cro` on an old one.
4. Build the patched one (see below) and put it back at the same path under
   `/luma/titles/<title id>/romfs/`. The title id is the one the browser runs as, which isn't the
   New 3DS folder name.

| region | New 3DS folder | Old 3DS folder | title id |
|---|---|---|---|
| EUR | `20009d02` | `00009d02` | `0004003000009D02` |
| USA | `20009402` | `00009402` | `0004003000009402` |
| JPN | `20008802` | `00008802` | `0004003000008802` |

Only EUR is tested, the others are from 3dbrew's title list.

If something breaks, delete the `.cxi` or the `/luma/titles/...` folder, or turn the Luma options off.

What doesn't work: idk

`patch_oss.py` refuses to patch an `oss.cro` whose code doesn't match, so another browser version needs
its own offsets.

## build

Everything builds in the devkitARM container, `scripts/dkp` keeps one running and execs into it:

```
git submodule update --init
scripts/dkp make -C third_party/project_ctr/makerom deps program
mkdir -p tools/bin && cp third_party/project_ctr/makerom/bin/makerom tools/bin/
scripts/dkp make                          # sysmodule/ssl.cxi
scripts/dkp make browser OSS=path/to/oss.cro.lex   # browser/<same name>, either browser's file works
```

The root store is generated from Mozilla's `cacert.pem` in `data/` during the build.
