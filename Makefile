# make           -> sysmodule/ssl.cxi
# make browser   -> browser/oss.cro.lex (needs OSS=path to the original oss.cro.lex)
# everything builds inside the devkitarm container: scripts/dkp make
all: sysmodule

sysmodule:
	$(MAKE) -C sysmodule

browser:
	$(MAKE) -C browser $(if $(OSS),OSS=$(abspath $(OSS)))

clean:
	$(MAKE) -C sysmodule clean
	$(MAKE) -C browser clean

.PHONY: all sysmodule browser clean
