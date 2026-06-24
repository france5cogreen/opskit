# opskit — convenience targets.
#   make deb        build the .deb (needs devscripts / debheloper; run on Debian/Ubuntu)
#   make install    stage straight into PREFIX without dpkg (default /usr/local)
#   make uninstall  remove a `make install` layout
#   make check      sanity-check the dispatcher and tool presence
#
# PREFIX defaults to /usr/local so a bare `make install` does not collide with the
# packaged install under /usr.

PREFIX  ?= /usr/local
DESTDIR ?=
LIBDIR   = $(DESTDIR)$(PREFIX)/lib/opskit
BINDIR   = $(DESTDIR)$(PREFIX)/bin
MANDIR   = $(DESTDIR)$(PREFIX)/share/man/man1
TOOLDIR  = ..

TOOLS = $(TOOLDIR)/cpwd/cpwd.py \
        $(TOOLDIR)/rcmd/rcmd.sh \
        $(TOOLDIR)/mlpm/upgrader.py \
        $(TOOLDIR)/cvescan/cvescan.py \
        $(TOOLDIR)/hardaudit/hardaudit.py \
        $(TOOLDIR)/sshk/sshk.py

.PHONY: deb install uninstall check clean

deb:
	dpkg-buildpackage -us -uc -b

install:
	install -d $(LIBDIR) $(BINDIR) $(MANDIR)
	install -m 0755 $(TOOLS) $(LIBDIR)/
	install -m 0755 bin/opskit $(BINDIR)/opskit
	install -m 0644 debian/opskit.1 $(MANDIR)/opskit.1
	@echo "Installed opskit to $(BINDIR)/opskit (libs in $(LIBDIR))"

uninstall:
	rm -f $(BINDIR)/opskit $(MANDIR)/opskit.1
	rm -rf $(LIBDIR)
	@echo "Removed opskit from $(PREFIX)"

check:
	@for t in $(TOOLS); do \
	  if [ -f "$$t" ]; then echo "ok   $$t"; else echo "MISS $$t"; exit 1; fi; \
	done
	@sh bin/opskit list >/dev/null && echo "ok   dispatcher responds"

clean:
	rm -rf debian/opskit debian/.debhelper debian/files debian/*.substvars debian/debhelper-build-stamp
