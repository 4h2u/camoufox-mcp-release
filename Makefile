PYTHON ?= python3
SOURCES := opt monitor multiagent authgrab extras tests cf-env.py

.PHONY: all test compile leak clean install install-units uninstall

all: test

compile:
	$(PYTHON) -m compileall -q $(SOURCES)

test: compile
	./tests/run_all.sh

# Cheap self-check before publishing. The patterns are regexes on purpose so
# this file does not contain the literals it looks for.
leak:
	@fail=0; \
	for pat in \
	  '/home/[a-z0-9_.-]+/' \
	  '-{5}BEGIN [A-Z ]*PRIVATE KEY' \
	  '(s[k]-[A-Za-z0-9]{20,}|A[I]za[0-9A-Za-z_-]{30,}|g[h]p_[A-Za-z0-9]{30,}|x[o]x[abp]-[A-Za-z0-9-]{10,})' \
	  '[Bb]earer[ \t]+[A-Za-z0-9._~+/-]{16,}' \
	  'token[=][A-Za-z0-9._~+/-]{16,}'; do \
	  if git grep -qIE -e "$$pat" -- . ; then \
	    echo "leak scan: '$$pat' matched"; \
	    git grep -nIE -e "$$pat" -- . ; \
	    fail=1; \
	  fi; \
	done; \
	if [ "$$fail" = 0 ]; then echo "leak scan: clean"; fi; \
	exit $$fail

# Copy the tree to $(CAMOUFOX_HOME) (default ~/.local/share/camoufox-mcp).
install:
	./install.sh

# Same, plus the systemd user units and drop-ins.
install-units:
	./install.sh --units $(INSTALL_ARGS)

# Remove the installed tree and the user units; keep profiles, secrets,
# state, recipes and logs. Use `./uninstall.sh --purge` for those too.
uninstall:
	./uninstall.sh $(UNINSTALL_ARGS)

clean:
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
	find . -name '*.py[co]' -delete
