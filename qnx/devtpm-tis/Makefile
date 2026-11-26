# Builds devtpm-tis for QNX OS 8.0. Needs the QNX SDP environment:
#   source ~/qnx800/qnxsdp-env.sh && make
QCC    ?= qcc
VARIANT ?= gcc_ntox86_64
CORE   := ../../core
CFLAGS := -V$(VARIANT) -O2 -std=gnu11 -Wall -Wextra -Werror -I$(CORE)

devtpm-tis: devtpm_tis.c $(CORE)/tis_core.c $(CORE)/tis_core.h
	$(QCC) $(CFLAGS) -o $@ devtpm_tis.c $(CORE)/tis_core.c -lslog2

clean:
	rm -f devtpm-tis

.PHONY: clean
