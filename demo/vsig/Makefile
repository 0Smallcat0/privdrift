# Build the vsig demo for QNX OS 8.0 with the SDP's qcc.
# Run from a shell where qnxsdp-env has been sourced.
#   make            -> build/x86_64/{vsigd-v1,vsigd-v2,vsig-dash,vsig-upload}
#   make ARCH=aarch64le
ARCH ?= x86_64
ifeq ($(ARCH),x86_64)
QCC_TARGET = gcc_ntox86_64
else
QCC_TARGET = gcc_ntoaarch64le
endif
CC = qcc -V$(QCC_TARGET)
CFLAGS = -O2 -Wall -Wextra -Werror -std=gnu11
OUT = build/$(ARCH)

all: $(OUT)/vsigd-v1 $(OUT)/vsigd-v2 $(OUT)/vsig-dash $(OUT)/vsig-upload

$(OUT):
	mkdir -p $(OUT)

$(OUT)/vsigd-v1: vsigd.c | $(OUT)
	$(CC) $(CFLAGS) -o $@ $< -lsecpol

$(OUT)/vsigd-v2: vsigd.c | $(OUT)
	$(CC) $(CFLAGS) -DVSIG_V2 -o $@ $< -lsecpol

$(OUT)/vsig-dash: vsig-dash.c | $(OUT)
	$(CC) $(CFLAGS) -o $@ $<

$(OUT)/vsig-upload: vsig-upload.c | $(OUT)
	$(CC) $(CFLAGS) -o $@ $< -lsocket

clean:
	rm -rf build

.PHONY: all clean
