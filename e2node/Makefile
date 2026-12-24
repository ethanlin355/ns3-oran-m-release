# libe2node: E2 node codec (E2AP v2 envelope + E2SM-KPM v3 APER payloads)
#
# Build:  make -j2            -> libe2node.a + test_codec
# Test:   ./test_codec
#         PYTHONPATH=/tmp/pylibs python3 crosscheck_kpm.py   (asn1tools)
#
# generated-e2ap/ is the e2term m-release oranE2 asn1c set (APER capable,
# needs -DASN_DISABLE_OER_SUPPORT). generated-kpm/ is deliberately NOT
# compiled: vanilla asn1c 0.9.28 only generates UPER, which is wire-
# incompatible with the APER E2SM-KPM payloads the RIC/xApp/Wireshark
# expect. KPM payloads are handled by kpm_aper.cc instead (see kpm_aper.h).
# This also sidesteps the symbol collisions between the two generated sets.

CXX      ?= g++
CC       ?= gcc
CXXFLAGS ?= -O1 -g -std=c++17 -Wall -Wextra
CFLAGS   ?= -O1 -g -w
CPPFLAGS += -I. -Igenerated-e2ap -DASN_DISABLE_OER_SUPPORT

E2AP_SRCS := $(wildcard generated-e2ap/*.c)
E2AP_OBJS := $(patsubst %.c,build/%.o,$(E2AP_SRCS))
LIB_OBJS  := build/e2node.o build/kpm_aper.o build/rc_aper.o $(E2AP_OBJS)

all: libe2node.a test_codec

libe2node.a: $(LIB_OBJS)
	ar rcs $@ $(LIB_OBJS)

test_codec: build/test_codec.o libe2node.a
	$(CXX) $(CXXFLAGS) -o $@ build/test_codec.o -L. -le2node -lsctp -lm

build/%.o: %.cc
	@mkdir -p $(dir $@)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -c $< -o $@

build/generated-e2ap/%.o: generated-e2ap/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

clean:
	rm -rf build libe2node.a test_codec

.PHONY: all clean
