CC      ?= gcc
CFLAGS  ?= -O2 -g -std=gnu17 -Wall -Wextra -Wno-unused-parameter
SHIM     = libsctp_usrsctp_shim.so
TESTS    = tests/sctp_echo_server tests/sctp_echo_client tests/sctp_extra_test
PCAP    ?= ../pcap/shim-echo.pcap

all: $(SHIM) $(TESTS)

$(SHIM): sctp_usrsctp_shim.c
	$(CC) $(CFLAGS) -fPIC -shared -o $@ $< -lusrsctp -lsctp -ldl -lpthread

tests/sctp_echo_server: tests/sctp_echo_server.c
	$(CC) $(CFLAGS) -o $@ $< -lsctp

tests/sctp_echo_client: tests/sctp_echo_client.c
	$(CC) $(CFLAGS) -o $@ $< -lsctp

tests/sctp_extra_test: tests/sctp_extra_test.c
	$(CC) $(CFLAGS) -o $@ $< -lsctp

# Stock-API echo over loopback with the shim preloaded into both
# processes; pcap tap enabled on the server only (both directions).
test: all
	mkdir -p ../pcap
	./run_test.sh $(PCAP)

clean:
	rm -f $(SHIM) $(TESTS)

.PHONY: all test clean
