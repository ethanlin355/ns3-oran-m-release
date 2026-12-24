# Userspace SCTP shim (LD_PRELOAD + libusrsctp, UDP encapsulation)

The VM kernel has no SCTP (`socket(AF_INET, SOCK_STREAM, IPPROTO_SCTP)`
fails with `EPROTONOSUPPORT`), so e2term and the ns-3/e2sim E2 node
cannot open their E2 SCTP association. This shim intercepts the stock
Linux SCTP socket API and maps it onto **libusrsctp 0.9.5** with
**UDP encapsulation** (RFC 6951 style), so unmodified binaries work:

```bash
make -j2
LD_PRELOAD=$PWD/libsctp_usrsctp_shim.so ./e2term   # server side
LD_PRELOAD=$PWD/libsctp_usrsctp_shim.so ./ns3-scenario  # client side
```

No application changes, no kernel module, no root needed. The shim
links `libusrsctp` (plus libc/libdl/libpthread; `libsctp` is
used via `dlsym` fallback for non-shim fds when the application
links it) — all must be present where the target binary runs
(e.g. inside the e2term container image; copy the `.so` in and set
`LD_PRELOAD`, or mount it).

## Addressing scheme

SCTP ports are unchanged; only the transport under them is UDP:

| Side | Application sees | Wire |
|---|---|---|
| e2term | bind SCTP `36421`, listen | UDP src `36421` |
| e2sim/ns-3 | bind SCTP `36422` (its source port), connect SCTP `10.0.2.10:36421` | UDP `36422 -> 36421`, SCTP dst port `36421` inside |

- **Local UDP port**: `$SCTP_SHIM_UDP_PORT` if set (`0` = ephemeral),
  else the SCTP port passed to `bind()`, else ephemeral
  (`connect()` without `bind()`). usrsctp is initialised lazily at
  first `bind()`/`connect()`/`listen()` so the bind port is known
  before `usrsctp_init()` fixes the UDP port.
- **Peer UDP port**: defaults to the peer SCTP port, set via
  `SCTP_REMOTE_UDP_ENCAPS_PORT` before `connect()`. Override with
  `$SCTP_SHIM_REMOTE_UDP_PORT` (e.g. both sides `9899`/`9900` for a
  strict RFC 6951 peer — tested).
- The server learns the client's UDP source port from the INIT
  packet (usrsctp behaviour, verified), so replies reach the client
  even though its UDP port ≠ 36421.
- Both processes on the **same host/netns** must use different local
  UDP ports — the default scheme gives that automatically
  (36421 vs the client's bound source port). In separate containers
  both may use 36421.
- One UDP encapsulation port per process (usrsctp limitation): the
  first `bind()` wins. Multiple listen sockets on different SCTP
  ports in one process share it, so clients of the second socket
  would need `$SCTP_SHIM_REMOTE_UDP_PORT` set to the first port.
  e2term (single listen socket) and e2sim (single client) are fine.

## What is intercepted

For `AF_INET`/`AF_INET6` + `SOCK_STREAM`/`SOCK_SEQPACKET`/`SOCK_DGRAM`
+ `IPPROTO_SCTP` sockets only; everything else passes through
(including libusrsctp's internal `SOCK_RAW` probe and UDP sockets):

- `socket`, `bind`, `listen`, `accept`, `accept4`, `connect`,
  `close`, `shutdown`, `getsockname`, `getpeername`
- `setsockopt`/`getsockopt` with Linux↔usrsctp translation of both
  option numbers and struct layouts: `SCTP_INITMSG`, `SCTP_EVENTS`,
  `SCTP_EVENT`, `SCTP_ASSOCINFO`, `SCTP_PEER_ADDR_PARAMS`,
  `SCTP_STATUS`, `SCTP_RTOINFO`, `SCTP_NODELAY`, `SCTP_AUTOCLOSE`,
  `SCTP_MAXSEG`, `SCTP_DELAYED_SACK`, `SCTP_PRIMARY_ADDR`,
  `SCTP_RECVRCVINFO/NXTINFO`, `SCTP_DEFAULT_SNDINFO/PRINFO`,
  stream-reset options, `SCTP_REMOTE_UDP_ENCAPS_PORT`, plus
  `SOL_SOCKET` (`SO_ERROR`, `SO_TYPE`, `SO_PROTOCOL`, `SO_DOMAIN`,
  `SO_REUSEADDR/PORT`, `SO_SNDBUF/RCVBUF`, `SO_ACCEPTCONN`).
  Unsupported options are accept-and-ignored (return 0).
  Sockopts set before `bind()`/`connect()` are queued and replayed
  when the stack socket is created.
- `sctp_sendmsg`, `sctp_recvmsg`, `sctp_send`, `sctp_sendv`,
  `sctp_recvv`, `sctp_opt_info`, `sctp_bindx`, `sctp_connectx`,
  `sctp_peeloff(_flags)`, `sctp_getpaddrs/getladdrs/free*addrs`,
  `sctp_getaddrlen`
- `sendmsg`/`recvmsg` (incl. `SCTP_SNDRCV`/`SNDINFO`/`PRINFO`/`INIT`
  cmsgs), `sendto`/`recvfrom`, `send`/`recv`, `read`/`write`,
  `readv`/`writev`
- `fcntl` (`F_GETFL`/`F_SETFL` O_NONBLOCK, `F_GETFD`/`F_SETFD`,
  `F_DUPFD(_CLOEXEC)`), `ioctl` (`FIONREAD`, `FIONBIO`),
  `dup`/`dup2`/`dup3` (aliases share the association; last close
  closes it)

PPID and stream id are preserved end to end (send PPID is passed
through as-is, so `htonl(70)` for E2AP works exactly as with kernel
SCTP; `sinfo_ppid`/`sinfo_stream`/`sinfo_assoc_id` are filled on
receive — the shim force-enables `SCTP_RECVRCVINFO` in the stack,
which usrsctp requires for that).

v4/v6 mixing follows kernel SCTP: an `AF_INET6` socket may bind
`in6addr_any` and connect to an `AF_INET` peer (e2sim pattern);
`accept()` returns an `AF_INET` peer address for a v4 peer, which
fits e2term's `struct sockaddr` buffer + `getnameinfo()`.

## epoll / readiness

Each shim socket returns a real **eventfd**. The usrsctp upcall
signals it; `recv`/`accept` drain it when the stack has no more
readable data and **pulse** it (drain+write) when data remains, so
edge-triggered `epoll` (`EPOLLIN|EPOLLET`, e2term's pattern) re-arms
even if the application reads one message per event or accepts one
connection per event. `poll()`/`select()` work natively.
Non-blocking sockets return `EAGAIN` correctly; blocking sockets
block in the stack. Peer close is delivered as `recv() == 0` (EOF)
even without notification subscription (see below).

Limitations: an eventfd is always writable, so `EPOLLOUT` fires
immediately (non-blocking `connect()` completion should be confirmed
via `SO_ERROR`/first send, which the extra test does);
`EPOLLERR`/`EPOLLHUP` are not synthesised — EOF/error arrive as
`EPOLLIN` and `SO_ERROR` reports the stored error. Spurious
`EPOLLIN` wakeups can occur (upcall also fires for writability);
the following `recv` returns `EAGAIN` and readiness is drained.

## Notifications

By default no SCTP notifications are delivered (e2term subscribes
only to `sctp_data_io_event`; e2sim subscribes to none — assoc-change
bytes in the E2AP stream would corrupt it). Internally the shim
enables assoc-change + shutdown notifications so peer close becomes
EOF; unsubscribed notifications are swallowed (COMM_UP) or converted
to EOF (shutdown/COMM_LOST). If the application subscribes via
`SCTP_EVENTS`/`SCTP_EVENT`, notifications are delivered with the
type translated to Linux values (`SCTP_ASSOC_CHANGE` = 32769 etc.)
and assoc-change state translated (COMM_UP 1→0 …). Other
notification struct layouts are passed through best-effort
(send-failed layout differs between Linux and usrsctp).

## VM quirks handled

1. **No kernel SCTP** — the whole point of the shim.
2. **UDP `sendmsg`/`sendto` with a destination returns `EPERM`**
   in this VM (seccomp/egress policy; loopback included), while
   connected UDP send works. usrsctp sends encapsulated packets with
   `sendmsg()`+destination, so the shim queues `EPERM` packets from
   usrsctp's UDP sockets to a batched sender thread that does one
   `connect()` + many sends + disconnect per batch (per-packet
   connect/disconnect purges the UDP receive queue and made 100 KB
   transfers stall under retransmit backoff; batching fixes that).
   Queued `sendmsg()` returns success immediately; a later send
   failure looks like UDP loss, which SCTP retransmission handles.
   On a normal kernel/container the first send succeeds and neither
   queue nor retry runs. Caveats: during the brief connected window
   incoming packets from *other* peers may be filtered/purged by
   the kernel (SCTP retransmission recovers; a busy multi-gNB
   e2term in this VM could see extra retransmits), and heartbeats
   to non-loopback advertised addresses may fail `EPERM` here —
   the primary association path is unaffected. UDP socket buffers
   are also raised (4 MB, kernel-capped) to avoid burst overflow.
3. **No `CAP_NET_RAW`** — live `tshark -i lo` capture is denied
   ("Operation not permitted", verified). Use the pcap tap below.

## Wireshark / pcap tap

```bash
SCTP_SHIM_PCAP=/path/capture.pcap LD_PRELOAD=.../libsctp_usrsctp_shim.so ./e2term
tshark -r capture.pcap -d udp.port==36421,sctp -d udp.port==36422,sctp -Y sctp
tshark -r capture.pcap -d udp.port==36421,sctp \
       -Y 'sctp.data_payload_proto_id == 70'   # E2AP
```

The tap records UDP-encapsulated SCTP packets passing through the
shim's `sendmsg`/`recvmsg` into a classic pcap (synthesised
Ethernet/IP/UDP headers, real SCTP payload incl. CRC32c). Enable it
in **one** process only (server side captures both directions) or
packets duplicate. Where live capture is permitted,
`tshark -i lo -d udp.port==36421,sctp` works the same on the wire.

## Environment variables

| Variable | Meaning |
|---|---|
| `SCTP_SHIM_UDP_PORT` | local UDP encapsulation port (`0` = ephemeral) |
| `SCTP_SHIM_REMOTE_UDP_PORT` | peer UDP encapsulation port (default: peer SCTP port) |
| `SCTP_SHIM_PCAP` | pcap tap output path |
| `SCTP_SHIM_DEBUG` | shim + usrsctp debug logging to stderr |
| `SCTP_SHIM_DISABLE` | pass everything through (kernel SCTP) |
| `SCTP_SHIM_CLOSE_WAIT_MS` | max wait for SHUTDOWN handshake in `close()` (default 1000) |

## Tests

```bash
make -j2 && make test
```

`run_test.sh` runs, all with stock SCTP API binaries + `LD_PRELOAD`:

1. Echo server mirroring e2term (AF_INET6, INITMSG 2/2, nonblock,
   epoll ET, `SCTP_EVENTS`, `sctp_opt_info`, `SCTP_STATUS`) and
   client mirroring e2sim (bind source port, connect AF_INET peer,
   `sctp_sendmsg` PPID `htonl(70)` stream 1, then plain
   `send`/`recv`). Pcap tap on the server →
   `../pcap/shim-echo.pcap`, dissected with tshark; PPID 70 DATA
   chunk asserted.
2. Extra: non-blocking `connect()` without `bind()` (ephemeral UDP
   + SCTP source ports), 100 000-byte message, two sequential
   clients, EOF delivery.
3. Explicit UDP ports 9899/9900 (RFC 6951 style).

See `test-output.log` for the last run.

## Known limitations

- **Multihoming**: usrsctp advertises all local addresses in
  INIT/INIT-ACK; the peer may heartbeat addresses that are
  unreachable/filtered here (extra HEARTBEATs in the pcap). The
  primary path works; `sctp_bindx` extra addresses are best-effort
  (single UDP port).
- **Partial delivery**: messages larger than the stack receive
  buffer (~64–128 KB observed; shim raises SO_RCVBUF to 1 MB best
  effort) are delivered in chunks without `MSG_EOR` until the last
  chunk — same as kernel SCTP, applications must accumulate.
  e2term's 8 KB receive buffer bounds E2AP message size either way.
- **One UDP port per process** (see Addressing).
- `SO_RCVTIMEO`/`SO_SNDTIMEO` are stored, not enforced;
  `MSG_PEEK` may consume; `close()` from another thread does not
  reliably wake a blocked `recv` (use `shutdown()`).
- **fork()** after creating SCTP sockets: usrsctp threads don't
  survive; inherited shim fds are dead in the child (registry is
  cleared so new sockets work). Daemonise before socket creation.
- Statically linked binaries and direct syscalls bypass
  `LD_PRELOAD` interposition, as usual.
- Association ids, TSNs etc. are usrsctp's; `SCTP_STATUS` stream
  counts/state are translated to Linux values.
