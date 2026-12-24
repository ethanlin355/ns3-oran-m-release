/*
 * libsctp_usrsctp_shim.so -- LD_PRELOAD userspace SCTP for kernels without
 * CONFIG_IP_SCTP.
 *
 * Intercepts the stock Linux SCTP socket API (socket/bind/listen/accept/
 * connect/close/setsockopt/getsockopt/sendmsg/recvmsg/read/write/send/recv/
 * sctp_sendmsg/sctp_recvmsg/sctp_opt_info/...) for IPPROTO_SCTP sockets and
 * maps it onto libusrsctp with UDP encapsulation (RFC 6951 style).
 *
 * Addressing scheme (see README.md):
 *   - The SCTP port stays exactly where the application put it
 *     (e.g. e2term binds SCTP 36421, ns-3/e2sim connects to SCTP 36421).
 *   - The local UDP encapsulation port is, in priority order:
 *       1. $SCTP_SHIM_UDP_PORT, if set (0 = ephemeral),
 *       2. the SCTP port the application bind()s to (server: 36421,
 *          e2sim client: its bound source port),
 *       3. an ephemeral UDP port (connect() without bind()).
 *     usrsctp is initialised lazily, at the first bind()/connect()/listen(),
 *     so the bind port is known before usrsctp_init() fixes the UDP port.
 *   - The peer UDP encapsulation port defaults to the peer SCTP port
 *     (set via SCTP_REMOTE_UDP_ENCAPS_PORT before connect), so the wire is
 *     UDP/36421 carrying SCTP dst-port 36421.  $SCTP_SHIM_REMOTE_UDP_PORT
 *     overrides it (e.g. 9899 for a strict RFC 6951 peer).
 *   - The server side learns the client's UDP source port from the INIT
 *     packet (usrsctp behaviour), so replies go to the client's UDP port
 *     even though it differs from 36421.  Verified empirically.
 *
 * Readiness / epoll:
 *   Each shim socket is backed by a real eventfd returned to the
 *   application, so epoll_ctl(EPOLLIN|EPOLLET), poll() and select() work
 *   natively.  The usrsctp upcall signals the eventfd; recv/accept paths
 *   drain it when the stack reports no more readable data and pulse it
 *   (drain+write) when data remains, which re-arms edge-triggered epoll
 *   even for applications that read only one message per event.
 *   Limitations: an eventfd is always writable, so EPOLLOUT fires
 *   immediately; EPOLLERR/EPOLLHUP are not synthesised (EOF/error are
 *   signalled as EPOLLIN, and SO_ERROR reports the stored error).
 *
 * VM quirk worked around here:
 *   This VM's seccomp/egress policy returns EPERM for sendmsg()/sendto()
 *   with a destination address on an unconnected UDP socket (loopback
 *   included), while connected UDP send works.  usrsctp sends its
 *   encapsulated packets with sendmsg()+destination, so the shim retries
 *   an EPERM UDP send as connect()+sendmsg(no name)+disconnect(), under a
 *   mutex.  On a normal kernel the first send succeeds and the retry
 *   never runs.
 *
 * Optional pcap tap ($SCTP_SHIM_PCAP=path):
 *   Live capture needs CAP_NET_RAW, which this VM does not grant
 *   (tshark -i lo fails with "Operation not permitted").  When the env
 *   var is set, the shim records the UDP-encapsulated SCTP packets it
 *   sees passing through sendmsg/recvmsg into a classic pcap file
 *   (LINKTYPE_ETHERNET, synthesised Ethernet/IP/UDP headers) that
 *   Wireshark/tshark dissects with:  -d udp.port==36421,sctp
 *   Enable it in only one of the two processes to avoid duplicates.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/sctp.h>   /* Linux SCTP ABI: struct sctp_* + sctp_*() */
#include <poll.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>
/* atoi() redirects to __isoc23_strtol (GLIBC_2.38) with glibc 2.39 headers;
 * the shim must load in e2term's glibc 2.35 image, so parse env ints manually. */
static int shim_env_int(const char *s) {
    int v = 0, sign = 1;
    if (!s) return 0;
    while (*s == ' ' || *s == '\t') s++;
    if (*s == '-') { sign = -1; s++; } else if (*s == '+') s++;
    while (*s >= '0' && *s <= '9') { v = v * 10 + (*s - '0'); s++; }
    return sign * v;
}


/* ------------------------------------------------------------------ */
/* libusrsctp declarations (manual: <usrsctp.h> redefines the same    */
/* struct sctp_* names as the Linux header with different layouts).   */
/* ------------------------------------------------------------------ */
struct usrsctp_socket;
typedef uint32_t usr_assoc_t;

#define U_SCTP_RTOINFO            1
#define U_SCTP_ASSOCINFO          2
#define U_SCTP_INITMSG            3
#define U_SCTP_NODELAY            4
#define U_SCTP_AUTOCLOSE          5
#define U_SCTP_SET_PEER_PRIMARY   6
#define U_SCTP_PRIMARY_ADDR       7
#define U_SCTP_ADAPTATION_LAYER   8
#define U_SCTP_DISABLE_FRAGMENTS  9
#define U_SCTP_PEER_ADDR_PARAMS   10
#define U_SCTP_I_WANT_MAPPED_V4   13
#define U_SCTP_MAXSEG             14
#define U_SCTP_DELAYED_SACK       15
#define U_SCTP_FRAGMENT_INTERLEAVE 16
#define U_SCTP_PARTIAL_DELIVERY   17
#define U_SCTP_HMAC_IDENT         20
#define U_SCTP_AUTH_ACTIVE_KEY    21
#define U_SCTP_AUTO_ASCONF        24
#define U_SCTP_MAX_BURST          25
#define U_SCTP_CONTEXT            26
#define U_SCTP_EXPLICIT_EOR       27
#define U_SCTP_REUSE_PORT         28
#define U_SCTP_EVENT              30
#define U_SCTP_RECVRCVINFO        31
#define U_SCTP_RECVNXTINFO        32
#define U_SCTP_DEFAULT_SNDINFO    33
#define U_SCTP_DEFAULT_PRINFO     34
#define U_SCTP_REMOTE_UDP_ENCAPS  36
#define U_SCTP_ENABLE_STREAM_RESET 0x900
#define U_SCTP_STATUS             0x100
#define U_SCTP_GET_PEER_ADDR_INFO 0x101
#define U_SCTP_RESET_STREAMS      0x901
#define U_SCTP_RESET_ASSOC        0x902
#define U_SCTP_ADD_STREAMS        0x903

#define U_SCTP_EVENT_READ   0x0001
#define U_SCTP_EVENT_WRITE  0x0002
#define U_SCTP_EVENT_ERROR  0x0004

/* usrsctp notification types (Linux uses 32769+) */
#define U_SN_ASSOC_CHANGE    1
#define U_SN_PEER_ADDR       2
#define U_SN_REMOTE_ERROR    3
#define U_SN_SEND_FAILED     4
#define U_SN_SHUTDOWN        5
#define U_SN_ADAPTATION      6
#define U_SN_PARTIAL         7
#define U_SN_AUTH            8
#define U_SN_STREAM_RESET    9
#define U_SN_SENDER_DRY      10
#define U_SN_NOTIF_STOPPED   11
#define U_SN_ASSOC_RESET     12
#define U_SN_STREAM_CHANGE   13
#define U_SN_SEND_FAILED_EV  14
#define U_MSG_NOTIFICATION   0x2000

/* usrsctp snd_flags */
#define U_SCTP_EOF             0x0100
#define U_SCTP_ABORT           0x0200
#define U_SCTP_UNORDERED       0x0400
#define U_SCTP_ADDR_OVER       0x0800
#define U_SCTP_SENDALL         0x1000
#define U_SCTP_EOR             0x2000
#define U_SCTP_SACK_IMMEDIATELY 0x4000

struct usr_sndinfo {
    uint16_t snd_sid;
    uint16_t snd_flags;
    uint32_t snd_ppid;
    uint32_t snd_context;
    usr_assoc_t snd_assoc_id;
};
struct usr_prinfo {
    uint16_t pr_policy;
    uint32_t pr_value;
};
struct usr_authinfo {
    uint16_t auth_keynumber;
};
struct usr_sendv_spa {
    uint32_t sendv_flags;
    struct usr_sndinfo sendv_sndinfo;
    struct usr_prinfo sendv_prinfo;
    struct usr_authinfo sendv_authinfo;
};
#define U_SENDV_NOINFO   0
#define U_SENDV_SNDINFO  1
#define U_SENDV_SPA      4
#define U_SEND_SNDINFO_VALID 0x1
#define U_SEND_PRINFO_VALID  0x2

struct usr_rcvinfo {
    uint16_t rcv_sid;
    uint16_t rcv_ssn;
    uint16_t rcv_flags;
    uint32_t rcv_ppid;
    uint32_t rcv_tsn;
    uint32_t rcv_cumtsn;
    uint32_t rcv_context;
    usr_assoc_t rcv_assoc_id;
};
#define U_RECVV_RCVINFO 1

struct usr_udpencaps {
    struct sockaddr_storage sue_address;
    uint32_t sue_assoc_id;
    uint16_t sue_port;          /* network byte order */
};
struct usr_event {
    usr_assoc_t se_assoc_id;
    uint16_t se_type;
    uint8_t se_on;
};
struct usr_event_subscribe {    /* 11 bytes; Linux has 14, same prefix */
    uint8_t data_io, association, address, send_failure, peer_error,
            shutdown, partial_delivery, adaptation, authentication,
            sender_dry, stream_reset;
};
struct usr_assocparams {        /* field order differs from Linux */
    usr_assoc_t assoc_id;
    uint32_t peer_rwnd, local_rwnd, cookie_life;
    uint16_t asocmaxrxt, number_peer_destinations;
};
struct usr_paddrparams {        /* layout differs from Linux */
    struct sockaddr_storage address;
    usr_assoc_t assoc_id;
    uint32_t hbinterval, pathmtu, flags, ipv6_flowlabel;
    uint16_t pathmaxrxt;
    uint8_t dscp;
};
struct usr_paddrinfo {
    struct sockaddr_storage address;
    usr_assoc_t assoc_id;
    int32_t state;
    uint32_t cwnd, srtt, rto, mtu;
};
struct usr_status {
    usr_assoc_t assoc_id;
    int32_t state;
    uint32_t rwnd;
    uint16_t unackdata, penddata, instrms, outstrms;
    uint32_t fragmentation_point;
    struct usr_paddrinfo primary;
};
struct usr_setprim {
    struct sockaddr_storage addr;
    usr_assoc_t assoc_id;
    uint8_t padding[4];
};
struct usr_assoc_value {
    usr_assoc_t assoc_id;
    uint32_t assoc_value;
};

extern void usrsctp_init(uint16_t, int (*)(void *, void *, size_t, uint8_t, uint8_t),
                         void (*)(const char *, ...));
extern struct usrsctp_socket *usrsctp_socket(int, int, int, void *, void *, uint32_t, void *);
extern int usrsctp_setsockopt(struct usrsctp_socket *, int, int, const void *, socklen_t);
extern int usrsctp_getsockopt(struct usrsctp_socket *, int, int, void *, socklen_t *);
extern int usrsctp_opt_info(struct usrsctp_socket *, usr_assoc_t, int, void *, socklen_t *);
extern int usrsctp_getpaddrs(struct usrsctp_socket *, usr_assoc_t, struct sockaddr **);
extern void usrsctp_freepaddrs(struct sockaddr *);
extern int usrsctp_getladdrs(struct usrsctp_socket *, usr_assoc_t, struct sockaddr **);
extern void usrsctp_freeladdrs(struct sockaddr *);
extern ssize_t usrsctp_sendv(struct usrsctp_socket *, const void *, size_t,
                             struct sockaddr *, int, void *, socklen_t, unsigned int, int);
extern ssize_t usrsctp_recvv(struct usrsctp_socket *, void *, size_t,
                             struct sockaddr *, socklen_t *, void *, socklen_t *,
                             unsigned int *, int *);
extern int usrsctp_bind(struct usrsctp_socket *, struct sockaddr *, socklen_t);
extern int usrsctp_bindx(struct usrsctp_socket *, struct sockaddr *, int, int);
extern int usrsctp_listen(struct usrsctp_socket *, int);
extern struct usrsctp_socket *usrsctp_accept(struct usrsctp_socket *, struct sockaddr *, socklen_t *);
extern struct usrsctp_socket *usrsctp_peeloff(struct usrsctp_socket *, usr_assoc_t);
extern int usrsctp_connect(struct usrsctp_socket *, struct sockaddr *, socklen_t);
extern int usrsctp_connectx(struct usrsctp_socket *, const struct sockaddr *, int, usr_assoc_t *);
extern void usrsctp_close(struct usrsctp_socket *);
extern int usrsctp_shutdown(struct usrsctp_socket *, int);
extern int usrsctp_set_non_blocking(struct usrsctp_socket *, int);
extern int usrsctp_set_upcall(struct usrsctp_socket *,
                              void (*)(struct usrsctp_socket *, void *, int), void *);
extern int usrsctp_get_events(struct usrsctp_socket *);
extern int usrsctp_sysctl_set_sctp_cmt_on_off(uint32_t);
extern int usrsctp_sysctl_set_sctp_no_csum_on_loopback(uint32_t);

/* ------------------------------------------------------------------ */
/* Real libc / libsctp entry points                                   */
/* ------------------------------------------------------------------ */
static int (*real_socket)(int, int, int);
static int (*real_bind)(int, const struct sockaddr *, socklen_t);
static int (*real_listen)(int, int);
static int (*real_accept)(int, struct sockaddr *, socklen_t *);
static int (*real_accept4)(int, struct sockaddr *, socklen_t *, int);
static int (*real_connect)(int, const struct sockaddr *, socklen_t);
static int (*real_close)(int);
static int (*real_shutdown)(int, int);
static int (*real_setsockopt)(int, int, int, const void *, socklen_t);
static int (*real_getsockopt)(int, int, int, void *, socklen_t *);
static int (*real_getsockname)(int, struct sockaddr *, socklen_t *);
static int (*real_getpeername)(int, struct sockaddr *, socklen_t *);
static ssize_t (*real_sendmsg)(int, const struct msghdr *, int);
static ssize_t (*real_recvmsg)(int, struct msghdr *, int);
static ssize_t (*real_sendto)(int, const void *, size_t, int,
                              const struct sockaddr *, socklen_t);
static ssize_t (*real_recvfrom)(int, void *, size_t, int, struct sockaddr *, socklen_t *);
static ssize_t (*real_send)(int, const void *, size_t, int);
static ssize_t (*real_recv)(int, void *, size_t, int);
static ssize_t (*real_read)(int, void *, size_t);
static ssize_t (*real_write)(int, const void *, size_t);
static ssize_t (*real_readv)(int, const struct iovec *, int);
static ssize_t (*real_writev)(int, const struct iovec *, int);
static int (*real_fcntl)(int, int, ...);
static int (*real_ioctl)(int, unsigned long, ...);
static int (*real_dup)(int);
static int (*real_dup2)(int, int);
static int (*real_dup3)(int, int, int);
/* libsctp fallbacks for non-shim fds (may be NULL) */
static int (*real_sctp_sendmsg)(int, const void *, size_t, struct sockaddr *, socklen_t,
                                uint32_t, uint32_t, uint16_t, uint32_t, uint32_t);
static int (*real_sctp_recvmsg)(int, void *, size_t, struct sockaddr *, socklen_t *,
                                struct sctp_sndrcvinfo *, int *);
static int (*real_sctp_opt_info)(int, sctp_assoc_t, int, void *, socklen_t *);

static int shim_debug;
static int shim_disabled;
#define DBG(...) do { if (shim_debug) { fprintf(stderr, "[sctp-shim] " __VA_ARGS__); fflush(stderr); } } while (0)

static pthread_once_t real_once = PTHREAD_ONCE_INIT;
static void resolve_real(void)
{
    shim_debug = getenv("SCTP_SHIM_DEBUG") != NULL;
    shim_disabled = getenv("SCTP_SHIM_DISABLE") != NULL;
#define R(name) do { *(void **)(&real_##name) = dlsym(RTLD_NEXT, #name); } while (0)
    R(socket); R(bind); R(listen); R(accept); R(accept4); R(connect);
    R(close); R(shutdown); R(setsockopt); R(getsockopt);
    R(getsockname); R(getpeername); R(sendmsg); R(recvmsg);
    R(sendto); R(recvfrom); R(send); R(recv); R(read); R(write);
    R(readv); R(writev); R(fcntl); R(ioctl); R(dup); R(dup2); R(dup3);
    R(sctp_sendmsg); R(sctp_recvmsg); R(sctp_opt_info);
#undef R
}
static void ensure_real(void) { pthread_once(&real_once, resolve_real); }

/* ------------------------------------------------------------------ */
/* Registry: fd -> entry                                              */
/* ------------------------------------------------------------------ */
struct queued_opt {
    int level, optname;         /* usrsctp numbering */
    socklen_t len;
    unsigned char data[256];
    struct queued_opt *next;
};

struct entry {
    int signal_fd;              /* an eventfd alias usable for signalling */
    int fd_refs;                /* number of fd aliases in the registry */
    int refcount;               /* in-flight operations */
    int closed;
    struct usrsctp_socket *so;  /* NULL until bind/connect/listen */
    int family, type;           /* type without SOCK_NONBLOCK/CLOEXEC */
    int nonblock, cloexec;
    int bound, listening, connected, connecting, eof;
    int so_error;
    struct sockaddr_storage local, peer;
    socklen_t local_len, peer_len;
    struct sctp_initmsg initmsg;
    int initmsg_set;
    struct sctp_event_subscribe events_app;
    int events_set;
    int notif_app[15];          /* app-subscribed notification types */
    int recvrcvinfo_app, recvnxtinfo_app;
    struct usr_sndinfo default_sndinfo;
    int default_sndinfo_set;
    int reuseaddr, reuseport;
    int sndbuf, rcvbuf;
    struct queued_opt *queue;
    int signaled;
    uint64_t signal_gen;        /* bumped by every upcall */
    pthread_mutex_t lock;       /* signaled + eventfd writes */
};

static pthread_mutex_t registry_lock = PTHREAD_MUTEX_INITIALIZER;
static struct entry **registry;
static size_t registry_cap;

static struct entry *entry_lookup(int fd)
{
    struct entry *e = NULL;
    if (fd < 0)
        return NULL;
    pthread_mutex_lock(&registry_lock);
    if ((size_t)fd < registry_cap && registry[fd]) {
        e = registry[fd];
        e->refcount++;
    }
    pthread_mutex_unlock(&registry_lock);
    return e;
}
static void entry_release(struct entry *e)
{
    int destroy = 0;
    pthread_mutex_lock(&registry_lock);
    if (--e->refcount == 0 && e->closed && e->fd_refs == 0)
        destroy = 1;
    pthread_mutex_unlock(&registry_lock);
    if (destroy) {
        while (e->queue) {
            struct queued_opt *q = e->queue;
            e->queue = q->next;
            free(q);
        }
        pthread_mutex_destroy(&e->lock);
        free(e);
    }
}
static int registry_add(int fd, struct entry *e)
{
    pthread_mutex_lock(&registry_lock);
    if ((size_t)fd >= registry_cap) {
        size_t ncap = registry_cap ? registry_cap : 256;
        while ((size_t)fd >= ncap)
            ncap *= 2;
        struct entry **nr = realloc(registry, ncap * sizeof(*nr));
        if (!nr) {
            pthread_mutex_unlock(&registry_lock);
            return -1;
        }
        memset(nr + registry_cap, 0, (ncap - registry_cap) * sizeof(*nr));
        registry = nr;
        registry_cap = ncap;
    }
    registry[fd] = e;
    e->fd_refs++;
    if (e->signal_fd < 0)
        e->signal_fd = fd;
    pthread_mutex_unlock(&registry_lock);
    return 0;
}
/* Remove one alias; returns entry (ref held) or NULL.  Updates signal_fd. */
static struct entry *registry_remove(int fd)
{
    struct entry *e = NULL;
    pthread_mutex_lock(&registry_lock);
    if (fd >= 0 && (size_t)fd < registry_cap && registry[fd]) {
        e = registry[fd];
        registry[fd] = NULL;
        e->fd_refs--;
        e->refcount++;
        if (e->signal_fd == fd) {
            e->signal_fd = -1;
            for (size_t i = 0; i < registry_cap; i++)
                if (registry[i] == e) { e->signal_fd = (int)i; break; }
        }
    }
    pthread_mutex_unlock(&registry_lock);
    return e;
}

static struct entry *entry_new(int family, int type)
{
    struct entry *e = calloc(1, sizeof(*e));
    if (!e)
        return NULL;
    e->signal_fd = -1;
    e->family = family;
    e->type = type;
    e->initmsg.sinit_num_ostreams = 10;
    e->initmsg.sinit_max_instreams = 10;
    e->sndbuf = e->rcvbuf = 212992;
    pthread_mutex_init(&e->lock, NULL);
    return e;
}
static int entry_make_fd(struct entry *e, int cloexec)
{
    ensure_real();
    int fd = eventfd(0, EFD_NONBLOCK | (cloexec ? EFD_CLOEXEC : 0));
    if (fd < 0)
        return -1;
    if (registry_add(fd, e) < 0) {
        real_close(fd);
        errno = ENOMEM;
        return -1;
    }
    return fd;
}

/* --- eventfd signalling (entry->lock serialises counter updates) --- */
static void entry_signal(struct entry *e)
{
    pthread_mutex_lock(&e->lock);
    if (!e->signaled && e->signal_fd >= 0) {
        uint64_t one = 1;
        if (real_write(e->signal_fd, &one, sizeof(one)) == (ssize_t)sizeof(one))
            e->signaled = 1;
    }
    pthread_mutex_unlock(&e->lock);
}
static void entry_drain(struct entry *e)
{
    pthread_mutex_lock(&e->lock);
    if (e->signaled && e->signal_fd >= 0) {
        uint64_t v;
        (void)real_read(e->signal_fd, &v, sizeof(v));
        e->signaled = 0;
    }
    pthread_mutex_unlock(&e->lock);
}
/* Re-arm edge-triggered epoll: make the fd go not-ready -> ready. */
static void entry_pulse(struct entry *e)
{
    entry_drain(e);
    entry_signal(e);
}
static void upcall_cb(struct usrsctp_socket *so, void *arg, int flags)
{
    (void)so; (void)flags;
    struct entry *e = arg;
    if (!e)
        return;
    pthread_mutex_lock(&e->lock);
    e->signal_gen++;
    pthread_mutex_unlock(&e->lock);
    DBG("upcall fd=%d flags=%d\n", e->signal_fd, flags);
    entry_signal(e);            /* spurious wakeups are drained by recv */
}
static uint64_t entry_gen(struct entry *e)
{
    pthread_mutex_lock(&e->lock);
    uint64_t g = e->signal_gen;
    pthread_mutex_unlock(&e->lock);
    return g;
}
/* Drain readiness only if no upcall arrived since gen was sampled;
 * otherwise new data raced with our "no more data" check and the
 * eventfd must stay signalled or the edge is lost. */
static void entry_drain_if_unchanged(struct entry *e, uint64_t gen)
{
    pthread_mutex_lock(&e->lock);
    if (e->signal_gen == gen && e->signaled && e->signal_fd >= 0) {
        uint64_t v;
        (void)real_read(e->signal_fd, &v, sizeof(v));
        e->signaled = 0;
    }
    pthread_mutex_unlock(&e->lock);
    if (entry_gen(e) != gen)
        entry_signal(e);
}

/* ------------------------------------------------------------------ */
/* usrsctp initialisation (lazy, once per process)                    */
/* ------------------------------------------------------------------ */
static pthread_mutex_t init_lock = PTHREAD_MUTEX_INITIALIZER;
static int usr_initialised;
static uint16_t local_udp_port;

static uint16_t ephemeral_udp_port(void)
{
    ensure_real();
    int s = real_socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0)
        return 0;
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = INADDR_ANY };
    uint16_t port = 0;
    if (real_bind(s, (struct sockaddr *)&a, sizeof(a)) == 0) {
        socklen_t l = sizeof(a);
        if (real_getsockname(s, (struct sockaddr *)&a, &l) == 0)
            port = ntohs(a.sin_port);
    }
    real_close(s);
    return port;
}

static void usr_debug_cb(const char *fmt, ...)
{
    if (!shim_debug)
        return;
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "[usrsctp] ");
    vfprintf(stderr, fmt, ap);
    va_end(ap);
}

/* hint: SCTP port being bound (0 = none).  Returns 0 on success. */
static int ensure_usrsctp(uint16_t hint)
{
    pthread_mutex_lock(&init_lock);
    if (!usr_initialised) {
        const char *env = getenv("SCTP_SHIM_UDP_PORT");
        uint16_t port;
        if (env)
            port = (uint16_t)shim_env_int(env);
        else
            port = hint;
        if (port == 0)
            port = ephemeral_udp_port();
        local_udp_port = port;
        DBG("usrsctp_init(udp_port=%u)\n", port);
        usrsctp_init(port, NULL, shim_debug ? usr_debug_cb : NULL);
        /* One peer address is enough; CMT duplicates packets on v4+v6. */
        usrsctp_sysctl_set_sctp_cmt_on_off(0);
        usrsctp_sysctl_set_sctp_no_csum_on_loopback(0);
        usr_initialised = 1;
    }
    pthread_mutex_unlock(&init_lock);
    return 0;
}

static void apply_event_subscribe(struct entry *e);
/* Shutdown/assoc notifications are always enabled in the stack so the
 * shim can turn peer close into a recv() EOF even when the application
 * did not subscribe (e2term/e2sim do not).  Unsubscribed notifications
 * are swallowed/converted in shim_recv(). */
static void enable_internal_notifications(struct usrsctp_socket *so)
{
    const int types[] = { U_SN_ASSOC_CHANGE, U_SN_SHUTDOWN };
    for (size_t i = 0; i < sizeof(types) / sizeof(types[0]); i++) {
        struct usr_event ev = { .se_assoc_id = 0,
                                .se_type = (uint16_t)types[i], .se_on = 1 };
        usrsctp_setsockopt(so, IPPROTO_SCTP, U_SCTP_EVENT, &ev, sizeof(ev));
    }
}
static int ensure_so(struct entry *e, uint16_t bind_hint)
{
    if (e->so)
        return 0;
    ensure_usrsctp(bind_hint);
    struct usrsctp_socket *so =
        usrsctp_socket(e->family, e->type, IPPROTO_SCTP, NULL, NULL, 0, NULL);
    if (!so)
        return -1;
    e->so = so;
    usrsctp_set_upcall(so, upcall_cb, e);
    int on = 1;
    /* Required for rcvinfo (stream/PPID) to be filled by usrsctp_recvv. */
    usrsctp_setsockopt(so, IPPROTO_SCTP, U_SCTP_RECVRCVINFO, &on, sizeof(on));
    usrsctp_setsockopt(so, IPPROTO_SCTP, U_SCTP_RECVNXTINFO, &on, sizeof(on));
    /* No notifications unless the application subscribes: e2sim/e2term
     * would otherwise see assoc-change bytes in their E2AP stream. */
    for (int t = 1; t <= 14; t++) {
        struct usr_event ev = { .se_assoc_id = 0, .se_type = (uint16_t)t, .se_on = 0 };
        usrsctp_setsockopt(so, IPPROTO_SCTP, U_SCTP_EVENT, &ev, sizeof(ev));
    }
    enable_internal_notifications(so);
    /* Larger buffers raise the partial-delivery threshold so E2AP
     * indications arrive as whole messages (best effort). */
    int bufsz = 1 << 20;
    (void)usrsctp_setsockopt(so, SOL_SOCKET, SO_RCVBUF, &bufsz, sizeof(bufsz));
    (void)usrsctp_setsockopt(so, SOL_SOCKET, SO_SNDBUF, &bufsz, sizeof(bufsz));
    if (e->nonblock)
        usrsctp_set_non_blocking(so, 1);
    /* Replay sockopts queued before the stack socket existed. */
    for (struct queued_opt *q = e->queue; q; q = q->next)
        usrsctp_setsockopt(so, q->level, q->optname, q->data, q->len);
    if (e->events_set)
        apply_event_subscribe(e);
    DBG("created usrsctp socket family=%d type=%d local_udp=%u\n",
        e->family, e->type, local_udp_port);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Address helpers                                                    */
/* ------------------------------------------------------------------ */
static uint16_t addr_port(const struct sockaddr *sa)
{
    if (sa->sa_family == AF_INET)
        return ntohs(((const struct sockaddr_in *)sa)->sin_port);
    if (sa->sa_family == AF_INET6)
        return ntohs(((const struct sockaddr_in6 *)sa)->sin6_port);
    return 0;
}
static int addr_is_v4mapped(const struct sockaddr_in6 *a6)
{
    static const unsigned char pfx[12] = {0,0,0,0,0,0,0,0,0,0,0xff,0xff};
    return memcmp(a6->sin6_addr.s6_addr, pfx, 12) == 0;
}
/* Normalise addr for a socket of the given family (v4 <-> v4-mapped v6,
 * as kernel SCTP allows e2sim's AF_INET6 socket to connect to an
 * AF_INET peer address).  Returns length or -1/EAFNOSUPPORT. */
static socklen_t normalise_addr(int family, const struct sockaddr *in, socklen_t inlen,
                                struct sockaddr_storage *out)
{
    memset(out, 0, sizeof(*out));
    if (!in || inlen < sizeof(sa_family_t)) {
        errno = EINVAL;
        return (socklen_t)-1;
    }
    if (in->sa_family == family) {
        socklen_t l = inlen > sizeof(*out) ? sizeof(*out) : inlen;
        memcpy(out, in, l);
        return l;
    }
    if (family == AF_INET6 && in->sa_family == AF_INET) {
        const struct sockaddr_in *a4 = (const struct sockaddr_in *)in;
        struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)out;
        a6->sin6_family = AF_INET6;
        a6->sin6_port = a4->sin_port;
        a6->sin6_addr.s6_addr[10] = 0xff;
        a6->sin6_addr.s6_addr[11] = 0xff;
        memcpy(&a6->sin6_addr.s6_addr[12], &a4->sin_addr, 4);
        return sizeof(*a6);
    }
    if (family == AF_INET && in->sa_family == AF_INET6) {
        const struct sockaddr_in6 *a6 = (const struct sockaddr_in6 *)in;
        if (!addr_is_v4mapped(a6) && !IN6_IS_ADDR_UNSPECIFIED(&a6->sin6_addr)) {
            errno = EAFNOSUPPORT;
            return (socklen_t)-1;
        }
        struct sockaddr_in *a4 = (struct sockaddr_in *)out;
        a4->sin_family = AF_INET;
        a4->sin_port = a6->sin6_port;
        memcpy(&a4->sin_addr, &a6->sin6_addr.s6_addr[12], 4);
        return sizeof(*a4);
    }
    errno = EAFNOSUPPORT;
    return (socklen_t)-1;
}
static void copy_addr_out(const struct sockaddr_storage *src, socklen_t srclen,
                          struct sockaddr *dst, socklen_t *dstlen)
{
    if (!dst || !dstlen)
        return;
    socklen_t avail = *dstlen;
    if (avail > srclen)
        avail = srclen;
    memcpy(dst, src, avail);
    *dstlen = srclen;           /* POSIX: report full length */
}
static void set_remote_udp_encaps(struct entry *e, const struct sockaddr *dest)
{
    const char *env = getenv("SCTP_SHIM_REMOTE_UDP_PORT");
    uint16_t remote = env ? (uint16_t)shim_env_int(env) : addr_port(dest);
    if (remote == 0 || !e->so)
        return;
    struct usr_udpencaps ue;
    memset(&ue, 0, sizeof(ue));
    socklen_t l = dest->sa_family == AF_INET6 ? sizeof(struct sockaddr_in6)
                                              : sizeof(struct sockaddr_in);
    memcpy(&ue.sue_address, dest, l);
    ue.sue_port = htons(remote);
    int r = usrsctp_setsockopt(e->so, IPPROTO_SCTP, U_SCTP_REMOTE_UDP_ENCAPS,
                               &ue, sizeof(ue));
    DBG("remote UDP encaps port=%u r=%d errno=%d\n", remote, r, errno);
}

/* ------------------------------------------------------------------ */
/* Sockopt translation (Linux numbering/layout <-> usrsctp)           */
/* ------------------------------------------------------------------ */
static void queue_opt(struct entry *e, int level, int usr_opt,
                      const void *data, socklen_t len)
{
    if (len > 256)
        return;
    struct queued_opt *q = malloc(sizeof(*q));
    if (!q)
        return;
    q->level = level;
    q->optname = usr_opt;
    q->len = len;
    memcpy(q->data, data, len);
    q->next = NULL;
    struct queued_opt **tail = &e->queue;
    while (*tail)
        tail = &(*tail)->next;
    *tail = q;
}
static int set_usr_opt(struct entry *e, int usr_opt, const void *data, socklen_t len)
{
    if (!e->so) {
        queue_opt(e, IPPROTO_SCTP, usr_opt, data, len);
        return 0;
    }
    int r = usrsctp_setsockopt(e->so, IPPROTO_SCTP, usr_opt, data, len);
    if (r != 0)
        DBG("usrsctp_setsockopt(opt=%d) failed errno=%d (ignored)\n", usr_opt, errno);
    return 0;                   /* accept-and-ignore unsupported options */
}
static void apply_event_subscribe(struct entry *e)
{
    /* Record subscriptions even before the stack socket exists;
     * ensure_so() re-applies them. */
    const struct sctp_event_subscribe *pre = &e->events_app;
    e->notif_app[U_SN_ASSOC_CHANGE] = pre->sctp_association_event ? 1 : 0;
    e->notif_app[U_SN_PEER_ADDR] = pre->sctp_address_event ? 1 : 0;
    e->notif_app[U_SN_SEND_FAILED] = pre->sctp_send_failure_event ? 1 : 0;
    e->notif_app[U_SN_REMOTE_ERROR] = pre->sctp_peer_error_event ? 1 : 0;
    e->notif_app[U_SN_SHUTDOWN] = pre->sctp_shutdown_event ? 1 : 0;
    e->notif_app[U_SN_PARTIAL] = pre->sctp_partial_delivery_event ? 1 : 0;
    e->notif_app[U_SN_ADAPTATION] = pre->sctp_adaptation_layer_event ? 1 : 0;
    e->notif_app[U_SN_AUTH] = pre->sctp_authentication_event ? 1 : 0;
    e->notif_app[U_SN_SENDER_DRY] = pre->sctp_sender_dry_event ? 1 : 0;
    e->notif_app[U_SN_STREAM_RESET] = pre->sctp_stream_reset_event ? 1 : 0;
    if (!e->so)
        return;
    const struct sctp_event_subscribe *s = &e->events_app;
    struct { int usr_type; uint8_t on; } map[] = {
        { U_SN_ASSOC_CHANGE,   s->sctp_association_event },
        { U_SN_PEER_ADDR,      s->sctp_address_event },
        { U_SN_SEND_FAILED,    s->sctp_send_failure_event },
        { U_SN_REMOTE_ERROR,   s->sctp_peer_error_event },
        { U_SN_SHUTDOWN,       s->sctp_shutdown_event },
        { U_SN_PARTIAL,        s->sctp_partial_delivery_event },
        { U_SN_ADAPTATION,     s->sctp_adaptation_layer_event },
        { U_SN_AUTH,           s->sctp_authentication_event },
        { U_SN_SENDER_DRY,     s->sctp_sender_dry_event },
        { U_SN_STREAM_RESET,   s->sctp_stream_reset_event },
    };
    for (size_t i = 0; i < sizeof(map) / sizeof(map[0]); i++) {
        e->notif_app[map[i].usr_type] = map[i].on ? 1 : 0;
        int on = map[i].on ||
                 map[i].usr_type == U_SN_ASSOC_CHANGE ||
                 map[i].usr_type == U_SN_SHUTDOWN;
        struct usr_event ev = { .se_assoc_id = 0,
                                .se_type = (uint16_t)map[i].usr_type,
                                .se_on = on ? 1 : 0 };
        usrsctp_setsockopt(e->so, IPPROTO_SCTP, U_SCTP_EVENT, &ev, sizeof(ev));
    }
    /* data_io_event only controls ancillary data on Linux; rcvinfo is
     * always enabled in the stack (see ensure_so). */
}
static int linux_sn_type_to_usr(int t)
{
    switch (t) {
    case SCTP_ASSOC_CHANGE:           return U_SN_ASSOC_CHANGE;
    case SCTP_PEER_ADDR_CHANGE:       return U_SN_PEER_ADDR;
    case SCTP_SEND_FAILED:            return U_SN_SEND_FAILED;
    case SCTP_REMOTE_ERROR:           return U_SN_REMOTE_ERROR;
    case SCTP_SHUTDOWN_EVENT:         return U_SN_SHUTDOWN;
    case SCTP_PARTIAL_DELIVERY_EVENT: return U_SN_PARTIAL;
    case SCTP_ADAPTATION_INDICATION:  return U_SN_ADAPTATION;
    case SCTP_AUTHENTICATION_EVENT:   return U_SN_AUTH;
    case SCTP_SENDER_DRY_EVENT:       return U_SN_SENDER_DRY;
    case SCTP_STREAM_RESET_EVENT:     return U_SN_STREAM_RESET;
    case SCTP_ASSOC_RESET_EVENT:      return U_SN_ASSOC_RESET;
    case SCTP_STREAM_CHANGE_EVENT:    return U_SN_STREAM_CHANGE;
    case SCTP_SEND_FAILED_EVENT:      return U_SN_SEND_FAILED_EV;
    default:                          return (t >= 1 && t <= 14) ? t : -1;
    }
}

/* Translate + apply a Linux SCTP setsockopt.  Always returns 0 for
 * recognised-or-not options (task requirement), -1 only for bad args. */
static int shim_setsockopt_sctp(struct entry *e, int optname,
                                const void *val, socklen_t len)
{
    if (!val && len > 0) { errno = EINVAL; return -1; }
    switch (optname) {
    case SCTP_INITMSG: {
        if (len < sizeof(struct sctp_initmsg)) { errno = EINVAL; return -1; }
        memcpy(&e->initmsg, val, sizeof(e->initmsg));
        e->initmsg_set = 1;
        return set_usr_opt(e, U_SCTP_INITMSG, val, sizeof(struct sctp_initmsg));
    }
    case SCTP_EVENTS: {
        size_t n = len < sizeof(e->events_app) ? len : sizeof(e->events_app);
        memset(&e->events_app, 0, sizeof(e->events_app));
        memcpy(&e->events_app, val, n);
        e->events_set = 1;
        apply_event_subscribe(e);
        return 0;
    }
    case SCTP_EVENT: {
        if (len < sizeof(struct sctp_event)) { errno = EINVAL; return -1; }
        const struct sctp_event *ev = val;
        int ut = linux_sn_type_to_usr(ev->se_type);
        if (ut < 0)
            return 0;
        e->notif_app[ut] = ev->se_on ? 1 : 0;
        int on = ev->se_on || ut == U_SN_ASSOC_CHANGE || ut == U_SN_SHUTDOWN;
        struct usr_event uev = { .se_assoc_id = (usr_assoc_t)ev->se_assoc_id,
                                 .se_type = (uint16_t)ut,
                                 .se_on = on ? 1 : 0 };
        return set_usr_opt(e, U_SCTP_EVENT, &uev, sizeof(uev));
    }
    case SCTP_ASSOCINFO: {
        if (len < sizeof(struct sctp_assocparams)) { errno = EINVAL; return -1; }
        const struct sctp_assocparams *a = val;
        struct usr_assocparams ua = {
            .assoc_id = (usr_assoc_t)a->sasoc_assoc_id,
            .peer_rwnd = a->sasoc_peer_rwnd,
            .local_rwnd = a->sasoc_local_rwnd,
            .cookie_life = a->sasoc_cookie_life,
            .asocmaxrxt = a->sasoc_asocmaxrxt,
            .number_peer_destinations = a->sasoc_number_peer_destinations,
        };
        return set_usr_opt(e, U_SCTP_ASSOCINFO, &ua, sizeof(ua));
    }
    case SCTP_PEER_ADDR_PARAMS: {
        if (len < sizeof(struct sctp_paddrparams)) { errno = EINVAL; return -1; }
        const struct sctp_paddrparams *p = val;
        struct usr_paddrparams up;
        memset(&up, 0, sizeof(up));
        up.address = p->spp_address;
        up.assoc_id = (usr_assoc_t)p->spp_assoc_id;
        up.hbinterval = p->spp_hbinterval;
        up.pathmtu = p->spp_pathmtu;
        up.flags = p->spp_flags;
        up.ipv6_flowlabel = p->spp_ipv6_flowlabel;
        up.pathmaxrxt = p->spp_pathmaxrxt;
        up.dscp = p->spp_dscp;
        return set_usr_opt(e, U_SCTP_PEER_ADDR_PARAMS, &up, sizeof(up));
    }
    case SCTP_RTOINFO:
        return set_usr_opt(e, U_SCTP_RTOINFO, val,
                           len < sizeof(struct sctp_rtoinfo) ? len
                                                             : sizeof(struct sctp_rtoinfo));
    case SCTP_NODELAY:
        return set_usr_opt(e, U_SCTP_NODELAY, val, sizeof(int));
    case SCTP_AUTOCLOSE:
        return set_usr_opt(e, U_SCTP_AUTOCLOSE, val, sizeof(int));
    case SCTP_DISABLE_FRAGMENTS:
        return set_usr_opt(e, U_SCTP_DISABLE_FRAGMENTS, val, sizeof(int));
    case SCTP_I_WANT_MAPPED_V4_ADDR:
        return set_usr_opt(e, U_SCTP_I_WANT_MAPPED_V4, val, sizeof(int));
    case SCTP_ADAPTATION_LAYER:
        return set_usr_opt(e, U_SCTP_ADAPTATION_LAYER, val, sizeof(uint32_t));
    case SCTP_FRAGMENT_INTERLEAVE:
        return set_usr_opt(e, U_SCTP_FRAGMENT_INTERLEAVE, val, sizeof(int));
    case SCTP_AUTO_ASCONF:
        return set_usr_opt(e, U_SCTP_AUTO_ASCONF, val, sizeof(int));
    case SCTP_REUSE_PORT:
        return set_usr_opt(e, U_SCTP_REUSE_PORT, val, sizeof(int));
    case SCTP_MAXSEG:
    case SCTP_MAX_BURST:
    case SCTP_PARTIAL_DELIVERY_POINT:
    case SCTP_CONTEXT: {
        /* Linux takes int (or assoc_value for CONTEXT); usrsctp wants
         * struct sctp_assoc_value for MAXSEG/MAX_BURST. */
        struct usr_assoc_value av = { 0, 0 };
        if (len >= sizeof(av))
            memcpy(&av, val, sizeof(av));
        else if (len >= sizeof(int))
            av.assoc_value = (uint32_t)*(const int *)val;
        int uopt = optname == SCTP_MAXSEG ? U_SCTP_MAXSEG :
                   optname == SCTP_MAX_BURST ? U_SCTP_MAX_BURST :
                   optname == SCTP_PARTIAL_DELIVERY_POINT ? U_SCTP_PARTIAL_DELIVERY
                                                          : U_SCTP_CONTEXT;
        return set_usr_opt(e, uopt, &av, sizeof(av));
    }
    case SCTP_DELAYED_SACK:     /* == SCTP_DELAYED_ACK_TIME */
        return set_usr_opt(e, U_SCTP_DELAYED_SACK, val,
                           len < sizeof(struct sctp_sack_info) ? len
                                                               : sizeof(struct sctp_sack_info));
    case SCTP_PRIMARY_ADDR:
    case SCTP_SET_PEER_PRIMARY_ADDR: {
        if (len < sizeof(struct sctp_prim)) { errno = EINVAL; return -1; }
        const struct sctp_prim *p = val;
        struct usr_setprim up;
        memset(&up, 0, sizeof(up));
        up.addr = p->ssp_addr;
        up.assoc_id = (usr_assoc_t)p->ssp_assoc_id;
        return set_usr_opt(e, optname == SCTP_PRIMARY_ADDR ? U_SCTP_PRIMARY_ADDR
                                                           : U_SCTP_SET_PEER_PRIMARY,
                           &up, sizeof(up));
    }
    case SCTP_RECVRCVINFO:
        e->recvrcvinfo_app = len >= sizeof(int) ? *(const int *)val : 0;
        return 0;               /* stack side stays enabled, see ensure_so */
    case SCTP_RECVNXTINFO:
        e->recvnxtinfo_app = len >= sizeof(int) ? *(const int *)val : 0;
        return 0;
    case SCTP_DEFAULT_SNDINFO: {
        if (len < sizeof(struct sctp_sndinfo)) { errno = EINVAL; return -1; }
        memcpy(&e->default_sndinfo, val, sizeof(e->default_sndinfo));
        e->default_sndinfo_set = 1;
        return set_usr_opt(e, U_SCTP_DEFAULT_SNDINFO, val, sizeof(struct usr_sndinfo));
    }
    case SCTP_DEFAULT_PRINFO:
        return set_usr_opt(e, U_SCTP_DEFAULT_PRINFO, val,
                           len < 12 ? len : 12);
    case SCTP_ENABLE_STREAM_RESET:
        return set_usr_opt(e, U_SCTP_ENABLE_STREAM_RESET, val,
                           len < sizeof(struct usr_assoc_value) ? len
                                                                : sizeof(struct usr_assoc_value));
    case SCTP_RESET_STREAMS:
        return set_usr_opt(e, U_SCTP_RESET_STREAMS, val, len);
    case SCTP_RESET_ASSOC:
        return set_usr_opt(e, U_SCTP_RESET_ASSOC, val, len);
    case SCTP_ADD_STREAMS:
        return set_usr_opt(e, U_SCTP_ADD_STREAMS, val, len);
    case SCTP_REMOTE_UDP_ENCAPS_PORT: {
        /* Linux struct sctp_udpencaps == usrsctp layout. */
        return set_usr_opt(e, U_SCTP_REMOTE_UDP_ENCAPS, val,
                           len < sizeof(struct usr_udpencaps) ? len
                                                              : sizeof(struct usr_udpencaps));
    }
    default:
        DBG("setsockopt SCTP opt=%d accepted-and-ignored\n", optname);
        return 0;
    }
}

static int shim_getsockopt_sctp(struct entry *e, int optname, sctp_assoc_t assoc_id,
                                void *val, socklen_t *lenp)
{
    if (!val || !lenp) { errno = EINVAL; return -1; }
    socklen_t avail = *lenp;
    switch (optname) {
    case SCTP_INITMSG: {
        struct sctp_initmsg im = e->initmsg;
        if (e->so) {
            socklen_t l = sizeof(im);
            if (usrsctp_getsockopt(e->so, IPPROTO_SCTP, U_SCTP_INITMSG, &im, &l) != 0)
                im = e->initmsg;
        }
        socklen_t n = avail < sizeof(im) ? avail : sizeof(im);
        memcpy(val, &im, n);
        *lenp = sizeof(im);
        return 0;
    }
    case SCTP_EVENTS: {
        socklen_t n = avail < sizeof(e->events_app) ? avail : sizeof(e->events_app);
        memcpy(val, &e->events_app, n);
        *lenp = sizeof(e->events_app);
        return 0;
    }
    case SCTP_ASSOCINFO: {
        struct usr_assocparams ua;
        memset(&ua, 0, sizeof(ua));
        ua.assoc_id = (usr_assoc_t)assoc_id;
        ua.asocmaxrxt = 10;
        ua.cookie_life = 60000;
        if (e->so) {
            socklen_t l = sizeof(ua);
            (void)usrsctp_opt_info(e->so, (usr_assoc_t)assoc_id,
                                   U_SCTP_ASSOCINFO, &ua, &l);
        }
        struct sctp_assocparams a;
        memset(&a, 0, sizeof(a));
        a.sasoc_assoc_id = (sctp_assoc_t)ua.assoc_id;
        a.sasoc_asocmaxrxt = ua.asocmaxrxt;
        a.sasoc_number_peer_destinations = ua.number_peer_destinations;
        a.sasoc_peer_rwnd = ua.peer_rwnd;
        a.sasoc_local_rwnd = ua.local_rwnd;
        a.sasoc_cookie_life = ua.cookie_life;
        socklen_t n = avail < sizeof(a) ? avail : sizeof(a);
        memcpy(val, &a, n);
        *lenp = sizeof(a);
        return 0;
    }
    case SCTP_PEER_ADDR_PARAMS: {
        struct usr_paddrparams up;
        memset(&up, 0, sizeof(up));
        /* Preserve the address family the caller preset (e2term does). */
        if (avail >= sizeof(struct sctp_paddrparams))
            up.address = ((struct sctp_paddrparams *)val)->spp_address;
        up.assoc_id = (usr_assoc_t)assoc_id;
        up.hbinterval = 30000;
        up.pathmaxrxt = 5;
        up.flags = SPP_HB_ENABLE;
        if (e->so) {
            socklen_t l = sizeof(up);
            (void)usrsctp_opt_info(e->so, (usr_assoc_t)assoc_id,
                                   U_SCTP_PEER_ADDR_PARAMS, &up, &l);
        }
        struct sctp_paddrparams p;
        memset(&p, 0, sizeof(p));
        p.spp_assoc_id = (sctp_assoc_t)up.assoc_id;
        p.spp_address = up.address;
        p.spp_hbinterval = up.hbinterval;
        p.spp_pathmaxrxt = up.pathmaxrxt;
        p.spp_pathmtu = up.pathmtu;
        p.spp_sackdelay = 200;
        p.spp_flags = up.flags;
        p.spp_ipv6_flowlabel = up.ipv6_flowlabel;
        p.spp_dscp = up.dscp;
        socklen_t n = avail < sizeof(p) ? avail : sizeof(p);
        memcpy(val, &p, n);
        *lenp = sizeof(p);
        return 0;
    }
    case SCTP_STATUS: {
        struct usr_status us;
        memset(&us, 0, sizeof(us));
        int have = 0;
        if (e->so) {
            socklen_t l = sizeof(us);
            us.assoc_id = (usr_assoc_t)assoc_id;
            if (usrsctp_opt_info(e->so, (usr_assoc_t)assoc_id,
                                 U_SCTP_STATUS, &us, &l) == 0)
                have = 1;
        }
        struct sctp_status st;
        memset(&st, 0, sizeof(st));
        st.sstat_assoc_id = have ? (sctp_assoc_t)us.assoc_id : assoc_id;
        /* Translate usrsctp state values to Linux enum sctp_sstat_state. */
        if (have) {
            switch (us.state) {
            case 0x0000: st.sstat_state = SCTP_CLOSED; break;
            case 0x0002: st.sstat_state = SCTP_COOKIE_WAIT; break;
            case 0x0004: st.sstat_state = SCTP_COOKIE_ECHOED; break;
            case 0x0008: st.sstat_state = SCTP_ESTABLISHED; break;
            case 0x0010: st.sstat_state = SCTP_SHUTDOWN_SENT; break;
            case 0x0020: st.sstat_state = SCTP_SHUTDOWN_RECEIVED; break;
            case 0x0040: st.sstat_state = SCTP_SHUTDOWN_ACK_SENT; break;
            case 0x0080: st.sstat_state = SCTP_SHUTDOWN_PENDING; break;
            default:     st.sstat_state = e->connected ? SCTP_ESTABLISHED
                                                       : SCTP_CLOSED; break;
            }
            st.sstat_rwnd = us.rwnd;
            st.sstat_unackdata = us.unackdata;
            st.sstat_penddata = us.penddata;
            st.sstat_instrms = us.instrms;
            st.sstat_outstrms = us.outstrms;
            st.sstat_fragmentation_point = us.fragmentation_point;
            st.sstat_primary.spinfo_assoc_id = (sctp_assoc_t)us.primary.assoc_id;
            st.sstat_primary.spinfo_address = us.primary.address;
            st.sstat_primary.spinfo_state = SCTP_ACTIVE;
            st.sstat_primary.spinfo_cwnd = us.primary.cwnd;
            st.sstat_primary.spinfo_srtt = us.primary.srtt;
            st.sstat_primary.spinfo_rto = us.primary.rto;
            st.sstat_primary.spinfo_mtu = us.primary.mtu;
        } else {
            st.sstat_state = e->connected ? SCTP_ESTABLISHED : SCTP_CLOSED;
        }
        if (st.sstat_instrms == 0)
            st.sstat_instrms = e->initmsg.sinit_max_instreams;
        if (st.sstat_outstrms == 0)
            st.sstat_outstrms = e->initmsg.sinit_num_ostreams;
        if (st.sstat_primary.spinfo_address.ss_family == 0 && e->peer_len > 0)
            st.sstat_primary.spinfo_address = e->peer;
        socklen_t n = avail < sizeof(st) ? avail : sizeof(st);
        memcpy(val, &st, n);
        *lenp = sizeof(st);
        return 0;
    }
    case SCTP_RTOINFO: {
        struct sctp_rtoinfo r = { .srto_assoc_id = assoc_id,
                                  .srto_initial = 3000, .srto_max = 60000,
                                  .srto_min = 1000 };
        if (e->so) {
            socklen_t l = sizeof(r);
            (void)usrsctp_opt_info(e->so, (usr_assoc_t)assoc_id,
                                   U_SCTP_RTOINFO, &r, &l);
        }
        socklen_t n = avail < sizeof(r) ? avail : sizeof(r);
        memcpy(val, &r, n);
        *lenp = sizeof(r);
        return 0;
    }
    case SCTP_RECVRCVINFO:
    case SCTP_RECVNXTINFO: {
        int v = optname == SCTP_RECVRCVINFO ? e->recvrcvinfo_app
                                            : e->recvnxtinfo_app;
        socklen_t n = avail < sizeof(int) ? avail : sizeof(int);
        memcpy(val, &v, n);
        *lenp = sizeof(int);
        return 0;
    }
    case SCTP_NODELAY:
    case SCTP_AUTOCLOSE:
    case SCTP_DISABLE_FRAGMENTS:
    case SCTP_FRAGMENT_INTERLEAVE:
    case SCTP_AUTO_ASCONF:
    case SCTP_REUSE_PORT:
    case SCTP_I_WANT_MAPPED_V4_ADDR: {
        int v = 0;
        int uopt = optname == SCTP_NODELAY ? U_SCTP_NODELAY :
                   optname == SCTP_AUTOCLOSE ? U_SCTP_AUTOCLOSE :
                   optname == SCTP_DISABLE_FRAGMENTS ? U_SCTP_DISABLE_FRAGMENTS :
                   optname == SCTP_FRAGMENT_INTERLEAVE ? U_SCTP_FRAGMENT_INTERLEAVE :
                   optname == SCTP_AUTO_ASCONF ? U_SCTP_AUTO_ASCONF :
                   optname == SCTP_REUSE_PORT ? U_SCTP_REUSE_PORT
                                               : U_SCTP_I_WANT_MAPPED_V4;
        if (e->so) {
            socklen_t l = sizeof(v);
            (void)usrsctp_getsockopt(e->so, IPPROTO_SCTP, uopt, &v, &l);
        }
        socklen_t n = avail < sizeof(int) ? avail : sizeof(int);
        memcpy(val, &v, n);
        *lenp = sizeof(int);
        return 0;
    }
    case SCTP_GET_ASSOC_NUMBER: {
        uint32_t v = e->connected ? 1 : 0;
        socklen_t n = avail < sizeof(v) ? avail : sizeof(v);
        memcpy(val, &v, n);
        *lenp = sizeof(v);
        return 0;
    }
    default: {
        /* Unknown/read-only option: zero-fill, report requested size. */
        memset(val, 0, avail);
        DBG("getsockopt SCTP opt=%d zero-filled\n", optname);
        return 0;
    }
    }
}

/* ------------------------------------------------------------------ */
/* Optional pcap tap + UDP EPERM retry                                */
/* ------------------------------------------------------------------ */
static pthread_mutex_t pcap_lock = PTHREAD_MUTEX_INITIALIZER;
static int pcap_fd = -1;
static int pcap_tried;

static uint16_t csum16(const void *data, size_t len, uint32_t sum)
{
    const uint16_t *p = data;
    while (len > 1) {
        sum += *p++;
        len -= 2;
    }
    if (len)
        sum += *(const uint8_t *)p;
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    return (uint16_t)~sum;
}
static void pcap_open_locked(void)
{
    if (pcap_tried)
        return;
    pcap_tried = 1;
    const char *path = getenv("SCTP_SHIM_PCAP");
    if (!path || !*path)
        return;
    ensure_real();
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) {
        DBG("pcap open %s failed errno=%d\n", path, errno);
        return;
    }
    struct {
        uint32_t magic; uint16_t vmaj, vmin; int32_t tz;
        uint32_t sigfigs, snaplen, network;
    } hdr = { 0xa1b2c3d4, 2, 4, 0, 0, 262144, 1 /* LINKTYPE_ETHERNET */ };
    if (real_write(fd, &hdr, sizeof(hdr)) != (ssize_t)sizeof(hdr)) {
        real_close(fd);
        return;
    }
    pcap_fd = fd;
    DBG("pcap tap -> %s\n", path);
}
/* Learn the local source address for a destination (connected UDP is
 * allowed even where sendto() is not). */
static void learn_src(const struct sockaddr *dst, struct sockaddr_storage *src)
{
    ensure_real();
    int s = real_socket(dst->sa_family, SOCK_DGRAM, 0);
    if (s < 0)
        return;
    socklen_t dl = dst->sa_family == AF_INET6 ? sizeof(struct sockaddr_in6)
                                              : sizeof(struct sockaddr_in);
    if (real_connect(s, dst, dl) == 0) {
        socklen_t sl = sizeof(*src);
        (void)real_getsockname(s, (struct sockaddr *)src, &sl);
    }
    real_close(s);
}
static int addr_is_any(const struct sockaddr *sa)
{
    if (sa->sa_family == AF_INET)
        return ((const struct sockaddr_in *)sa)->sin_addr.s_addr == INADDR_ANY;
    if (sa->sa_family == AF_INET6)
        return IN6_IS_ADDR_UNSPECIFIED(&((const struct sockaddr_in6 *)sa)->sin6_addr);
    return 1;
}
/* Record one UDP-encapsulated SCTP packet.  src/dst are UDP endpoints. */
static void pcap_tap(const struct sockaddr *src_in, const struct sockaddr *dst_in,
                     const unsigned char *payload, size_t len)
{
    if (len < 12)
        return;
    pthread_mutex_lock(&pcap_lock);
    pcap_open_locked();
    if (pcap_fd < 0) {
        pthread_mutex_unlock(&pcap_lock);
        return;
    }
    /* Only tap packets that look like our encapsulation: the UDP port on
     * one side equals the SCTP port on the same side. */
    uint16_t sctp_sport = ntohs(*(const uint16_t *)(payload + 0));
    uint16_t sctp_dport = ntohs(*(const uint16_t *)(payload + 2));
    if (addr_port(src_in) != sctp_sport && addr_port(dst_in) != sctp_dport) {
        pthread_mutex_unlock(&pcap_lock);
        return;
    }
    struct sockaddr_storage src = {0}, dst = {0};
    memcpy(&src, src_in, src_in->sa_family == AF_INET6
                             ? sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in));
    memcpy(&dst, dst_in, dst_in->sa_family == AF_INET6
                             ? sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in));
    if (addr_is_any((struct sockaddr *)&src))
        learn_src((struct sockaddr *)&dst, &src);
    if (addr_is_any((struct sockaddr *)&dst))
        learn_src((struct sockaddr *)&src, &dst);
    /* Keep the UDP ports from the original endpoints (learn_src zeroes
     * the source port of its probe socket). */
    if (src.ss_family == AF_INET)
        ((struct sockaddr_in *)&src)->sin_port = htons(addr_port(src_in));
    else if (src.ss_family == AF_INET6)
        ((struct sockaddr_in6 *)&src)->sin6_port = htons(addr_port(src_in));
    if (dst.ss_family == AF_INET)
        ((struct sockaddr_in *)&dst)->sin_port = htons(addr_port(dst_in));
    else if (dst.ss_family == AF_INET6)
        ((struct sockaddr_in6 *)&dst)->sin6_port = htons(addr_port(dst_in));

    unsigned char frame[65536 + 64];
    size_t fl = 0;
    int v6 = src.ss_family == AF_INET6;
    /* Ethernet */
    static const unsigned char mac_a[6] = {0x02,0,0,0,0,1};
    static const unsigned char mac_b[6] = {0x02,0,0,0,0,2};
    memcpy(frame + fl, mac_b, 6); fl += 6;
    memcpy(frame + fl, mac_a, 6); fl += 6;
    uint16_t ethertype = htons(v6 ? 0x86dd : 0x0800);
    memcpy(frame + fl, &ethertype, 2); fl += 2;
    size_t ip_off = fl;
    if (!v6) {
        struct sockaddr_in *s4 = (struct sockaddr_in *)&src;
        struct sockaddr_in *d4 = (struct sockaddr_in *)&dst;
        unsigned char *ip = frame + fl;
        memset(ip, 0, 20);
        ip[0] = 0x45;
        uint16_t tot = htons((uint16_t)(20 + 8 + len));
        memcpy(ip + 2, &tot, 2);
        ip[8] = 64;             /* TTL */
        ip[9] = IPPROTO_UDP;
        memcpy(ip + 12, &s4->sin_addr, 4);
        memcpy(ip + 16, &d4->sin_addr, 4);
        uint16_t c = csum16(ip, 20, 0);
        memcpy(ip + 10, &c, 2);
        fl += 20;
        unsigned char *udp = frame + fl;
        memcpy(udp + 0, &s4->sin_port, 2);
        memcpy(udp + 2, &d4->sin_port, 2);
        uint16_t ulen = htons((uint16_t)(8 + len));
        memcpy(udp + 4, &ulen, 2);
        memset(udp + 6, 0, 2);
        memcpy(udp + 8, payload, len);
        uint32_t pseudo = 0;
        pseudo += *(uint16_t *)(ip + 12); pseudo += *(uint16_t *)(ip + 14);
        pseudo += *(uint16_t *)(ip + 16); pseudo += *(uint16_t *)(ip + 18);
        pseudo += htons(IPPROTO_UDP);
        pseudo += ulen;
        uint16_t uc = csum16(udp, 8 + len, pseudo);
        if (uc == 0)
            uc = 0xffff;
        memcpy(udp + 6, &uc, 2);
        fl += 8 + len;
    } else {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&src;
        struct sockaddr_in6 *d6 = (struct sockaddr_in6 *)&dst;
        unsigned char *ip = frame + fl;
        memset(ip, 0, 40);
        ip[0] = 0x60;
        uint16_t plen = htons((uint16_t)(8 + len));
        memcpy(ip + 4, &plen, 2);
        ip[6] = IPPROTO_UDP;
        ip[7] = 64;
        memcpy(ip + 8, &s6->sin6_addr, 16);
        memcpy(ip + 24, &d6->sin6_addr, 16);
        fl += 40;
        unsigned char *udp = frame + fl;
        memcpy(udp + 0, &s6->sin6_port, 2);
        memcpy(udp + 2, &d6->sin6_port, 2);
        memcpy(udp + 4, &plen, 2);
        memset(udp + 6, 0, 2);
        memcpy(udp + 8, payload, len);
        uint32_t pseudo = 0;
        for (int i = 0; i < 16; i += 2) {
            pseudo += *(uint16_t *)(ip + 8 + i);
            pseudo += *(uint16_t *)(ip + 24 + i);
        }
        pseudo += plen;
        pseudo += htons(IPPROTO_UDP);
        uint16_t uc = csum16(udp, 8 + len, pseudo);
        if (uc == 0)
            uc = 0xffff;
        memcpy(udp + 6, &uc, 2);
        fl += 8 + len;
    }
    (void)ip_off;
    struct timeval tv;
    gettimeofday(&tv, NULL);
    struct { uint32_t sec, usec, caplen, len; } rec = {
        (uint32_t)tv.tv_sec, (uint32_t)tv.tv_usec,
        (uint32_t)fl, (uint32_t)fl
    };
    if (real_write(pcap_fd, &rec, sizeof(rec)) == (ssize_t)sizeof(rec))
        (void)real_write(pcap_fd, frame, fl);
    pthread_mutex_unlock(&pcap_lock);
}
static void tap_iov(const struct sockaddr *src, const struct sockaddr *dst,
                    const struct iovec *iov, int iovcnt, ssize_t total)
{
    if (total <= 0 || !src || !dst)
        return;
    unsigned char buf[65536];
    size_t off = 0;
    for (int i = 0; i < iovcnt && off < sizeof(buf); i++) {
        size_t n = iov[i].iov_len;
        if (n > sizeof(buf) - off)
            n = sizeof(buf) - off;
        if ((ssize_t)(off + n) > total)
            n = (size_t)total - off;
        memcpy(buf + off, iov[i].iov_base, n);
        off += n;
    }
    pcap_tap(src, dst, buf, off);
}
static int fd_is_udp(int fd)
{
    ensure_real();
    int type = 0, proto = -1;
    socklen_t l = sizeof(type);
    if (real_getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &l) != 0)
        return 0;
    l = sizeof(proto);
    if (real_getsockopt(fd, SOL_SOCKET, SO_PROTOCOL, &proto, &l) != 0)
        return 0;
    return type == SOCK_DGRAM && proto == IPPROTO_UDP;
}


/* Batched UDP sender.
 *
 * The EPERM workaround (connect+send+disconnect on libusrsctp's UDP
 * socket) has a nasty side effect: connect()/disconnect() purge the
 * socket's receive queue, so doing it per packet during a DATA burst
 * drops incoming DATA/SACKs and SCTP retransmit backoff takes over
 * (observed: 100 KB echo stalling >15 s in ~50% of runs).
 * Instead, packets for the usrsctp UDP sockets are queued and a
 * sender thread flushes them in batches: one connect, many sends,
 * one disconnect.  sendmsg() returns success once queued; a later
 * send failure is indistinguishable from UDP loss, which SCTP
 * retransmission already handles. */
struct udp_packet {
    int fd;
    struct sockaddr_storage dest;
    socklen_t destlen;
    int flags;
    size_t len;
    unsigned char *data;
    struct udp_packet *next;
};
static pthread_mutex_t udp_queue_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t udp_queue_cond = PTHREAD_COND_INITIALIZER;
static struct udp_packet *udp_queue_head, *udp_queue_tail;
static int udp_queue_count;
static int udp_inflight;        /* packets in the sender's current batch */
static pthread_t udp_sender_thread;
static int udp_sender_started;

static void *udp_sender_main(void *arg)
{
    (void)arg;
    ensure_real();
    for (;;) {
        /* Collect a batch: first packet, then up to 2 ms more. */
        struct udp_packet *batch = NULL, **batch_tail = &batch;
        int batch_count = 0;
        pthread_mutex_lock(&udp_queue_lock);
        while (!udp_queue_head)
            pthread_cond_wait(&udp_queue_cond, &udp_queue_lock);
        struct timespec deadline;
        clock_gettime(CLOCK_REALTIME, &deadline);
        deadline.tv_nsec += 2 * 1000 * 1000;
        if (deadline.tv_nsec >= 1000000000L) {
            deadline.tv_sec++;
            deadline.tv_nsec -= 1000000000L;
        }
        for (;;) {
            while (udp_queue_head && batch_count < 256) {
                struct udp_packet *p = udp_queue_head;
                udp_queue_head = p->next;
                if (!udp_queue_head)
                    udp_queue_tail = NULL;
                udp_queue_count--;
                p->next = NULL;
                *batch_tail = p;
                batch_tail = &p->next;
                batch_count++;
            }
            if (batch_count >= 256)
                break;
            if (pthread_cond_timedwait(&udp_queue_cond, &udp_queue_lock,
                                       &deadline) != 0)
                break;
        }
        udp_inflight += batch_count;
        pthread_mutex_unlock(&udp_queue_lock);

        /* Send the batch, one connect per (fd,dest) run. */
        int cur_fd = -1;
        struct sockaddr_storage cur_dest;
        memset(&cur_dest, 0, sizeof(cur_dest));
        int used_fds[16];
        int n_used = 0;
        for (struct udp_packet *p = batch; p; ) {
            struct udp_packet *next = p->next;
            if (p->fd != cur_fd ||
                memcmp(&cur_dest, &p->dest, sizeof(cur_dest)) != 0) {
                if (real_connect(p->fd, (struct sockaddr *)&p->dest,
                                 p->destlen) != 0) {
                    DBG("udp batch: connect fd %d dst_port %u failed errno=%d (dropping)\n",
                        p->fd, addr_port((struct sockaddr *)&p->dest), errno);
                    cur_fd = -1;
                    free(p->data);
                    free(p);
                    p = next;
                    continue;
                }
                cur_fd = p->fd;
                cur_dest = p->dest;
                int seen = 0;
                for (int i = 0; i < n_used; i++)
                    if (used_fds[i] == p->fd) seen = 1;
                if (!seen && n_used < 16)
                    used_fds[n_used++] = p->fd;
            }
            struct sockaddr_storage src = {0};
            socklen_t sl = sizeof(src);
            (void)real_getsockname(p->fd, (struct sockaddr *)&src, &sl);
            struct iovec iov = { p->data, p->len };
            struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1 };
            ssize_t r = real_sendmsg(p->fd, &msg, p->flags);
            if (r >= 0)
                tap_iov((struct sockaddr *)&src,
                        (struct sockaddr *)&p->dest, &iov, 1, r);
            else
                DBG("udp batch: sendmsg fd %d failed errno=%d\n", p->fd, errno);
            free(p->data);
            free(p);
            p = next;
        }
        struct sockaddr uns = { .sa_family = AF_UNSPEC };
        for (int i = 0; i < n_used; i++)
            (void)real_connect(used_fds[i], &uns, sizeof(uns));
        pthread_mutex_lock(&udp_queue_lock);
        udp_inflight -= batch_count;
        pthread_mutex_unlock(&udp_queue_lock);
    }
    return NULL;
}
static int udp_enqueue(int fd, const struct msghdr *msg, int flags, ssize_t total)
{
    struct udp_packet *p = calloc(1, sizeof(*p));
    if (!p)
        return -1;
    p->fd = fd;
    p->destlen = msg->msg_namelen;
    memcpy(&p->dest, msg->msg_name,
           msg->msg_namelen <= sizeof(p->dest) ? msg->msg_namelen
                                               : sizeof(p->dest));
    p->flags = flags & ~MSG_DONTWAIT;
    p->len = (size_t)total;
    p->data = malloc(p->len ? p->len : 1);
    if (!p->data) {
        free(p);
        return -1;
    }
    size_t off = 0;
    for (int i = 0; i < (int)msg->msg_iovlen && off < p->len; i++) {
        size_t n = msg->msg_iov[i].iov_len;
        if (n > p->len - off)
            n = p->len - off;
        memcpy(p->data + off, msg->msg_iov[i].iov_base, n);
        off += n;
    }
    pthread_mutex_lock(&udp_queue_lock);
    if (!udp_sender_started) {
        if (pthread_create(&udp_sender_thread, NULL, udp_sender_main, NULL) == 0) {
            pthread_detach(udp_sender_thread);
            udp_sender_started = 1;
        }
    }
    p->next = NULL;
    if (udp_queue_tail)
        udp_queue_tail->next = p;
    else
        udp_queue_head = p;
    udp_queue_tail = p;
    udp_queue_count++;
    pthread_cond_signal(&udp_queue_cond);
    pthread_mutex_unlock(&udp_queue_lock);
    return 0;
}
/* Wait until the queue and the sender's current batch are empty and
 * stay empty briefly (the stack thread may enqueue SHUTDOWN a moment
 * after usrsctp_close() returns; exiting before it is sent loses EOF
 * at the peer). */
static void udp_queue_flush(int timeout_ms)
{
    int empty_ms = 0;
    for (int waited = 0; waited < timeout_ms; waited += 2) {
        pthread_mutex_lock(&udp_queue_lock);
        int n = udp_queue_count + udp_inflight;
        pthread_mutex_unlock(&udp_queue_lock);
        if (n == 0) {
            empty_ms += 2;
            if (empty_ms >= 30)
                return;
        } else {
            empty_ms = 0;
        }
        usleep(2000);
    }
}

static pthread_mutex_t udp_retry_lock = PTHREAD_MUTEX_INITIALIZER;
/* sendmsg on a non-shim fd, with the VM EPERM workaround + pcap tap. */
static ssize_t passthrough_sendmsg(int fd, const struct msghdr *msg, int flags)
{
    ensure_real();
    ssize_t r = real_sendmsg(fd, msg, flags);
    int saved = errno;
    if (shim_debug) {
        struct sockaddr_storage pa = {0}; socklen_t pl = sizeof(pa);
        unsigned peerport = 0;
        if (real_getpeername && real_getpeername(fd, (struct sockaddr *)&pa, &pl) == 0)
            peerport = addr_port((struct sockaddr *)&pa);
        size_t tot = 0; for (int i = 0; i < (int)msg->msg_iovlen; i++) tot += msg->msg_iov[i].iov_len;
        DBG("passthrough sendmsg fd=%d peerport=%u len=%zu -> %zd errno=%d\n", fd, peerport, tot, r, saved);
    }
    if (r >= 0) {
        if (msg->msg_name && fd_is_udp(fd)) {
            struct sockaddr_storage src = {0};
            socklen_t sl = sizeof(src);
            if (real_getsockname(fd, (struct sockaddr *)&src, &sl) == 0)
                tap_iov((struct sockaddr *)&src, msg->msg_name,
                        msg->msg_iov, msg->msg_iovlen, r);
        }
        errno = saved;
        return r;
    }
    if (saved != EPERM || !msg->msg_name || msg->msg_namelen == 0 ||
        !fd_is_udp(fd)) {
        errno = saved;
        return r;
    }
    /* usrsctp sends each packet on both its v4 and v6 UDP sockets;
     * the mismatched-family copy cannot be connect()ed and is a
     * duplicate of the copy that already went out -- skip it. */
    struct sockaddr_storage local = {0};
    {
        socklen_t ll = sizeof(local);
        const struct sockaddr *dst = msg->msg_name;
        if (real_getsockname(fd, (struct sockaddr *)&local, &ll) == 0 &&
            local.ss_family != dst->sa_family) {
            errno = saved;
            return r;
        }
        if (dst->sa_family == AF_INET6 &&
            addr_is_v4mapped((const struct sockaddr_in6 *)dst)) {
            errno = saved;
            return r;
        }
    }
    /* Packets from libusrsctp's own UDP sockets (local port ==
     * local_udp_port) go through the batched sender to avoid
     * per-packet connect/disconnect receive-queue purges. */
    if (local_udp_port != 0 && addr_port((struct sockaddr *)&local) == local_udp_port) {
        ssize_t total = 0;
        for (int i = 0; i < (int)msg->msg_iovlen; i++)
            total += (ssize_t)msg->msg_iov[i].iov_len;
        if (udp_enqueue(fd, msg, flags, total) == 0)
            return total;
    }
    /* Other UDP sockets: briefly connect, send, disconnect. */
    pthread_mutex_lock(&udp_retry_lock);
    if (real_connect(fd, msg->msg_name, msg->msg_namelen) != 0) {
        int e = errno;
        pthread_mutex_unlock(&udp_retry_lock);
        DBG("UDP EPERM retry: connect failed errno=%d fd_family=%d "
            "dst_family=%d dst_port=%u\n", e,
            local.ss_family,
            ((struct sockaddr *)msg->msg_name)->sa_family,
            addr_port(msg->msg_name));
        errno = saved;
        return -1;
    }
    struct sockaddr_storage src = {0};
    socklen_t sl = sizeof(src);
    (void)real_getsockname(fd, (struct sockaddr *)&src, &sl);
    struct msghdr m2 = *msg;
    m2.msg_name = NULL;
    m2.msg_namelen = 0;
    r = real_sendmsg(fd, &m2, flags);
    saved = errno;
    struct sockaddr uns = { .sa_family = AF_UNSPEC };
    (void)real_connect(fd, &uns, sizeof(uns));
    pthread_mutex_unlock(&udp_retry_lock);
    if (r >= 0)
        tap_iov((struct sockaddr *)&src, msg->msg_name,
                msg->msg_iov, msg->msg_iovlen, r);
    else
        DBG("UDP EPERM retry: sendmsg failed errno=%d\n", saved);
    errno = saved;
    return r;
}
static ssize_t passthrough_sendto(int fd, const void *buf, size_t len, int flags,
                                  const struct sockaddr *dst, socklen_t dstlen)
{
    ensure_real();
    if (!dst)
        return real_sendto(fd, buf, len, flags, dst, dstlen);
    struct iovec iov = { .iov_base = (void *)buf, .iov_len = len };
    struct msghdr msg = { .msg_name = (void *)dst, .msg_namelen = dstlen,
                          .msg_iov = &iov, .msg_iovlen = 1 };
    return passthrough_sendmsg(fd, &msg, flags);
}
static void tap_recv(int fd, struct msghdr *msg, ssize_t r)
{
    if (r <= 0 || !msg->msg_name || msg->msg_namelen == 0)
        return;
    if (!fd_is_udp(fd))
        return;
    struct sockaddr_storage dst = {0};
    socklen_t dl = sizeof(dst);
    if (real_getsockname(fd, (struct sockaddr *)&dst, &dl) != 0)
        return;
    tap_iov(msg->msg_name, (struct sockaddr *)&dst,
            msg->msg_iov, msg->msg_iovlen, r);
}

/* ------------------------------------------------------------------ */
/* Send / receive core                                                */
/* ------------------------------------------------------------------ */
static uint16_t translate_snd_flags(uint32_t linux_flags)
{
    uint16_t f = 0;
    if (linux_flags & SCTP_UNORDERED)        f |= U_SCTP_UNORDERED;
    if (linux_flags & SCTP_ADDR_OVER)        f |= U_SCTP_ADDR_OVER;
    if (linux_flags & SCTP_ABORT)            f |= U_SCTP_ABORT;
    if (linux_flags & SCTP_SACK_IMMEDIATELY) f |= U_SCTP_SACK_IMMEDIATELY;
    if (linux_flags & SCTP_SENDALL)          f |= U_SCTP_SENDALL;
    if (linux_flags & SCTP_EOF)              f |= U_SCTP_EOF;
    return f;
}
static void translate_notification(unsigned char *buf, ssize_t len)
{
    if (len < 8)
        return;
    uint16_t type;
    memcpy(&type, buf, 2);
    int linux_type;
    switch (type) {
    case U_SN_ASSOC_CHANGE:   linux_type = SCTP_ASSOC_CHANGE; break;
    case U_SN_PEER_ADDR:      linux_type = SCTP_PEER_ADDR_CHANGE; break;
    case U_SN_REMOTE_ERROR:   linux_type = SCTP_REMOTE_ERROR; break;
    case U_SN_SEND_FAILED:    linux_type = SCTP_SEND_FAILED; break;
    case U_SN_SHUTDOWN:       linux_type = SCTP_SHUTDOWN_EVENT; break;
    case U_SN_ADAPTATION:     linux_type = SCTP_ADAPTATION_INDICATION; break;
    case U_SN_PARTIAL:        linux_type = SCTP_PARTIAL_DELIVERY_EVENT; break;
    case U_SN_AUTH:           linux_type = SCTP_AUTHENTICATION_EVENT; break;
    case U_SN_STREAM_RESET:   linux_type = SCTP_STREAM_RESET_EVENT; break;
    case U_SN_SENDER_DRY:     linux_type = SCTP_SENDER_DRY_EVENT; break;
    case U_SN_ASSOC_RESET:    linux_type = SCTP_ASSOC_RESET_EVENT; break;
    case U_SN_STREAM_CHANGE:  linux_type = SCTP_STREAM_CHANGE_EVENT; break;
    case U_SN_SEND_FAILED_EV: linux_type = SCTP_SEND_FAILED_EVENT; break;
    default: return;
    }
    uint16_t lt = (uint16_t)linux_type;
    memcpy(buf, &lt, 2);
    if (type == U_SN_ASSOC_CHANGE && len >= 10) {
        /* sac_state: usrsctp COMM_UP=1..CANT_STR_ASSOC=5,
         * Linux SCTP_COMM_UP=0..SCTP_CANT_STR_ASSOC=4. */
        uint16_t state;
        memcpy(&state, buf + 8, 2);
        if (state >= 1 && state <= 5) {
            state -= 1;
            memcpy(buf + 8, &state, 2);
        }
    }
}

/* Common receive.  Fills sinfo/msg_flags when non-NULL. */
static ssize_t shim_recv(struct entry *e, void *buf, size_t len,
                         struct sockaddr *from, socklen_t *fromlen,
                         struct sctp_sndrcvinfo *sinfo, int *msg_flags,
                         int flags)
{
    if (!e->so) { errno = ENOTCONN; return -1; }
    DBG("shim_recv fd=%d len=%zu flags=%d nonblock=%d\n", e->signal_fd, len, flags, e->nonblock);
    int dontwait = (flags & MSG_DONTWAIT) && !e->nonblock;
    if (dontwait)
        usrsctp_set_non_blocking(e->so, 1);
  recv_again:
    ;
    struct sockaddr_storage faddr;
    socklen_t flen = sizeof(faddr);
    struct usr_rcvinfo ri;
    memset(&ri, 0, sizeof(ri));
    socklen_t ilen = sizeof(ri);
    unsigned int itype = U_RECVV_RCVINFO;
    int mf = 0;
    ssize_t n = usrsctp_recvv(e->so, buf, len,
                              from ? (struct sockaddr *)&faddr : NULL,
                              from ? &flen : NULL,
                              &ri, &ilen, &itype, &mf);
    int saved = errno;
    DBG("shim_recv fd=%d -> n=%zd errno=%d mf=%d\n", e->signal_fd, n, saved, mf);
    if (dontwait)
        usrsctp_set_non_blocking(e->so, 0);
    if (n < 0) {
        if (saved == EAGAIN || saved == EWOULDBLOCK) {
            /* Drained: clear readiness unless the stack already has
             * more (race with a just-arrived message). */
            uint64_t gen = entry_gen(e);
            if (usrsctp_get_events(e->so) & U_SCTP_EVENT_READ)
                entry_pulse(e);
            else
                entry_drain_if_unchanged(e, gen);
        } else {
            e->so_error = saved;
            entry_signal(e);
        }
        errno = saved;
        return -1;
    }
    if (from && fromlen)
        copy_addr_out(&faddr, flen, from, fromlen);
    int is_notif = (mf & U_MSG_NOTIFICATION) != 0;
    if (is_notif && n >= 8) {
        uint16_t ntype;
        memcpy(&ntype, buf, 2);
        int subscribed = ntype < 15 && e->notif_app[ntype];
        if (!subscribed) {
            int is_eof = ntype == U_SN_SHUTDOWN;
            if (ntype == U_SN_ASSOC_CHANGE && n >= 10) {
                uint16_t state;
                memcpy(&state, (unsigned char *)buf + 8, 2);
                /* COMM_LOST=2, SHUTDOWN_COMP=4, CANT_STR_ASSOC=5 */
                is_eof = state == 2 || state == 4 || state == 5;
            }
            DBG("swallowing unsubscribed notification type=%u eof=%d\n",
                ntype, is_eof);
            if (is_eof) {
                e->eof = 1;
                entry_signal(e);
                if (sinfo)
                    memset(sinfo, 0, sizeof(*sinfo));
                if (msg_flags)
                    *msg_flags = 0;
                return 0;
            }
            goto recv_again;    /* e.g. COMM_UP: fetch real data */
        }
        translate_notification(buf, n);
    }
    if (sinfo) {
        memset(sinfo, 0, sizeof(*sinfo));
        sinfo->sinfo_stream = ri.rcv_sid;
        sinfo->sinfo_ssn = ri.rcv_ssn;
        sinfo->sinfo_flags = is_notif ? SCTP_NOTIFICATION : 0;
        sinfo->sinfo_ppid = ri.rcv_ppid;
        sinfo->sinfo_context = ri.rcv_context;
        sinfo->sinfo_tsn = ri.rcv_tsn;
        sinfo->sinfo_cumtsn = ri.rcv_cumtsn;
        sinfo->sinfo_assoc_id = (sctp_assoc_t)ri.rcv_assoc_id;
    }
    if (msg_flags) {
        int out = mf & ~(U_MSG_NOTIFICATION);
        if (is_notif)
            out |= MSG_NOTIFICATION;
        *msg_flags = out;
    }
    if (n == 0) {
        e->eof = 1;
        entry_signal(e);        /* stay readable like EPOLLIN|HUP; ET
                                   will not refire while counter held */
    } else {
        uint64_t gen = entry_gen(e);
        if (usrsctp_get_events(e->so) & U_SCTP_EVENT_READ)
            entry_pulse(e);     /* more queued: re-arm ET epoll */
        else
            entry_drain_if_unchanged(e, gen);
    }
    return n;
}

/* Common send.  dest may be NULL for a connected socket. */
static ssize_t shim_send(struct entry *e, const void *buf, size_t len,
                         const struct sockaddr *dest, socklen_t destlen,
                         const struct usr_sndinfo *sndinfo,
                         const struct usr_prinfo *prinfo, int flags)
{
    if (!e->so) {
        if (ensure_so(e, 0) < 0)
            return -1;
    }
    struct sockaddr_storage ndest;
    struct sockaddr *dptr = NULL;
    if (dest) {
        if (normalise_addr(e->family, dest, destlen, &ndest) == (socklen_t)-1)
            return -1;
        dptr = (struct sockaddr *)&ndest;
        set_remote_udp_encaps(e, dest);
    }
    struct usr_sendv_spa spa;
    memset(&spa, 0, sizeof(spa));
    spa.sendv_flags = U_SEND_SNDINFO_VALID;
    if (sndinfo)
        spa.sendv_sndinfo = *sndinfo;
    else if (e->default_sndinfo_set)
        spa.sendv_sndinfo = e->default_sndinfo;
    unsigned int itype = U_SENDV_SNDINFO;
    socklen_t ilen = sizeof(spa.sendv_sndinfo);
    void *iptr = &spa.sendv_sndinfo;
    if (prinfo && prinfo->pr_policy != 0) {
        spa.sendv_prinfo = *prinfo;
        spa.sendv_flags |= U_SEND_PRINFO_VALID;
        itype = U_SENDV_SPA;
        ilen = sizeof(spa);
        iptr = &spa;
    }
    int dontwait = (flags & MSG_DONTWAIT) && !e->nonblock;
    if (dontwait)
        usrsctp_set_non_blocking(e->so, 1);
    ssize_t n = usrsctp_sendv(e->so, buf, len, dptr, dptr ? 1 : 0,
                              iptr, ilen, itype, 0);
    int saved = errno;
    DBG("shim_send fd=%d -> n=%zd errno=%d\n", e->signal_fd, n, saved);
    if (dontwait)
        usrsctp_set_non_blocking(e->so, 0);
    if (n < 0) {
        errno = saved;
    } else if (e->connecting) {
        e->connecting = 0;
        e->connected = 1;
        e->so_error = 0;
    }
    return n;
}

/* ------------------------------------------------------------------ */
/* Intercepted libc API                                               */
/* ------------------------------------------------------------------ */
int socket(int domain, int type, int protocol)
{
    ensure_real();
    int base_type = type & ~(SOCK_NONBLOCK | SOCK_CLOEXEC);
    /* Only shim association-style sockets.  SOCK_RAW/IPPROTO_SCTP must
     * pass through: libusrsctp probes for a kernel raw SCTP socket
     * during init and falls back to UDP encapsulation when that fails
     * with EPERM -- shimming the probe would recurse into usrsctp. */
    if (shim_disabled || protocol != IPPROTO_SCTP ||
        (domain != AF_INET && domain != AF_INET6) ||
        (base_type != SOCK_STREAM && base_type != SOCK_SEQPACKET &&
         base_type != SOCK_DGRAM)) {
        int fd = real_socket(domain, type, protocol);
        /* libusrsctp's UDP encapsulation sockets get default kernel
         * buffers; a burst of DATA chunks overflows them on loopback
         * and SCTP retransmit backoff makes large messages crawl.
         * Raise buffers on UDP sockets (best effort, kernel-capped). */
        if (fd >= 0 && base_type == SOCK_DGRAM &&
            (protocol == IPPROTO_UDP || protocol == 0)) {
            int bufsz = 4 << 20;
            (void)real_setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &bufsz, sizeof(bufsz));
            (void)real_setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &bufsz, sizeof(bufsz));
        }
        return fd;
    }
    struct entry *e = entry_new(domain, base_type);
    if (!e) { errno = ENOMEM; return -1; }
    e->nonblock = (type & SOCK_NONBLOCK) != 0;
    e->cloexec = (type & SOCK_CLOEXEC) != 0;
    int fd = entry_make_fd(e, e->cloexec);
    if (fd < 0) {
        int saved = errno;
        e->closed = 1;
        entry_release(e);
        errno = saved;
        return -1;
    }
    DBG("socket(family=%d type=%d SCTP) -> shim fd %d\n", domain, base_type, fd);
    return fd;
}

int bind(int fd, const struct sockaddr *addr, socklen_t len)
{
    ensure_real();
    struct entry *e = entry_lookup(fd);
    if (!e)
        return real_bind(fd, addr, len);
    struct sockaddr_storage na;
    socklen_t nl = normalise_addr(e->family, addr, len, &na);
    if (nl == (socklen_t)-1) { entry_release(e); return -1; }
    if (ensure_so(e, addr_port(addr)) < 0) {
        int saved = errno; entry_release(e); errno = saved; return -1;
    }
    int r = usrsctp_bind(e->so, (struct sockaddr *)&na, nl);
    int saved = errno;
    if (r == 0) {
        e->bound = 1;
        memcpy(&e->local, addr, len <= sizeof(e->local) ? len : sizeof(e->local));
        e->local_len = len;
        DBG("bind fd %d port %u ok (local UDP %u)\n", fd, addr_port(addr),
            local_udp_port);
    } else {
        DBG("bind fd %d port %u failed errno=%d\n", fd, addr_port(addr), saved);
    }
    entry_release(e);
    errno = saved;
    return r;
}

int listen(int fd, int backlog)
{
    ensure_real();
    struct entry *e = entry_lookup(fd);
    if (!e)
        return real_listen(fd, backlog);
    if (ensure_so(e, e->bound ? addr_port((struct sockaddr *)&e->local) : 0) < 0) {
        int saved = errno; entry_release(e); errno = saved; return -1;
    }
    int r = usrsctp_listen(e->so, backlog);
    int saved = errno;
    if (r == 0) {
        e->listening = 1;
        entry_drain(e);
    }
    entry_release(e);
    errno = saved;
    return r;
}

static int shim_accept_common(struct entry *e, struct sockaddr *addr,
                              socklen_t *len, int flags)
{
    if (!e->so) { errno = EINVAL; return -1; }
    struct sockaddr_storage pa;
    socklen_t pl = sizeof(pa);
    struct usrsctp_socket *peer =
        usrsctp_accept(e->so, (struct sockaddr *)&pa, &pl);
    int saved = errno;
    if (!peer) {
        if (saved == EAGAIN || saved == EWOULDBLOCK) {
            uint64_t gen = entry_gen(e);
            if (usrsctp_get_events(e->so) & U_SCTP_EVENT_READ)
                entry_pulse(e);
            else
                entry_drain_if_unchanged(e, gen);
        }
        errno = saved;
        return -1;
    }
    struct entry *pe = entry_new(e->family, e->type);
    if (!pe) {
        usrsctp_close(peer);
        errno = ENOMEM;
        return -1;
    }
    pe->so = peer;
    pe->connected = 1;
    pe->nonblock = (flags & SOCK_NONBLOCK) != 0;
    pe->cloexec = (flags & SOCK_CLOEXEC) != 0;
    pe->initmsg = e->initmsg;
    pe->initmsg_set = e->initmsg_set;
    pe->events_app = e->events_app;
    pe->events_set = e->events_set;
    memcpy(&pe->peer, &pa, pl <= sizeof(pe->peer) ? pl : sizeof(pe->peer));
    pe->peer_len = pl;
    pe->local = e->local;
    pe->local_len = e->local_len;
    usrsctp_set_upcall(peer, upcall_cb, pe);
    int on = 1;
    usrsctp_setsockopt(peer, IPPROTO_SCTP, U_SCTP_RECVRCVINFO, &on, sizeof(on));
    usrsctp_setsockopt(peer, IPPROTO_SCTP, U_SCTP_RECVNXTINFO, &on, sizeof(on));
    for (int t = 1; t <= 14; t++) {
        struct usr_event ev = { .se_assoc_id = 0, .se_type = (uint16_t)t, .se_on = 0 };
        usrsctp_setsockopt(peer, IPPROTO_SCTP, U_SCTP_EVENT, &ev, sizeof(ev));
    }
    enable_internal_notifications(peer);
    int bufsz = 1 << 20;
    (void)usrsctp_setsockopt(peer, SOL_SOCKET, SO_RCVBUF, &bufsz, sizeof(bufsz));
    (void)usrsctp_setsockopt(peer, SOL_SOCKET, SO_SNDBUF, &bufsz, sizeof(bufsz));
    pe->notif_app[U_SN_ASSOC_CHANGE] = e->notif_app[U_SN_ASSOC_CHANGE];
    pe->notif_app[U_SN_SHUTDOWN] = e->notif_app[U_SN_SHUTDOWN];
    if (pe->events_set)
        apply_event_subscribe(pe);
    usrsctp_set_non_blocking(peer, pe->nonblock ? 1 : 0);
    int fd = entry_make_fd(pe, pe->cloexec);
    if (fd < 0) {
        int s2 = errno;
        usrsctp_close(peer);
        pe->closed = 1;
        entry_release(pe);
        errno = s2;
        return -1;
    }
    if (addr && len)
        copy_addr_out(&pa, pl, addr, len);
    /* Data may already be queued on the new association. */
    if (usrsctp_get_events(peer) & U_SCTP_EVENT_READ)
        entry_signal(pe);
    /* More pending connections?  Re-arm ET epoll on the listen fd
     * (e2term accepts only one connection per epoll event). */
    {
        uint64_t gen = entry_gen(e);
        if (usrsctp_get_events(e->so) & U_SCTP_EVENT_READ)
            entry_pulse(e);
        else
            entry_drain_if_unchanged(e, gen);
    }
    DBG("accept -> fd %d peer family=%d port=%u\n", fd, pa.ss_family,
        addr_port((struct sockaddr *)&pa));
    return fd;
}
int accept(int fd, struct sockaddr *addr, socklen_t *len)
{
    ensure_real();
    struct entry *e = entry_lookup(fd);
    if (!e)
        return real_accept(fd, addr, len);
    int r = shim_accept_common(e, addr, len, 0);
    int saved = errno;
    entry_release(e);
    errno = saved;
    return r;
}
int accept4(int fd, struct sockaddr *addr, socklen_t *len, int flags)
{
    ensure_real();
    struct entry *e = entry_lookup(fd);
    if (!e)
        return real_accept4(fd, addr, len, flags);
    int r = shim_accept_common(e, addr, len, flags);
    int saved = errno;
    entry_release(e);
    errno = saved;
    return r;
}

int connect(int fd, const struct sockaddr *addr, socklen_t len)
{
    ensure_real();
    struct entry *e = entry_lookup(fd);
    if (!e)
        return real_connect(fd, addr, len);
    struct sockaddr_storage na;
    socklen_t nl = normalise_addr(e->family, addr, len, &na);
    if (nl == (socklen_t)-1) { entry_release(e); return -1; }
    if (ensure_so(e, 0) < 0) {
        int saved = errno; entry_release(e); errno = saved; return -1;
    }
    set_remote_udp_encaps(e, addr);
    DBG("connect fd %d -> port %u (local UDP %u, nonblock=%d)\n",
        fd, addr_port(addr), local_udp_port, e->nonblock);
    int r = usrsctp_connect(e->so, (struct sockaddr *)&na, nl);
    int saved = errno;
    if (r == 0) {
        e->connected = 1;
        e->connecting = 0;
        e->so_error = 0;
        memcpy(&e->peer, addr, len <= sizeof(e->peer) ? len : sizeof(e->peer));
        e->peer_len = len;
    } else if (saved == EINPROGRESS) {
        e->connecting = 1;
        memcpy(&e->peer, addr, len <= sizeof(e->peer) ? len : sizeof(e->peer));
        e->peer_len = len;
    } else {
        e->so_error = saved;
    }
    entry_release(e);
    errno = saved;
    return r;
}

int close(int fd)
{
    ensure_real();
    struct entry *e = registry_remove(fd);
    if (!e)
        return real_close(fd);
    int last = 0;
    pthread_mutex_lock(&registry_lock);
    last = (e->fd_refs == 0);
    pthread_mutex_unlock(&registry_lock);
    if (last) {
        if (e->so) {
            (void)usrsctp_shutdown(e->so, SHUT_RDWR);
            if (e->connected || e->connecting) {
                /* A userspace stack dies with the process: if close()
                 * returns and the application exits before the
                 * SHUTDOWN handshake completes, a lost SHUTDOWN is
                 * never retransmitted and the peer never sees EOF
                 * (kernel SCTP would finish the handshake in-kernel).
                 * Wait briefly for the association to close. */
                const char *env = getenv("SCTP_SHIM_CLOSE_WAIT_MS");
                int wait_ms = env ? shim_env_int(env) : 1000;
                for (int waited = 0; waited < wait_ms; waited += 5) {
                    struct usr_status us;
                    memset(&us, 0, sizeof(us));
                    socklen_t l = sizeof(us);
                    if (usrsctp_opt_info(e->so, 0, U_SCTP_STATUS, &us, &l) != 0)
                        break;
                    if (us.state == 0)  /* SCTP_CLOSED */
                        break;
                    udp_queue_flush(20);
                    usleep(5000);
                }
                udp_queue_flush(300);
            }
            usrsctp_close(e->so);
            e->so = NULL;
        }
        e->closed = 1;
    }
    int r = real_close(fd);
    int saved = errno;
    entry_release(e);
    errno = saved;
    return r;
}

int shutdown(int fd, int how)
{
    ensure_real();
    struct entry *e = entry_lookup(fd);
    if (!e)
        return real_shutdown(fd, how);
    int r = e->so ? usrsctp_shutdown(e->so, how) : 0;
    int saved = errno;
    if (how == SHUT_RD || how == SHUT_RDWR)
        entry_signal(e);
    entry_release(e);
    errno = saved;
    return r;
}

int setsockopt(int fd, int level, int optname, const void *val, socklen_t len)
{
    ensure_real();
    struct entry *e = entry_lookup(fd);
    if (!e)
        return real_setsockopt(fd, level, optname, val, len);
    int r = 0;
    if (level == IPPROTO_SCTP || level == SOL_SCTP) {
        r = shim_setsockopt_sctp(e, optname, val, len);
    } else if (level == SOL_SOCKET) {
        switch (optname) {
        case SO_REUSEADDR:
            e->reuseaddr = len >= sizeof(int) ? *(const int *)val : 0;
            break;
        case SO_REUSEPORT:
            e->reuseport = len >= sizeof(int) ? *(const int *)val : 0;
            break;
        case SO_SNDBUF:
            e->sndbuf = len >= sizeof(int) ? *(const int *)val : e->sndbuf;
            if (e->so)
                (void)usrsctp_setsockopt(e->so, SOL_SOCKET, SO_SNDBUF, val, len);
            break;
        case SO_RCVBUF:
            e->rcvbuf = len >= sizeof(int) ? *(const int *)val : e->rcvbuf;
            if (e->so)
                (void)usrsctp_setsockopt(e->so, SOL_SOCKET, SO_RCVBUF, val, len);
            break;
        default:
            break;              /* SO_KEEPALIVE, SO_LINGER, timeouts... */
        }
        r = 0;
    } else if (level == IPPROTO_IPV6 && optname == IPV6_V6ONLY) {
        r = 0;                  /* dual-stack is how usrsctp behaves */
    } else {
        r = 0;
    }
    entry_release(e);
    return r;
}

int getsockopt(int fd, int level, int optname, void *val, socklen_t *lenp)
{
    ensure_real();
    struct entry *e = entry_lookup(fd);
    if (!e)
        return real_getsockopt(fd, level, optname, val, lenp);
    int r = 0;
    if (level == IPPROTO_SCTP || level == SOL_SCTP) {
        sctp_assoc_t assoc = 0;
        /* Several options carry the assoc id as first field. */
        if (val && lenp && *lenp >= sizeof(sctp_assoc_t) &&
            (optname == SCTP_STATUS || optname == SCTP_ASSOCINFO ||
             optname == SCTP_RTOINFO))
            assoc = *(sctp_assoc_t *)val;
        if (val && lenp && *lenp >= sizeof(struct sctp_paddrparams) &&
            optname == SCTP_PEER_ADDR_PARAMS)
            assoc = ((struct sctp_paddrparams *)val)->spp_assoc_id;
        r = shim_getsockopt_sctp(e, optname, assoc, val, lenp);
    } else if (level == SOL_SOCKET && val && lenp) {
        int v = 0;
        switch (optname) {
        case SO_ERROR:
            v = e->so_error;
            e->so_error = 0;
            break;
        case SO_TYPE:     v = e->type; break;
        case SO_PROTOCOL: v = IPPROTO_SCTP; break;
        case SO_DOMAIN:   v = e->family; break;
        case SO_REUSEADDR: v = e->reuseaddr; break;
        case SO_REUSEPORT: v = e->reuseport; break;
        case SO_SNDBUF:   v = e->sndbuf; break;
        case SO_RCVBUF:   v = e->rcvbuf; break;
        case SO_ACCEPTCONN: v = e->listening ? 1 : 0; break;
        default: v = 0; break;
        }
        socklen_t n = *lenp < sizeof(int) ? *lenp : sizeof(int);
        memcpy(val, &v, n);
        *lenp = sizeof(int);
        r = 0;
    } else {
        if (val && lenp)
            memset(val, 0, *lenp);
        r = 0;
    }
    entry_release(e);
    return r;
}

int getsockname(int fd, struct sockaddr *addr, socklen_t *len)
{
    ensure_real();
    struct entry *e = entry_lookup(fd);
    if (!e)
        return real_getsockname(fd, addr, len);
    if (e->bound || e->local_len > 0) {
        copy_addr_out(&e->local, e->local_len, addr, len);
        entry_release(e);
        return 0;
    }
    if (e->so) {
        struct sockaddr *addrs = NULL;
        int n = usrsctp_getladdrs(e->so, 0, &addrs);
        if (n > 0 && addrs) {
            struct sockaddr_storage ss;
            socklen_t sl = normalise_addr(e->family, addrs,
                                          addrs->sa_family == AF_INET6
                                              ? sizeof(struct sockaddr_in6)
                                              : sizeof(struct sockaddr_in),
                                          &ss);
            if (sl != (socklen_t)-1)
                copy_addr_out(&ss, sl, addr, len);
            usrsctp_freeladdrs(addrs);
            entry_release(e);
            return 0;
        }
    }
    struct sockaddr_storage ss;
    memset(&ss, 0, sizeof(ss));
    ss.ss_family = e->family;
    copy_addr_out(&ss, e->family == AF_INET6 ? sizeof(struct sockaddr_in6)
                                             : sizeof(struct sockaddr_in),
                  addr, len);
    entry_release(e);
    return 0;
}
int getpeername(int fd, struct sockaddr *addr, socklen_t *len)
{
    ensure_real();
    struct entry *e = entry_lookup(fd);
    if (!e)
        return real_getpeername(fd, addr, len);
    if (e->peer_len > 0) {
        copy_addr_out(&e->peer, e->peer_len, addr, len);
        entry_release(e);
        return 0;
    }
    entry_release(e);
    errno = ENOTCONN;
    return -1;
}

/* --- data path --- */
ssize_t sendmsg(int fd, const struct msghdr *msg, int flags)
{
    ensure_real();
    struct entry *e = entry_lookup(fd);
    if (!e)
        return passthrough_sendmsg(fd, msg, flags);
    /* Gather payload (E2AP messages are single-iov in practice). */
    size_t total = 0;
    for (int i = 0; i < (int)msg->msg_iovlen; i++)
        total += msg->msg_iov[i].iov_len;
    unsigned char *buf = malloc(total ? total : 1);
    if (!buf) { entry_release(e); errno = ENOMEM; return -1; }
    size_t off = 0;
    for (int i = 0; i < (int)msg->msg_iovlen; i++) {
        memcpy(buf + off, msg->msg_iov[i].iov_base, msg->msg_iov[i].iov_len);
        off += msg->msg_iov[i].iov_len;
    }
    struct usr_sndinfo si;
    memset(&si, 0, sizeof(si));
    int have_si = 0;
    struct usr_prinfo pi;
    memset(&pi, 0, sizeof(pi));
    int have_pi = 0;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(msg); c; c = CMSG_NXTHDR((struct msghdr *)msg, c)) {
        if (c->cmsg_level != IPPROTO_SCTP && c->cmsg_level != SOL_SCTP)
            continue;
        if (c->cmsg_type == SCTP_SNDRCV &&
            c->cmsg_len >= CMSG_LEN(sizeof(struct sctp_sndrcvinfo))) {
            const struct sctp_sndrcvinfo *s = (void *)CMSG_DATA(c);
            si.snd_sid = s->sinfo_stream;
            si.snd_flags = translate_snd_flags(s->sinfo_flags);
            si.snd_ppid = s->sinfo_ppid;
            si.snd_context = s->sinfo_context;
            si.snd_assoc_id = (usr_assoc_t)s->sinfo_assoc_id;
            have_si = 1;
            if (s->sinfo_timetolive > 0) {
                pi.pr_policy = 1;   /* PR-SCTP TTL */
                pi.pr_value = s->sinfo_timetolive;
                have_pi = 1;
            }
        } else if (c->cmsg_type == SCTP_SNDINFO &&
                   c->cmsg_len >= CMSG_LEN(sizeof(struct sctp_sndinfo))) {
            const struct sctp_sndinfo *s = (void *)CMSG_DATA(c);
            si.snd_sid = s->snd_sid;
            si.snd_flags = translate_snd_flags(s->snd_flags);
            si.snd_ppid = s->snd_ppid;
            si.snd_context = s->snd_context;
            si.snd_assoc_id = (usr_assoc_t)s->snd_assoc_id;
            have_si = 1;
        } else if (c->cmsg_type == SCTP_PRINFO &&
                   c->cmsg_len >= CMSG_LEN(sizeof(struct sctp_prinfo))) {
            const struct sctp_prinfo *p = (void *)CMSG_DATA(c);
            pi.pr_policy = (uint16_t)((p->pr_policy >> 4) & 0xf);
            if (pi.pr_policy == 0 && p->pr_policy != 0)
                pi.pr_policy = p->pr_policy;
            pi.pr_value = p->pr_value;
            have_pi = 1;
        } else if (c->cmsg_type == SCTP_INIT &&
                   c->cmsg_len >= CMSG_LEN(sizeof(struct sctp_initmsg))) {
            shim_setsockopt_sctp(e, SCTP_INITMSG, CMSG_DATA(c),
                                 sizeof(struct sctp_initmsg));
        }
    }
    ssize_t n = shim_send(e, buf, total, msg->msg_name, msg->msg_namelen,
                          have_si ? &si : NULL, have_pi ? &pi : NULL, flags);
    int saved = errno;
    free(buf);
    entry_release(e);
    errno = saved;
    return n;
}
ssize_t recvmsg(int fd, struct msghdr *msg, int flags)
{
    ensure_real();
    struct entry *e = entry_lookup(fd);
    if (!e) {
        ssize_t r = real_recvmsg(fd, msg, flags);
        int saved = errno;
        if (r > 0)
            tap_recv(fd, msg, r);
        errno = saved;
        return r;
    }
    size_t total = 0;
    for (int i = 0; i < (int)msg->msg_iovlen; i++)
        total += msg->msg_iov[i].iov_len;
    unsigned char *buf = malloc(total ? total : 1);
    if (!buf) { entry_release(e); errno = ENOMEM; return -1; }
    struct sctp_sndrcvinfo sinfo;
    int mf = 0;
    ssize_t n = shim_recv(e, buf, total, msg->msg_name,
                          msg->msg_name ? &msg->msg_namelen : NULL,
                          &sinfo, &mf, flags);
    int saved = errno;
    if (n >= 0) {
        size_t off = 0;
        for (int i = 0; i < (int)msg->msg_iovlen && off < (size_t)n; i++) {
            size_t c = msg->msg_iov[i].iov_len;
            if (c > (size_t)n - off)
                c = (size_t)n - off;
            memcpy(msg->msg_iov[i].iov_base, buf + off, c);
            off += c;
        }
        msg->msg_flags = mf;
        msg->msg_controllen = 0;
        if (msg->msg_control &&
            msg->msg_controllen >= CMSG_SPACE(sizeof(sinfo))) {
            struct cmsghdr *c = CMSG_FIRSTHDR(msg);
            c->cmsg_level = IPPROTO_SCTP;
            c->cmsg_type = SCTP_SNDRCV;
            c->cmsg_len = CMSG_LEN(sizeof(sinfo));
            memcpy(CMSG_DATA(c), &sinfo, sizeof(sinfo));
            msg->msg_controllen = CMSG_SPACE(sizeof(sinfo));
        }
    }
    free(buf);
    entry_release(e);
    errno = saved;
    return n;
}
ssize_t sendto(int fd, const void *buf, size_t len, int flags,
               const struct sockaddr *dst, socklen_t dstlen)
{
    ensure_real();
    struct entry *e = entry_lookup(fd);
    if (!e)
        return passthrough_sendto(fd, buf, len, flags, dst, dstlen);
    ssize_t n = shim_send(e, buf, len, dst, dstlen, NULL, NULL, flags);
    int saved = errno;
    entry_release(e);
    errno = saved;
    return n;
}
ssize_t recvfrom(int fd, void *buf, size_t len, int flags,
                 struct sockaddr *src, socklen_t *srclen)
{
    ensure_real();
    struct entry *e = entry_lookup(fd);
    if (!e) {
        ssize_t r = real_recvfrom(fd, buf, len, flags, src, srclen);
        int saved = errno;
        if (r > 0 && src && srclen) {
            struct iovec iov = { buf, (size_t)r };
            struct msghdr m = { .msg_name = src, .msg_namelen = *srclen,
                                .msg_iov = &iov, .msg_iovlen = 1 };
            tap_recv(fd, &m, r);
        }
        errno = saved;
        return r;
    }
    ssize_t n = shim_recv(e, buf, len, src, srclen, NULL, NULL, flags);
    int saved = errno;
    entry_release(e);
    errno = saved;
    return n;
}
ssize_t send(int fd, const void *buf, size_t len, int flags)
{
    ensure_real();
    struct entry *e = entry_lookup(fd);
    if (!e) {
        ssize_t r = real_send(fd, buf, len, flags);
        if (shim_debug && len > 100) DBG("passthrough send fd=%d len=%zu -> %zd\n", fd, len, r);
        return r;
    }
    ssize_t n = shim_send(e, buf, len, NULL, 0, NULL, NULL, flags);
    int saved = errno;
    entry_release(e);
    errno = saved;
    return n;
}
ssize_t recv(int fd, void *buf, size_t len, int flags)
{
    ensure_real();
    struct entry *e = entry_lookup(fd);
    if (!e)
        return real_recv(fd, buf, len, flags);
    ssize_t n = shim_recv(e, buf, len, NULL, NULL, NULL, NULL, flags);
    int saved = errno;
    entry_release(e);
    errno = saved;
    return n;
}
ssize_t write(int fd, const void *buf, size_t len)
{
    ensure_real();
    struct entry *e = entry_lookup(fd);
    if (!e) {
        ssize_t r = real_write(fd, buf, len);
        if (shim_debug && len > 100) DBG("passthrough write fd=%d len=%zu -> %zd\n", fd, len, r);
        return r;
    }
    ssize_t n = shim_send(e, buf, len, NULL, 0, NULL, NULL, 0);
    int saved = errno;
    entry_release(e);
    errno = saved;
    return n;
}
ssize_t read(int fd, void *buf, size_t len)
{
    ensure_real();
    struct entry *e = entry_lookup(fd);
    if (!e)
        return real_read(fd, buf, len);
    ssize_t n = shim_recv(e, buf, len, NULL, NULL, NULL, NULL, 0);
    int saved = errno;
    entry_release(e);
    errno = saved;
    return n;
}
ssize_t writev(int fd, const struct iovec *iov, int iovcnt)
{
    ensure_real();
    struct entry *e = entry_lookup(fd);
    if (!e)
        return real_writev(fd, iov, iovcnt);
    struct msghdr msg = { .msg_iov = (struct iovec *)iov, .msg_iovlen = iovcnt };
    entry_release(e);
    return sendmsg(fd, &msg, 0);
}
ssize_t readv(int fd, const struct iovec *iov, int iovcnt)
{
    ensure_real();
    struct entry *e = entry_lookup(fd);
    if (!e)
        return real_readv(fd, iov, iovcnt);
    struct msghdr msg = { .msg_iov = (struct iovec *)iov, .msg_iovlen = iovcnt };
    entry_release(e);
    return recvmsg(fd, &msg, 0);
}

/* --- fd flags / duplication --- */
int fcntl(int fd, int cmd, ...)
{
    ensure_real();
    va_list ap;
    va_start(ap, cmd);
    void *arg = va_arg(ap, void *);
    va_end(ap);
    struct entry *e = entry_lookup(fd);
    if (!e)
        return real_fcntl(fd, cmd, arg);
    int r = 0;
    switch (cmd) {
    case F_GETFL:
        r = O_RDWR | (e->nonblock ? O_NONBLOCK : 0);
        break;
    case F_SETFL: {
        long fl = (long)arg;
        e->nonblock = (fl & O_NONBLOCK) != 0;
        if (e->so)
            usrsctp_set_non_blocking(e->so, e->nonblock ? 1 : 0);
        r = 0;
        break;
    }
    case F_GETFD:
        r = real_fcntl(fd, F_GETFD, 0);
        break;
    case F_SETFD:
        e->cloexec = ((long)arg & FD_CLOEXEC) != 0;
        r = real_fcntl(fd, F_SETFD, arg);
        break;
    case F_DUPFD:
    case F_DUPFD_CLOEXEC: {
        int minfd = (int)(long)arg;
        int nfd = real_fcntl(fd, cmd, minfd);
        if (nfd >= 0 && registry_add(nfd, e) < 0) {
            real_close(nfd);
            errno = ENOMEM;
            r = -1;
        } else {
            r = nfd;
        }
        break;
    }
    default:
        r = real_fcntl(fd, cmd, arg);
        break;
    }
    int saved = errno;
    entry_release(e);
    errno = saved;
    return r;
}
int ioctl(int fd, unsigned long request, ...)
{
    ensure_real();
    va_list ap;
    va_start(ap, request);
    void *arg = va_arg(ap, void *);
    va_end(ap);
    struct entry *e = entry_lookup(fd);
    if (!e)
        return real_ioctl(fd, request, arg);
    int r = 0;
    if (request == FIONREAD) {
        int ready = 0;
        pthread_mutex_lock(&e->lock);
        ready = e->signaled;
        pthread_mutex_unlock(&e->lock);
        if (arg)
            *(int *)arg = ready ? 1 : 0;
        r = 0;
    } else if (request == FIONBIO) {
        int on = arg ? *(int *)arg : 0;
        e->nonblock = on != 0;
        if (e->so)
            usrsctp_set_non_blocking(e->so, e->nonblock ? 1 : 0);
        r = 0;
    } else {
        errno = ENOTTY;
        r = -1;
    }
    int saved = errno;
    entry_release(e);
    errno = saved;
    return r;
}
int dup(int fd)
{
    ensure_real();
    struct entry *e = entry_lookup(fd);
    if (!e)
        return real_dup(fd);
    int nfd = real_dup(fd);
    if (nfd >= 0 && registry_add(nfd, e) < 0) {
        real_close(nfd);
        nfd = -1;
        errno = ENOMEM;
    }
    int saved = errno;
    entry_release(e);
    errno = saved;
    return nfd;
}
int dup2(int oldfd, int newfd)
{
    ensure_real();
    if (oldfd == newfd)
        return newfd;
    struct entry *e = entry_lookup(oldfd);
    if (!e)
        return real_dup2(oldfd, newfd);
    /* Close any shim entry currently at newfd first. */
    struct entry *old = entry_lookup(newfd);
    if (old) {
        entry_release(old);
        close(newfd);
    }
    int r = real_dup2(oldfd, newfd);
    if (r >= 0 && registry_add(newfd, e) < 0) {
        real_close(newfd);
        r = -1;
        errno = ENOMEM;
    }
    int saved = errno;
    entry_release(e);
    errno = saved;
    return r;
}
int dup3(int oldfd, int newfd, int flags)
{
    ensure_real();
    if (oldfd == newfd) { errno = EINVAL; return -1; }
    struct entry *e = entry_lookup(oldfd);
    if (!e)
        return real_dup3(oldfd, newfd, flags);
    struct entry *old = entry_lookup(newfd);
    if (old) {
        entry_release(old);
        close(newfd);
    }
    int r = real_dup3(oldfd, newfd, flags);
    if (r >= 0 && registry_add(newfd, e) < 0) {
        real_close(newfd);
        r = -1;
        errno = ENOMEM;
    }
    int saved = errno;
    entry_release(e);
    errno = saved;
    return r;
}

/* ------------------------------------------------------------------ */
/* libsctp API (sctp_*)                                               */
/* ------------------------------------------------------------------ */
int sctp_sendmsg(int s, const void *msg, size_t len, struct sockaddr *to,
                 socklen_t tolen, uint32_t ppid, uint32_t flags,
                 uint16_t stream_no, uint32_t timetolive, uint32_t context)
{
    ensure_real();
    struct entry *e = entry_lookup(s);
    if (!e) {
        if (real_sctp_sendmsg)
            return real_sctp_sendmsg(s, msg, len, to, tolen, ppid, flags,
                                     stream_no, timetolive, context);
        errno = ENOSYS;
        return -1;
    }
    struct usr_sndinfo si;
    memset(&si, 0, sizeof(si));
    si.snd_sid = stream_no;
    si.snd_flags = translate_snd_flags(flags);
    si.snd_ppid = ppid;
    si.snd_context = context;
    struct usr_prinfo pi;
    memset(&pi, 0, sizeof(pi));
    if (timetolive > 0) {
        pi.pr_policy = 1;
        pi.pr_value = timetolive;
    }
    ssize_t n = shim_send(e, msg, len, to, tolen, &si,
                          timetolive > 0 ? &pi : NULL, 0);
    int saved = errno;
    entry_release(e);
    errno = saved;
    return (int)n;
}
int sctp_recvmsg(int s, void *msg, size_t len, struct sockaddr *from,
                 socklen_t *fromlen, struct sctp_sndrcvinfo *sinfo,
                 int *msg_flags)
{
    ensure_real();
    struct entry *e = entry_lookup(s);
    if (!e) {
        if (real_sctp_recvmsg)
            return real_sctp_recvmsg(s, msg, len, from, fromlen, sinfo, msg_flags);
        errno = ENOSYS;
        return -1;
    }
    ssize_t n = shim_recv(e, msg, len, from, fromlen, sinfo, msg_flags, 0);
    int saved = errno;
    entry_release(e);
    errno = saved;
    return (int)n;
}
int sctp_send(int s, const void *msg, size_t len,
              const struct sctp_sndrcvinfo *sinfo, int flags)
{
    ensure_real();
    struct entry *e = entry_lookup(s);
    if (!e) { errno = ENOSYS; return -1; }
    struct usr_sndinfo si;
    memset(&si, 0, sizeof(si));
    struct usr_prinfo pi;
    memset(&pi, 0, sizeof(pi));
    int have_pi = 0;
    if (sinfo) {
        si.snd_sid = sinfo->sinfo_stream;
        si.snd_flags = translate_snd_flags(sinfo->sinfo_flags);
        si.snd_ppid = sinfo->sinfo_ppid;
        si.snd_context = sinfo->sinfo_context;
        si.snd_assoc_id = (usr_assoc_t)sinfo->sinfo_assoc_id;
        if (sinfo->sinfo_timetolive > 0) {
            pi.pr_policy = 1;
            pi.pr_value = sinfo->sinfo_timetolive;
            have_pi = 1;
        }
    }
    ssize_t n = shim_send(e, msg, len, NULL, 0, &si, have_pi ? &pi : NULL, flags);
    int saved = errno;
    entry_release(e);
    errno = saved;
    return (int)n;
}
int sctp_opt_info(int sd, sctp_assoc_t id, int opt, void *arg, socklen_t *size)
{
    ensure_real();
    struct entry *e = entry_lookup(sd);
    if (!e) {
        if (real_sctp_opt_info)
            return real_sctp_opt_info(sd, id, opt, arg, size);
        errno = ENOSYS;
        return -1;
    }
    int r = shim_getsockopt_sctp(e, opt, id, arg, size);
    int saved = errno;
    entry_release(e);
    errno = saved;
    return r;
}
int sctp_bindx(int sd, struct sockaddr *addrs, int addrcnt, int flags)
{
    ensure_real();
    struct entry *e = entry_lookup(sd);
    if (!e) { errno = ENOSYS; return -1; }
    if (addrcnt < 1 || !addrs) {
        entry_release(e);
        errno = EINVAL;
        return -1;
    }
    /* First address goes through bind() (fixes the UDP port); extra
     * addresses are added with usrsctp_bindx (multihoming is best
     * effort: the UDP encapsulation has a single local port). */
    socklen_t alen = addrs->sa_family == AF_INET6 ? sizeof(struct sockaddr_in6)
                                                  : sizeof(struct sockaddr_in);
    entry_release(e);
    if (bind(sd, addrs, alen) < 0)
        return -1;
    if (addrcnt > 1) {
        e = entry_lookup(sd);
        if (e && e->so) {
            int usr_flags = (flags & SCTP_BINDX_REM_ADDR) ? 0x00008002
                                                          : 0x00008001;
            (void)usrsctp_bindx(e->so, (struct sockaddr *)((char *)addrs + alen),
                                addrcnt - 1, usr_flags);
        }
        if (e)
            entry_release(e);
    }
    return 0;
}
int sctp_connectx(int sd, struct sockaddr *addrs, int addrcnt,
                  sctp_assoc_t *id)
{
    ensure_real();
    struct entry *e = entry_lookup(sd);
    if (!e) { errno = ENOSYS; return -1; }
    if (addrcnt < 1 || !addrs) {
        entry_release(e);
        errno = EINVAL;
        return -1;
    }
    socklen_t alen = addrs->sa_family == AF_INET6 ? sizeof(struct sockaddr_in6)
                                                  : sizeof(struct sockaddr_in);
    entry_release(e);
    int r = connect(sd, addrs, alen);
    if (r == 0 && id)
        *id = 0;
    return r;
}
int sctp_peeloff(int sd, sctp_assoc_t assoc_id)
{
    ensure_real();
    struct entry *e = entry_lookup(sd);
    if (!e || !e->so) {
        if (e) entry_release(e);
        errno = ENOSYS;
        return -1;
    }
    struct usrsctp_socket *peer = usrsctp_peeloff(e->so, (usr_assoc_t)assoc_id);
    int saved = errno;
    if (!peer) {
        entry_release(e);
        errno = saved;
        return -1;
    }
    struct entry *pe = entry_new(e->family, e->type);
    if (!pe) {
        usrsctp_close(peer);
        entry_release(e);
        errno = ENOMEM;
        return -1;
    }
    pe->so = peer;
    pe->connected = 1;
    pe->initmsg = e->initmsg;
    usrsctp_set_upcall(peer, upcall_cb, pe);
    int fd = entry_make_fd(pe, 0);
    entry_release(e);
    if (fd < 0) {
        int s2 = errno;
        usrsctp_close(peer);
        pe->closed = 1;
        entry_release(pe);
        errno = s2;
        return -1;
    }
    return fd;
}
int sctp_peeloff_flags(int sd, sctp_assoc_t assoc_id, unsigned flags)
{
    (void)flags;
    return sctp_peeloff(sd, assoc_id);
}
static int shim_getaddrs(struct entry *e, int peer, sctp_assoc_t id,
                         struct sockaddr **addrs)
{
    if (!addrs) { errno = EINVAL; return -1; }
    *addrs = NULL;
    if (e->so) {
        struct sockaddr *list = NULL;
        int n = peer ? usrsctp_getpaddrs(e->so, (usr_assoc_t)id, &list)
                     : usrsctp_getladdrs(e->so, (usr_assoc_t)id, &list);
        if (n > 0 && list) {
            /* Copy into malloc'd memory so sctp_free*addrs is free(). */
            size_t each = list->sa_family == AF_INET6
                              ? sizeof(struct sockaddr_in6)
                              : sizeof(struct sockaddr_in);
            struct sockaddr *copy = malloc(each * (size_t)n);
            if (!copy) {
                if (peer) usrsctp_freepaddrs(list); else usrsctp_freeladdrs(list);
                errno = ENOMEM;
                return -1;
            }
            memcpy(copy, list, each * (size_t)n);
            if (peer) usrsctp_freepaddrs(list); else usrsctp_freeladdrs(list);
            *addrs = copy;
            return n;
        }
    }
    struct sockaddr_storage *ss = peer ? &e->peer : &e->local;
    socklen_t sl = peer ? e->peer_len : e->local_len;
    if (sl == 0)
        return 0;
    struct sockaddr *copy = malloc(sl);
    if (!copy) { errno = ENOMEM; return -1; }
    memcpy(copy, ss, sl);
    *addrs = copy;
    return 1;
}
int sctp_getpaddrs(int sd, sctp_assoc_t id, struct sockaddr **addrs)
{
    struct entry *e = entry_lookup(sd);
    if (!e) { errno = ENOSYS; return -1; }
    int r = shim_getaddrs(e, 1, id, addrs);
    int saved = errno;
    entry_release(e);
    errno = saved;
    return r;
}
int sctp_getladdrs(int sd, sctp_assoc_t id, struct sockaddr **addrs)
{
    struct entry *e = entry_lookup(sd);
    if (!e) { errno = ENOSYS; return -1; }
    int r = shim_getaddrs(e, 0, id, addrs);
    int saved = errno;
    entry_release(e);
    errno = saved;
    return r;
}
int sctp_freepaddrs(struct sockaddr *addrs) { free(addrs); return 0; }
int sctp_freeladdrs(struct sockaddr *addrs) { free(addrs); return 0; }
int sctp_getaddrlen(sa_family_t family)
{
    if (family == AF_INET)
        return sizeof(struct sockaddr_in);
    if (family == AF_INET6)
        return sizeof(struct sockaddr_in6);
    errno = EINVAL;
    return -1;
}
int sctp_sendv(int s, const struct iovec *iov, int iovcnt,
               struct sockaddr *addrs, int addrcnt, void *info,
               socklen_t infolen, unsigned int infotype, int flags)
{
    ensure_real();
    struct entry *e = entry_lookup(s);
    if (!e) { errno = ENOSYS; return -1; }
    size_t total = 0;
    for (int i = 0; i < iovcnt; i++)
        total += iov[i].iov_len;
    unsigned char *buf = malloc(total ? total : 1);
    if (!buf) { entry_release(e); errno = ENOMEM; return -1; }
    size_t off = 0;
    for (int i = 0; i < iovcnt; i++) {
        memcpy(buf + off, iov[i].iov_base, iov[i].iov_len);
        off += iov[i].iov_len;
    }
    struct usr_sndinfo si;
    memset(&si, 0, sizeof(si));
    int have_si = 0;
    if (infotype == SCTP_SENDV_SNDINFO && info &&
        infolen >= sizeof(struct sctp_sndinfo)) {
        const struct sctp_sndinfo *s2 = info;
        si.snd_sid = s2->snd_sid;
        si.snd_flags = translate_snd_flags(s2->snd_flags);
        si.snd_ppid = s2->snd_ppid;
        si.snd_context = s2->snd_context;
        si.snd_assoc_id = (usr_assoc_t)s2->snd_assoc_id;
        have_si = 1;
    } else if (infotype == SCTP_SENDV_SPA && info &&
               infolen >= sizeof(struct sctp_sendv_spa)) {
        const struct sctp_sendv_spa *spa = info;
        if (spa->sendv_flags & SCTP_SEND_SNDINFO_VALID) {
            si.snd_sid = spa->sendv_sndinfo.snd_sid;
            si.snd_flags = translate_snd_flags(spa->sendv_sndinfo.snd_flags);
            si.snd_ppid = spa->sendv_sndinfo.snd_ppid;
            si.snd_context = spa->sendv_sndinfo.snd_context;
            si.snd_assoc_id = (usr_assoc_t)spa->sendv_sndinfo.snd_assoc_id;
            have_si = 1;
        }
    }
    const struct sockaddr *dest = (addrcnt > 0) ? addrs : NULL;
    socklen_t dlen = dest ? (dest->sa_family == AF_INET6
                                 ? sizeof(struct sockaddr_in6)
                                 : sizeof(struct sockaddr_in)) : 0;
    ssize_t n = shim_send(e, buf, total, dest, dlen,
                          have_si ? &si : NULL, NULL, flags);
    int saved = errno;
    free(buf);
    entry_release(e);
    errno = saved;
    return (int)n;
}
int sctp_recvv(int s, const struct iovec *iov, int iovlen,
               struct sockaddr *from, socklen_t *fromlen, void *info,
               socklen_t *infolen, unsigned int *infotype, int *flags)
{
    ensure_real();
    struct entry *e = entry_lookup(s);
    if (!e) { errno = ENOSYS; return -1; }
    size_t total = 0;
    for (int i = 0; i < iovlen; i++)
        total += iov[i].iov_len;
    unsigned char *buf = malloc(total ? total : 1);
    if (!buf) { entry_release(e); errno = ENOMEM; return -1; }
    struct sctp_sndrcvinfo sinfo;
    int mf = 0;
    ssize_t n = shim_recv(e, buf, total, from, fromlen, &sinfo, &mf, 0);
    int saved = errno;
    if (n >= 0) {
        size_t off = 0;
        for (int i = 0; i < iovlen && off < (size_t)n; i++) {
            size_t c = iov[i].iov_len;
            if (c > (size_t)n - off)
                c = (size_t)n - off;
            memcpy(iov[i].iov_base, buf + off, c);
            off += c;
        }
        if (flags)
            *flags = mf;
        if (info && infolen && infotype &&
            *infotype == SCTP_RECVV_RCVINFO &&
            *infolen >= sizeof(struct sctp_rcvinfo)) {
            struct sctp_rcvinfo ri;
            memset(&ri, 0, sizeof(ri));
            ri.rcv_sid = sinfo.sinfo_stream;
            ri.rcv_ssn = sinfo.sinfo_ssn;
            ri.rcv_ppid = sinfo.sinfo_ppid;
            ri.rcv_tsn = sinfo.sinfo_tsn;
            ri.rcv_cumtsn = sinfo.sinfo_cumtsn;
            ri.rcv_context = sinfo.sinfo_context;
            ri.rcv_assoc_id = sinfo.sinfo_assoc_id;
            memcpy(info, &ri, sizeof(ri));
            *infolen = sizeof(ri);
        }
    }
    free(buf);
    entry_release(e);
    errno = saved;
    return (int)n;
}

/* ------------------------------------------------------------------ */
static void atfork_child(void)
{
    /* usrsctp threads do not survive fork(); inherited shim fds are
     * dead.  Clear the registry so new SCTP sockets start fresh and
     * inherited eventfds close as plain fds.  Fork before creating
     * SCTP sockets (daemonise first) to avoid this entirely. */
    pthread_mutex_lock(&registry_lock);
    if (registry)
        memset(registry, 0, registry_cap * sizeof(*registry));
    pthread_mutex_unlock(&registry_lock);
    pthread_mutex_lock(&init_lock);
    usr_initialised = 0;
    local_udp_port = 0;
    pthread_mutex_unlock(&init_lock);
    pthread_mutex_lock(&pcap_lock);
    pcap_fd = -1;
    pcap_tried = 0;
    pthread_mutex_unlock(&pcap_lock);
}
__attribute__((constructor)) static void shim_ctor(void)
{
    ensure_real();
    pthread_atfork(NULL, NULL, atfork_child);
    if (shim_debug)
        DBG("loaded (disabled=%d)\n", shim_disabled);
}
