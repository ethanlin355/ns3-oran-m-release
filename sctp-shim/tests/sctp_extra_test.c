/* Extra shim robustness tests:
 *   server <port>            epoll-ET echo server, exits after 2 peers EOF
 *   client-nobind <port>     no bind(), O_NONBLOCK connect + epoll,
 *                            100000-byte message PPID 70 stream 1
 *   client-plain <port> <srcport>  bound client, small message, close
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/sctp.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

#define BIG 100000
static unsigned char bigbuf[BIG];
static unsigned char recvbuf[BIG + 4096];

static int set_nonblock(int fd)
{
    int fl = fcntl(fd, F_GETFL, 0);
    return fl < 0 ? -1 : fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

static int server(int port)
{
    int lfd = socket(AF_INET6, SOCK_STREAM, IPPROTO_SCTP);
    if (lfd < 0) { perror("socket"); return 1; }
    struct sockaddr_in6 a;
    memset(&a, 0, sizeof(a));
    a.sin6_family = AF_INET6;
    a.sin6_addr = in6addr_any;
    a.sin6_port = htons((uint16_t)port);
    if (bind(lfd, (struct sockaddr *)&a, sizeof(a)) < 0) { perror("bind"); return 1; }
    set_nonblock(lfd);
    if (listen(lfd, 5) < 0) { perror("listen"); return 1; }
    int ep = epoll_create1(0);
    struct epoll_event ev = { .events = EPOLLIN | EPOLLET, .data.fd = lfd };
    epoll_ctl(ep, EPOLL_CTL_ADD, lfd, &ev);
    printf("extra-server: listening %d\n", port);
    fflush(stdout);
    int peers_done = 0, peers_seen = 0;
    while (peers_done < 2) {
        struct epoll_event evs[8];
        int n = epoll_wait(ep, evs, 8, 15000);
        if (n <= 0) { fprintf(stderr, "extra-server: epoll timeout/err\n"); return 1; }
        for (int i = 0; i < n; i++) {
            int fd = evs[i].data.fd;
            if (fd == lfd) {
                for (;;) {
                    int p = accept(lfd, NULL, NULL);
                    if (p < 0) break;
                    set_nonblock(p);
                    struct epoll_event pev = { .events = EPOLLIN | EPOLLET,
                                               .data.fd = p };
                    epoll_ctl(ep, EPOLL_CTL_ADD, p, &pev);
                    peers_seen++;
                    printf("extra-server: accepted peer fd %d (#%d)\n", p, peers_seen);
                    fflush(stdout);
                }
            } else {
                for (;;) {
                    struct sctp_sndrcvinfo si;
                    int mf = 0;
                    memset(&si, 0, sizeof(si));
                    int r = sctp_recvmsg(fd, recvbuf, sizeof(recvbuf),
                                         NULL, 0, &si, &mf);
                    if (r < 0) {
                        if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                        perror("extra-server sctp_recvmsg");
                        return 1;
                    }
                    if (r == 0) {
                        printf("extra-server: peer fd %d EOF\n", fd);
                        fflush(stdout);
                        epoll_ctl(ep, EPOLL_CTL_DEL, fd, NULL);
                        close(fd);
                        peers_done++;
                        break;
                    }
                    printf("extra-server: echo %d bytes stream=%u ppid=%u\n",
                           r, si.sinfo_stream, ntohl(si.sinfo_ppid));
                    fflush(stdout);
                    int sent = 0;
                    while (sent < r) {
                        int s = sctp_sendmsg(fd, recvbuf + sent, r - sent,
                                             NULL, 0, si.sinfo_ppid, 0,
                                             si.sinfo_stream, 0, 0);
                        if (s < 0) {
                            if (errno == EAGAIN) {
                                struct pollfd pfd = { fd, POLLOUT, 0 };
                                poll(&pfd, 1, 5000);
                                continue;
                            }
                            perror("extra-server sctp_sendmsg");
                            return 1;
                        }
                        sent += s;
                    }
                }
            }
        }
    }
    printf("extra-server: done peers_seen=%d\n", peers_seen);
    close(lfd);
    return peers_seen == 2 ? 0 : 1;
}

static int client_nobind(int port)
{
    for (int i = 0; i < BIG; i++)
        bigbuf[i] = (unsigned char)(i * 31 + 7);
    int fd = socket(AF_INET6, SOCK_STREAM, IPPROTO_SCTP);
    if (fd < 0) { perror("socket"); return 1; }
    set_nonblock(fd);
    struct sockaddr_in peer;
    memset(&peer, 0, sizeof(peer));
    peer.sin_family = AF_INET;
    peer.sin_port = htons((uint16_t)port);
    inet_pton(AF_INET, "127.0.0.1", &peer.sin_addr);
    int r = connect(fd, (struct sockaddr *)&peer, sizeof(peer));
    printf("extra-client-nobind: connect r=%d errno=%s\n", r, strerror(errno));
    if (r < 0 && errno != EINPROGRESS) { perror("connect"); return 1; }
    int ep = epoll_create1(0);
    struct epoll_event ev = { .events = EPOLLIN | EPOLLOUT | EPOLLET,
                              .data.fd = fd };
    epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev);
    struct epoll_event evs[4];
    int n = epoll_wait(ep, evs, 4, 10000);
    if (n <= 0) { fprintf(stderr, "extra-client: epoll connect timeout\n"); return 1; }
    int soerr = -1;
    socklen_t el = sizeof(soerr);
    getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &el);
    printf("extra-client-nobind: epoll events=0x%x SO_ERROR=%d\n",
           evs[0].events, soerr);
    if (soerr != 0) return 1;
    /* Wait until association is really up: first send may EAGAIN. */
    int sent = 0;
    while (sent < BIG) {
        int s = sctp_sendmsg(fd, bigbuf + sent, BIG - sent, NULL, 0,
                             htonl(70), 0, 1, 0, 0);
        if (s < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                struct pollfd pfd = { fd, POLLOUT, 0 };
                poll(&pfd, 1, 5000);
                continue;
            }
            perror("extra-client sctp_sendmsg");
            return 1;
        }
        sent += s;
        printf("extra-client-nobind: sent chunk %d total %d\n", s, sent);
    }
    int got = 0;
    while (got < BIG) {
        struct sctp_sndrcvinfo si;
        int mf = 0;
        memset(&si, 0, sizeof(si));
        int rr = sctp_recvmsg(fd, recvbuf + got, sizeof(recvbuf) - got,
                              NULL, 0, &si, &mf);
        if (rr < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                struct pollfd pfd = { fd, POLLIN, 0 };
                if (poll(&pfd, 1, 10000) <= 0) {
                    fprintf(stderr, "extra-client: recv poll timeout\n");
                    return 1;
                }
                continue;
            }
            perror("extra-client sctp_recvmsg");
            return 1;
        }
        if (rr == 0) { fprintf(stderr, "extra-client: EOF early\n"); return 1; }
        printf("extra-client-nobind: recv chunk %d stream=%u ppid=%u\n",
               rr, si.sinfo_stream, ntohl(si.sinfo_ppid));
        got += rr;
    }
    if (memcmp(bigbuf, recvbuf, BIG) != 0) {
        fprintf(stderr, "extra-client: BIG PAYLOAD MISMATCH\n");
        return 1;
    }
    printf("extra-client-nobind: %d bytes verified OK\n", BIG);
    close(fd);
    return 0;
}

static int client_plain(int port, int srcport)
{
    int fd = socket(AF_INET6, SOCK_STREAM, IPPROTO_SCTP);
    if (fd < 0) { perror("socket"); return 1; }
    struct sockaddr_in6 local;
    memset(&local, 0, sizeof(local));
    local.sin6_family = AF_INET6;
    local.sin6_addr = in6addr_any;
    local.sin6_port = htons((uint16_t)srcport);
    if (bind(fd, (struct sockaddr *)&local, sizeof(local)) < 0) {
        perror("bind"); return 1;
    }
    struct sockaddr_in peer;
    memset(&peer, 0, sizeof(peer));
    peer.sin_family = AF_INET;
    peer.sin_port = htons((uint16_t)port);
    inet_pton(AF_INET, "127.0.0.1", &peer.sin_addr);
    if (connect(fd, (struct sockaddr *)&peer, sizeof(peer)) < 0) {
        perror("connect"); return 1;
    }
    const char *m = "second-client";
    if (sctp_sendmsg(fd, m, strlen(m), NULL, 0, htonl(70), 0, 0, 0, 0) < 0) {
        perror("sctp_sendmsg"); return 1;
    }
    char buf[256];
    struct sctp_sndrcvinfo si;
    int mf = 0;
    int r = sctp_recvmsg(fd, buf, sizeof(buf) - 1, NULL, 0, &si, &mf);
    if (r < 0) { perror("sctp_recvmsg"); return 1; }
    buf[r] = 0;
    printf("extra-client-plain: echo \"%s\" ppid=%u\n", buf, ntohl(si.sinfo_ppid));
    close(fd);
    return strcmp(buf, m) == 0 ? 0 : 1;
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "server") == 0)
        return server(atoi(argv[2]));
    if (argc >= 3 && strcmp(argv[1], "client-nobind") == 0)
        return client_nobind(atoi(argv[2]));
    if (argc >= 4 && strcmp(argv[1], "client-plain") == 0)
        return client_plain(atoi(argv[2]), atoi(argv[3]));
    fprintf(stderr, "usage: %s server|client-nobind <port> | client-plain <port> <src>\n",
            argv[0]);
    return 2;
}
