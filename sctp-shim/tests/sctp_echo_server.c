/* Stock-API SCTP echo server mirroring e2term's pattern:
 * AF_INET6 SOCK_STREAM IPPROTO_SCTP, SCTP_INITMSG 2/2, bind in6addr_any,
 * fcntl O_NONBLOCK, epoll EPOLLIN|EPOLLET on listen + peer fds,
 * accept loop until EAGAIN, SCTP_EVENTS data_io, sctp_recvmsg loop
 * until EAGAIN, sctp_sendmsg echo with same stream/PPID.
 * Usage: sctp_echo_server [port] [messages_to_echo]
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/sctp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

static int set_nonblock(int fd)
{
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0)
        return -1;
    return fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

int main(int argc, char **argv)
{
    int port = argc > 1 ? atoi(argv[1]) : 36421;
    int want = argc > 2 ? atoi(argv[2]) : 2;
    int echoed = 0;

    int lfd = socket(AF_INET6, SOCK_STREAM, IPPROTO_SCTP);
    if (lfd < 0) { perror("socket"); return 1; }
    struct sctp_initmsg im;
    memset(&im, 0, sizeof(im));
    im.sinit_num_ostreams = 2;
    im.sinit_max_instreams = 2;
    im.sinit_max_attempts = 4;
    if (setsockopt(lfd, IPPROTO_SCTP, SCTP_INITMSG, &im, sizeof(im)) < 0)
        perror("setsockopt SCTP_INITMSG");

    struct sockaddr_in6 addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin6_family = AF_INET6;
    addr.sin6_addr = in6addr_any;
    addr.sin6_port = htons((uint16_t)port);
    if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind"); return 1;
    }
    /* Exercise sctp_opt_info like e2term's SCTP_HB_INTERVAL path. */
    struct sctp_paddrparams pp;
    memset(&pp, 0, sizeof(pp));
    pp.spp_address.ss_family = AF_INET6;
    pp.spp_flags |= SPP_HB_ENABLE;
    socklen_t pp_len = sizeof(pp);
    if (sctp_opt_info(lfd, 0, SCTP_PEER_ADDR_PARAMS, &pp, &pp_len) == 0)
        printf("server: sctp_opt_info PEER_ADDR_PARAMS hbinterval=%u size=%u\n",
               pp.spp_hbinterval, pp_len);
    struct sctp_assocparams ap;
    memset(&ap, 0, sizeof(ap));
    socklen_t ap_len = sizeof(ap);
    if (sctp_opt_info(lfd, 0, SCTP_ASSOCINFO, &ap, &ap_len) == 0)
        printf("server: sctp_opt_info ASSOCINFO asocmaxrxt=%u size=%u\n",
               ap.sasoc_asocmaxrxt, ap_len);

    if (set_nonblock(lfd) < 0) { perror("fcntl listen"); return 1; }
    if (listen(lfd, 5) < 0) { perror("listen"); return 1; }
    printf("server: listening SCTP %d (fd %d)\n", port, lfd);
    fflush(stdout);

    int ep = epoll_create1(0);
    if (ep < 0) { perror("epoll_create1"); return 1; }
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN | EPOLLET;
    ev.data.fd = lfd;
    if (epoll_ctl(ep, EPOLL_CTL_ADD, lfd, &ev) < 0) {
        perror("epoll_ctl listen"); return 1;
    }

    int peer = -1;
    while (echoed < want) {
        struct epoll_event events[8];
        int n = epoll_wait(ep, events, 8, 10000);
        if (n < 0) {
            if (errno == EINTR) continue;
            perror("epoll_wait"); return 1;
        }
        if (n == 0) { fprintf(stderr, "server: epoll timeout\n"); return 1; }
        for (int i = 0; i < n; i++) {
            if (events[i].data.fd == lfd) {
                for (;;) {
                    struct sockaddr in_addr;
                    socklen_t in_len = sizeof(in_addr);
                    int pfd = accept(lfd, &in_addr, &in_len);
                    if (pfd < 0) {
                        if (errno == EAGAIN || errno == EWOULDBLOCK)
                            break;
                        perror("accept"); return 1;
                    }
                    char host[64] = "?", serv[16] = "?";
                    getnameinfo(&in_addr, in_len, host, sizeof(host),
                                serv, sizeof(serv),
                                NI_NUMERICHOST | NI_NUMERICSERV);
                    printf("server: accepted fd %d from %s:%s\n", pfd, host, serv);
                    fflush(stdout);
                    if (set_nonblock(pfd) < 0) { perror("fcntl peer"); return 1; }
                    struct sctp_event_subscribe sev;
                    memset(&sev, 0, sizeof(sev));
                    sev.sctp_data_io_event = 1;
                    setsockopt(pfd, SOL_SCTP, SCTP_EVENTS, &sev, sizeof(sev));
                    memset(&ev, 0, sizeof(ev));
                    ev.events = EPOLLIN | EPOLLET;
                    ev.data.fd = pfd;
                    if (epoll_ctl(ep, EPOLL_CTL_ADD, pfd, &ev) < 0) {
                        perror("epoll_ctl peer"); return 1;
                    }
                    peer = pfd;
                }
            } else if (events[i].data.fd == peer) {
                for (;;) {
                    char buf[4096];
                    struct sctp_sndrcvinfo sinfo;
                    int flags = 0;
                    memset(&sinfo, 0, sizeof(sinfo));
                    int r = sctp_recvmsg(peer, buf, sizeof(buf) - 1,
                                         NULL, 0, &sinfo, &flags);
                    if (r < 0) {
                        if (errno == EAGAIN || errno == EWOULDBLOCK)
                            break;
                        if (errno == EINTR)
                            continue;
                        perror("sctp_recvmsg"); return 1;
                    }
                    if (r == 0) {
                        printf("server: peer EOF\n");
                        fflush(stdout);
                        goto done;
                    }
                    buf[r] = 0;
                    printf("server: recv %d bytes stream=%u ppid=%u assoc=%d "
                           "flags=0x%x data=\"%s\"\n",
                           r, sinfo.sinfo_stream, ntohl(sinfo.sinfo_ppid),
                           sinfo.sinfo_assoc_id, flags, buf);
                    fflush(stdout);
                    struct sctp_status st;
                    memset(&st, 0, sizeof(st));
                    socklen_t st_len = sizeof(st);
                    if (getsockopt(peer, SOL_SCTP, SCTP_STATUS, &st, &st_len) == 0)
                        printf("server: SCTP_STATUS state=%d assoc=%d "
                               "instrms=%u outstrms=%u\n",
                               st.sstat_state, st.sstat_assoc_id,
                               st.sstat_instrms, st.sstat_outstrms);
                    int s = sctp_sendmsg(peer, buf, r, NULL, 0,
                                         sinfo.sinfo_ppid, 0,
                                         sinfo.sinfo_stream, 0, 0);
                    if (s < 0) { perror("sctp_sendmsg echo"); return 1; }
                    printf("server: echoed %d bytes\n", s);
                    fflush(stdout);
                    if (++echoed >= want)
                        goto done;
                }
            }
        }
    }
done:
    printf("server: done, echoed %d messages\n", echoed);
    fflush(stdout);
    if (peer >= 0)
        close(peer);
    close(lfd);
    close(ep);
    return echoed == want ? 0 : 1;
}
