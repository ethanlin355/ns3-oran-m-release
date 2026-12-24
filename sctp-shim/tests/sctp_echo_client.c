/* Stock-API SCTP echo client mirroring e2sim's pattern:
 * AF_INET6 SOCK_STREAM IPPROTO_SCTP, SO_REUSEADDR/SO_REUSEPORT,
 * bind in6addr_any:client_port, connect to an AF_INET peer address,
 * sctp_sendmsg with PPID htonl(70) on stream 1, sctp_recvmsg verify.
 * Second exchange uses plain send()/recv().
 * Usage: sctp_echo_client [server_ip] [server_port] [client_port]
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/sctp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    const char *server_ip = argc > 1 ? argv[1] : "127.0.0.1";
    int server_port = argc > 2 ? atoi(argv[2]) : 36421;
    int client_port = argc > 3 ? atoi(argv[3]) : 36422;

    int fd = socket(AF_INET6, SOCK_STREAM, IPPROTO_SCTP);
    if (fd < 0) { perror("socket"); return 1; }
    int optval = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &optval, sizeof(optval));
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &optval, sizeof(optval));

    struct sockaddr_in6 local;
    memset(&local, 0, sizeof(local));
    local.sin6_family = AF_INET6;
    local.sin6_addr = in6addr_any;
    local.sin6_port = htons((uint16_t)client_port);
    if (bind(fd, (struct sockaddr *)&local, sizeof(local)) < 0) {
        perror("bind"); return 1;
    }

    struct sockaddr_in peer;
    memset(&peer, 0, sizeof(peer));
    peer.sin_family = AF_INET;
    peer.sin_port = htons((uint16_t)server_port);
    if (inet_pton(AF_INET, server_ip, &peer.sin_addr) != 1) {
        fprintf(stderr, "bad server ip %s\n", server_ip);
        return 1;
    }
    printf("client: connecting SCTP %s:%d from source port %d\n",
           server_ip, server_port, client_port);
    fflush(stdout);
    if (connect(fd, (struct sockaddr *)&peer, sizeof(peer)) < 0) {
        perror("connect"); return 1;
    }
    printf("client: connected\n");
    fflush(stdout);

    const char *msg = "hello-e2ap-ppid70";
    int s = sctp_sendmsg(fd, msg, strlen(msg), NULL, 0, htonl(70), 0, 1, 0, 0);
    if (s < 0) { perror("sctp_sendmsg"); return 1; }
    printf("client: sctp_sendmsg %d bytes ppid=70 stream=1\n", s);

    char buf[4096];
    struct sctp_sndrcvinfo sinfo;
    int flags = 0;
    memset(&sinfo, 0, sizeof(sinfo));
    int r = sctp_recvmsg(fd, buf, sizeof(buf) - 1, NULL, 0, &sinfo, &flags);
    if (r < 0) { perror("sctp_recvmsg"); return 1; }
    buf[r] = 0;
    printf("client: sctp_recvmsg %d bytes stream=%u ppid=%u assoc=%d "
           "flags=0x%x data=\"%s\"\n",
           r, sinfo.sinfo_stream, ntohl(sinfo.sinfo_ppid),
           sinfo.sinfo_assoc_id, flags, buf);
    if (strcmp(buf, msg) != 0 || ntohl(sinfo.sinfo_ppid) != 70 ||
        sinfo.sinfo_stream != 1) {
        fprintf(stderr, "client: ECHO MISMATCH\n");
        return 1;
    }

    const char *msg2 = "plain-send-recv";
    if (send(fd, msg2, strlen(msg2), 0) < 0) { perror("send"); return 1; }
    r = recv(fd, buf, sizeof(buf) - 1, 0);
    if (r < 0) { perror("recv"); return 1; }
    buf[r] = 0;
    printf("client: plain recv %d bytes data=\"%s\"\n", r, buf);
    if (strcmp(buf, msg2) != 0) {
        fprintf(stderr, "client: PLAIN ECHO MISMATCH\n");
        return 1;
    }

    close(fd);
    printf("client: OK\n");
    return 0;
}
