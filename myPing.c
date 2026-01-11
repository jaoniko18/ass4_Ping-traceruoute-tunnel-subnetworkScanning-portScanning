#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <poll.h>
#include <fcntl.h>

#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <arpa/inet.h>
#include <math.h>

#define PACKETSIZE 64

struct ping_stats {
    int sent;
    int received;
    double rtt_min;
    double rtt_max;
    double rtt_sum;
    double rtt_sq_sum;
    struct timespec start_time;
};

struct packet {
    struct icmphdr hdr;
    char msg[PACKETSIZE - sizeof(struct icmphdr)];
};

static unsigned short calculate_checksum(void *data, unsigned int bytes)
{
    unsigned short *p = (unsigned short *)data;
    unsigned int sum = 0;

    while (bytes > 1) {
        sum += *p++;
        bytes -= 2;
    }
    if (bytes > 0) {
        sum += *((unsigned char *)p);
    }

    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }

    return (unsigned short)~sum;
}

static void build_icmp_echo(struct packet *pkt, int seq, int id16)
{
    memset(pkt, 0, sizeof(*pkt));
    pkt->hdr.type = ICMP_ECHO;
    pkt->hdr.code = 0;
    pkt->hdr.un.echo.id = htons((unsigned short)id16);
    pkt->hdr.un.echo.sequence = htons((unsigned short)seq);

    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    memcpy(pkt->msg, &ts, sizeof(ts));

    pkt->hdr.checksum = 0;
    pkt->hdr.checksum = calculate_checksum(pkt, sizeof(*pkt));
}

static int parse_icmp_reply(const char *buf, int bytes, int id16,
                            int *seq, int *ttl, struct timespec *ts_sent,
                            char *src_ip)
{
    if (bytes < (int)sizeof(struct iphdr)) return 0;

    const struct iphdr *ip = (const struct iphdr *)buf;
    int ip_header_len = ip->ihl * 4;

    if (ip_header_len < (int)sizeof(struct iphdr)) return 0;
    if (bytes < ip_header_len + (int)sizeof(struct icmphdr)) return 0;

    const struct icmphdr *icmp = (const struct icmphdr *)(buf + ip_header_len);

    if (icmp->type != ICMP_ECHOREPLY) return 0;
    if (ntohs(icmp->un.echo.id) != (unsigned short)id16) return 0;

    *seq = (int)ntohs(icmp->un.echo.sequence);
    *ttl = (int)ip->ttl;

    inet_ntop(AF_INET, &ip->saddr, src_ip, INET_ADDRSTRLEN);

    /* timestamp is right after ICMP header */
    if (bytes < ip_header_len + (int)sizeof(struct icmphdr) + (int)sizeof(*ts_sent))
        return 0;

    memcpy(ts_sent, (const char *)icmp + sizeof(struct icmphdr), sizeof(*ts_sent));
    return 1;
}

static void ping_loop(int sockfd, struct sockaddr_in *dest, int count, int flood,
                      struct ping_stats *stats)
{
    int seq = 0;
    int id16 = getpid() & 0xFFFF;

    char recvbuf[2048];
    struct packet pkt;

    while (count == 0 || seq < count) {
        build_icmp_echo(&pkt, seq, id16);

        if (sendto(sockfd, &pkt, sizeof(pkt), 0,
                   (struct sockaddr *)dest, sizeof(*dest)) < 0) {
            perror("sendto");
            break;
        }
        stats->sent++;

        /* Wait up to 10 seconds for *some* packet to arrive */
        struct pollfd pfd;
        pfd.fd = sockfd;
        pfd.events = POLLIN;

        int pret = poll(&pfd, 1, 10000);
        if (pret == 0) {
            printf("timeout (icmp_seq=%d)\n", seq);
            seq++;
            if (!flood) sleep(1);
            continue;
        }
        if (pret < 0) {
            if (errno == EINTR) continue;
            perror("poll");
            break;
        }

        /* Drain queued packets until we find our matching reply (do not block) */
        int got_reply = 0;
        while (1) {
            /* poll with 0 timeout: only read if queued right now */
            struct pollfd rpfd = { .fd = sockfd, .events = POLLIN };
            int rpret = poll(&rpfd, 1, 0);
            if (rpret == 0) break;          /* nothing queued */
            if (rpret < 0) {
                if (errno == EINTR) continue;
                perror("poll (drain)");
                break;
            }

            int bytes = recvfrom(sockfd, recvbuf, sizeof(recvbuf), 0, NULL, NULL);
            if (bytes < 0) {
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                perror("recvfrom");
                break;
            }

            struct timespec ts_sent, ts_recv;
            int r_seq, ttl;
            char src_ip[INET_ADDRSTRLEN];

            if (parse_icmp_reply(recvbuf, bytes, id16, &r_seq, &ttl, &ts_sent, src_ip)) {
                clock_gettime(CLOCK_MONOTONIC, &ts_recv);

                double rtt_ms =
                    (ts_recv.tv_sec - ts_sent.tv_sec) * 1000.0 +
                    (ts_recv.tv_nsec - ts_sent.tv_nsec) / 1e6;

                stats->received++;
                stats->rtt_sum += rtt_ms;
                stats->rtt_sq_sum +=rtt_ms*rtt_ms;
                if (stats->rtt_min < 0 || rtt_ms < stats->rtt_min) stats->rtt_min = rtt_ms;
                if (rtt_ms > stats->rtt_max) stats->rtt_max = rtt_ms;

                printf("64 bytes from %s: icmp_seq=%d ttl=%d time=%.3f ms\n",
                       src_ip, r_seq, ttl, rtt_ms);

                got_reply = 1;
                break;
            }
        }

        if (!got_reply) {
            /* We saw *some* traffic (poll fired), but none matched our reply. */
            printf("timeout (unmatched traffic) (icmp_seq=%d)\n", seq);
        }

        seq++;
        if (!flood) sleep(1);
    }
}

int main(int argc, char *argv[])
{
    int sockfd;
    struct sockaddr_in dest;
    struct ping_stats stats;

    int count = 0;   /* -c : number of packets (0 = infinite) */
    int flood = 0;   /* -f : flood mode */
    char *addr = NULL;

    int opt;

    while ((opt = getopt(argc, argv, "a:c:f")) != -1) {
        switch (opt) {
        case 'a':
            addr = optarg;
            break;
        case 'c':
            count = atoi(optarg);
            break;
        case 'f':
            flood = 1;
            break;
        default:
            fprintf(stderr, "Usage: %s -a <IPv4> [-c count] [-f]\n", argv[0]);
            return 1;
        }
    }

    if (!addr) {
        fprintf(stderr, "Error: destination address required (-a)\n");
        return 1;
    }

    sockfd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (sockfd < 0) {
        perror("socket");
        return 1;
    }

    /* Make it non-blocking so recvfrom can never hang forever */
    int flags = fcntl(sockfd, F_GETFL, 0);
    if (flags < 0) {
        perror("fcntl(F_GETFL)");
        close(sockfd);
        return 1;
    }
    if (fcntl(sockfd, F_SETFL, flags | O_NONBLOCK) < 0) {
        perror("fcntl(F_SETFL)");
        close(sockfd);
        return 1;
    }

    memset(&dest, 0, sizeof(dest));
    dest.sin_family = AF_INET;

    if (inet_pton(AF_INET, addr, &dest.sin_addr) != 1) {
        fprintf(stderr, "Invalid IPv4 address: %s\n", addr);
        close(sockfd);
        return 1;
    }

    memset(&stats, 0, sizeof(stats));
    stats.rtt_min = -1;
    clock_gettime(CLOCK_MONOTONIC, &stats.start_time);

    ping_loop(sockfd, &dest, count, flood, &stats);

    struct timespec end;
    clock_gettime(CLOCK_MONOTONIC, &end);

    double runtime =
        (end.tv_sec - stats.start_time.tv_sec) +
        (end.tv_nsec - stats.start_time.tv_nsec) / 1e9;

    printf("\n--- ping statistics ---\n");
    printf("%d packets transmitted, %d received, %.1f%% packet loss\n",
           stats.sent, stats.received,
           stats.sent ? 100.0 * (stats.sent - stats.received) / stats.sent : 0.0);


    if (stats.received > 0) {
        double avg= stats.rtt_sum/ stats.received;
        double mdev = sqrt((stats.rtt_sq_sum/stats.received)-(avg*avg));
        printf("rtt min/avg/max/mdev = %.3f/%.3f/%.3f/%.3f ms\n",
               stats.rtt_min,
               avg,
               stats.rtt_max,
               mdev);
    }

    printf("runtime: %.3f seconds\n", runtime);

    close(sockfd);
    return 0;
}
