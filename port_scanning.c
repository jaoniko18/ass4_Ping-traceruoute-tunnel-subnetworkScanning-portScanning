#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define MAX_PORT 65535
#define TIMEOUT_MS 200      // per-port wait
#define SLICE_MS 50         // drain in smaller slices
#define TCP_HDR_LEN 20      // no options, doff=5

static void set_nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return;
    (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

static uint16_t checksum16(const void *data, size_t len) {
    const uint16_t *p = (const uint16_t *)data;
    uint32_t sum = 0;

    while (len >= 2) {
        sum += *p++;
        len -= 2;
    }
    if (len == 1) sum += *(const uint8_t *)p;

    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    return (uint16_t)(~sum);
}

struct pseudo_header {
    uint32_t src;
    uint32_t dst;
    uint8_t zero;
    uint8_t proto;
    uint16_t len;
};

static uint16_t tcp_checksum(const struct iphdr *ip, const struct tcphdr *tcp) {
    struct pseudo_header ph;
    ph.src = ip->saddr;
    ph.dst = ip->daddr;
    ph.zero = 0;
    ph.proto = IPPROTO_TCP;
    ph.len = htons(TCP_HDR_LEN);

    uint8_t buf[sizeof(ph) + TCP_HDR_LEN];
    memcpy(buf, &ph, sizeof(ph));
    memcpy(buf + sizeof(ph), tcp, TCP_HDR_LEN);

    return checksum16(buf, sizeof(buf));
}

static int resolve_ipv4(const char *host, struct in_addr *out) {
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;

    struct addrinfo *res = NULL;
    int rc = getaddrinfo(host, NULL, &hints, &res);
    if (rc != 0 || !res) return -1;

    *out = ((struct sockaddr_in *)res->ai_addr)->sin_addr;
    freeaddrinfo(res);
    return 0;
}

static int get_local_ip_to_target(struct in_addr target, struct in_addr *local_out) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return -1;

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_addr = target;
    dst.sin_port = htons(53);

    if (connect(s, (struct sockaddr *)&dst, sizeof(dst)) < 0) {
        close(s);
        return -1;
    }

    struct sockaddr_in local;
    socklen_t len = sizeof(local);
    if (getsockname(s, (struct sockaddr *)&local, &len) < 0) {
        close(s);
        return -1;
    }

    *local_out = local.sin_addr;
    close(s);
    return 0;
}

static uint32_t rand_u32(void) {
    return ((uint32_t)rand() << 16) ^ (uint32_t)rand();
}

/* ---------------- TCP half-open scan ---------------- */

static int tcp_send_syn(int send_sock,
                        struct in_addr src_ip,
                        struct in_addr dst_ip,
                        uint16_t sport,
                        uint16_t dport,
                        uint32_t seq) {
    uint8_t packet[sizeof(struct iphdr) + TCP_HDR_LEN];
    memset(packet, 0, sizeof(packet));

    struct iphdr *ip = (struct iphdr *)packet;
    struct tcphdr *tcp = (struct tcphdr *)(packet + sizeof(struct iphdr));

    ip->ihl = 5;
    ip->version = 4;
    ip->tos = 0;
    ip->tot_len = htons(sizeof(packet));
    ip->id = htons((uint16_t)(rand_u32() & 0xFFFF));
    ip->frag_off = 0;
    ip->ttl = 64;
    ip->protocol = IPPROTO_TCP;
    ip->saddr = src_ip.s_addr;
    ip->daddr = dst_ip.s_addr;
    ip->check = 0;
    ip->check = checksum16(ip, sizeof(struct iphdr));

    tcp->source = htons(sport);
    tcp->dest = htons(dport);
    tcp->seq = htonl(seq);
    tcp->ack_seq = 0;
    tcp->doff = 5;      // 5 * 4 = 20 bytes
    tcp->syn = 1;
    tcp->window = htons(64240);
    tcp->check = 0;
    tcp->urg_ptr = 0;

    tcp->check = tcp_checksum(ip, tcp);

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_addr = dst_ip;
    dst.sin_port = htons(dport);

    ssize_t n = sendto(send_sock, packet, sizeof(packet), 0,
                       (struct sockaddr *)&dst, sizeof(dst));
    return (n == (ssize_t)sizeof(packet)) ? 0 : -1;
}

// Drain all queued TCP packets after poll indicates readability.
// Return 1 if SYN-ACK (open) observed for our tuple, otherwise 0.
static int tcp_drain_for_reply(int recv_sock,
                               struct in_addr local_ip,
                               struct in_addr target_ip,
                               uint16_t sport,
                               uint16_t dport,
                               uint32_t *server_seq_out) {
    for (;;) {
        uint8_t buf[4096];
        ssize_t n = recv(recv_sock, buf, sizeof(buf), 0);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            break;
        }
        if (n == 0) break;

        struct iphdr *ip = (struct iphdr *)buf;
        if (ip->version != 4 || ip->protocol != IPPROTO_TCP) continue;
        if (ip->saddr != target_ip.s_addr || ip->daddr != local_ip.s_addr) continue;

        size_t ip_hlen = (size_t)ip->ihl * 4;
        if (n < (ssize_t)(ip_hlen + sizeof(struct tcphdr))) continue;

        struct tcphdr *tcp = (struct tcphdr *)(buf + ip_hlen);
        if (tcp->source != htons(dport) || tcp->dest != htons(sport)) continue;

        if (tcp->syn && tcp->ack) {
            if (server_seq_out) *server_seq_out = ntohl(tcp->seq);
            return 1; // open
        }
        if (tcp->rst) {
            return 0; // closed
        }
    }
    return -1; // no matching packet in queue
}


static int tcp_wait_open(int recv_sock,
                         struct in_addr local_ip,
                         struct in_addr target_ip,
                         uint16_t sport,
                         uint16_t dport,
                         int timeout_ms,
                         uint32_t *server_seq_out) {
    struct pollfd pfd = {.fd = recv_sock, .events = POLLIN};

    int remaining = timeout_ms;
    while (remaining > 0) {
        int slice = (remaining > SLICE_MS) ? SLICE_MS : remaining;
        remaining -= slice;

        int prc = poll(&pfd, 1, slice);
        if (prc > 0 && (pfd.revents & POLLIN)) {
            int r = tcp_drain_for_reply(recv_sock, local_ip, target_ip, sport, dport, server_seq_out);
            if (r == 1) return 1;   // open
            if (r == 0) return 0;   // closed
        }
    }
    return 0; // timeout => treat as not open
}


static void tcp_send_rst(int send_sock,
                         struct in_addr src_ip,
                         struct in_addr dst_ip,
                         uint16_t sport,
                         uint16_t dport,
                         uint32_t seq,
                         uint32_t ack_seq) {
    uint8_t packet[sizeof(struct iphdr) + TCP_HDR_LEN];
    memset(packet, 0, sizeof(packet));

    struct iphdr *ip = (struct iphdr *)packet;
    struct tcphdr *tcp = (struct tcphdr *)(packet + sizeof(struct iphdr));

    ip->ihl = 5;
    ip->version = 4;
    ip->tos = 0;
    ip->tot_len = htons(sizeof(packet));
    ip->id = htons((uint16_t)(rand_u32() & 0xFFFF));
    ip->frag_off = 0;
    ip->ttl = 64;
    ip->protocol = IPPROTO_TCP;
    ip->saddr = src_ip.s_addr;
    ip->daddr = dst_ip.s_addr;
    ip->check = 0;
    ip->check = checksum16(ip, sizeof(struct iphdr));

    tcp->source  = htons(sport);
    tcp->dest    = htons(dport);
    tcp->seq     = htonl(seq);
    tcp->ack_seq = htonl(ack_seq);
    tcp->doff    = 5;
    tcp->rst     = 1;
    tcp->ack     = 1;
    tcp->window  = htons(0);
    tcp->check   = 0;

    tcp->check = tcp_checksum(ip, tcp);

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_addr = dst_ip;
    dst.sin_port = htons(dport);

    (void)sendto(send_sock, packet, sizeof(packet), 0,
                 (struct sockaddr *)&dst, sizeof(dst));
}



static void tcp_scan(struct in_addr target_ip, struct in_addr local_ip) {
    int send_sock = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
    if (send_sock < 0) {
        perror("socket TCP send (raw)");
        exit(1);
    }
    int one = 1;
    if (setsockopt(send_sock, IPPROTO_IP, IP_HDRINCL, &one, sizeof(one)) < 0) {
        perror("setsockopt IP_HDRINCL");
        exit(1);
    }

    int recv_sock = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
    if (recv_sock < 0) {
        perror("socket TCP recv (raw)");
        exit(1);
    }
    set_nonblocking(recv_sock);

    for (int port = 1; port <= MAX_PORT; port++) {

         if (port % 1000 == 0) {
        fprintf(stderr, "[TCP] scanned up to port %d\n", port);
        fflush(stderr);
    }
        uint16_t dport = (uint16_t)port;
        uint16_t sport = (uint16_t)(40000 + (port % 20000));
        uint32_t seq = rand_u32();
        uint32_t server_seq = 0;

        if (tcp_send_syn(send_sock, local_ip, target_ip, sport, dport, seq) < 0) {
            continue;
        }

        if (tcp_wait_open(recv_sock, local_ip, target_ip, sport, dport, TIMEOUT_MS, &server_seq)) {

            // Send RST to properly close the half-open connection
            tcp_send_rst(send_sock,
                 local_ip, target_ip,
                 sport, dport,
                 seq + 1,          // our next seq
                 server_seq + 1);  // acknowledge server SYN
            printf("%d\n", port);
            fflush(stdout);
        }
    }

    close(recv_sock);
    close(send_sock);
}

/* ---------------- UDP scan ---------------- */

// Drain ICMP and look for "port unreachable" that matches our UDP probe.
static int icmp_drain_port_unreach(int icmp_sock,
                                  struct in_addr local_ip,
                                  struct in_addr target_ip,
                                  uint16_t sport,
                                  uint16_t dport) {
    for (;;) {
        uint8_t buf[4096];
        ssize_t n = recv(icmp_sock, buf, sizeof(buf), 0);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            break;
        }
        if (n == 0) break;

        struct iphdr *ip = (struct iphdr *)buf;
        if (ip->version != 4 || ip->protocol != IPPROTO_ICMP) continue;

        size_t ip_hlen = (size_t)ip->ihl * 4;
        if (n < (ssize_t)(ip_hlen + sizeof(struct icmphdr))) continue;

        struct icmphdr *ic = (struct icmphdr *)(buf + ip_hlen);
        if (ic->type != ICMP_DEST_UNREACH || ic->code != ICMP_PORT_UNREACH) continue;

        uint8_t *inner = (uint8_t *)(ic + 1);
        size_t inner_len = (size_t)n - ip_hlen - sizeof(struct icmphdr);
        if (inner_len < sizeof(struct iphdr)) continue;

        struct iphdr *inner_ip = (struct iphdr *)inner;
        if (inner_ip->version != 4 || inner_ip->protocol != IPPROTO_UDP) continue;

        size_t inner_ip_hlen = (size_t)inner_ip->ihl * 4;
        if (inner_len < inner_ip_hlen + sizeof(struct udphdr)) continue;

        struct udphdr *inner_udp = (struct udphdr *)(inner + inner_ip_hlen);

        if (inner_ip->saddr == local_ip.s_addr &&
            inner_ip->daddr == target_ip.s_addr &&
            inner_udp->source == htons(sport) &&
            inner_udp->dest == htons(dport)) {
            return 1; // we got "port unreachable" => closed
        }
    }
    return 0;
}

// Drain raw UDP and detect a UDP response matching our probe (=> open).
static int udp_drain_response(int udp_raw_recv_sock,
                              struct in_addr local_ip,
                              struct in_addr target_ip,
                              uint16_t sport,
                              uint16_t dport) {
    for (;;) {
        uint8_t buf[4096];
        ssize_t n = recv(udp_raw_recv_sock, buf, sizeof(buf), 0);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            break;
        }
        if (n == 0) break;

        struct iphdr *ip = (struct iphdr *)buf;
        if (ip->version != 4 || ip->protocol != IPPROTO_UDP) continue;
        if (ip->saddr != target_ip.s_addr || ip->daddr != local_ip.s_addr) continue;

        size_t ip_hlen = (size_t)ip->ihl * 4;
        if (n < (ssize_t)(ip_hlen + sizeof(struct udphdr))) continue;

        struct udphdr *udp = (struct udphdr *)(buf + ip_hlen);
        if (udp->source == htons(dport) && udp->dest == htons(sport)) {
            return 1; // open
        }
    }
    return 0;
}

// Return 1 if open, 0 if closed/filtered.
static int udp_wait_open_or_closed(int icmp_sock,
                                   int udp_raw_recv_sock,
                                   struct in_addr local_ip,
                                   struct in_addr target_ip,
                                   uint16_t sport,
                                   uint16_t dport,
                                   int timeout_ms) {
    struct pollfd pfds[2];
    pfds[0].fd = icmp_sock;
    pfds[0].events = POLLIN;
    pfds[1].fd = udp_raw_recv_sock;
    pfds[1].events = POLLIN;

    int remaining = timeout_ms;
    while (remaining > 0) {
        int slice = (remaining > SLICE_MS) ? SLICE_MS : remaining;
        remaining -= slice;

        int prc = poll(pfds, 2, slice);
        if (prc <= 0) continue;

        // UDP response first => open
        if (pfds[1].revents & POLLIN) {
            if (udp_drain_response(udp_raw_recv_sock, local_ip, target_ip, sport, dport)) {
                return 1;
            }
        }

        // ICMP port unreachable => closed
        if (pfds[0].revents & POLLIN) {
            if (icmp_drain_port_unreach(icmp_sock, local_ip, target_ip, sport, dport)) {
                return 0;
            }
        }
    }

    // timeout => treat as closed/filtered (assignment says consider closed)
    return 0;
}

static void udp_scan(struct in_addr target_ip, struct in_addr local_ip) {
    int icmp_sock = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (icmp_sock < 0) {
        perror("socket ICMP recv (raw)");
        exit(1);
    }
    set_nonblocking(icmp_sock);

    int udp_raw_recv_sock = socket(AF_INET, SOCK_RAW, IPPROTO_UDP);
    if (udp_raw_recv_sock < 0) {
        perror("socket UDP recv (raw)");
        exit(1);
    }
    set_nonblocking(udp_raw_recv_sock);

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_addr = target_ip;

    for (int port = 1; port <= MAX_PORT; port++) {

        if (port % 1000 == 0) {
            fprintf(stderr, "[UDP] scanned up to port %d\n", port);
            fflush(stderr);
        }

        uint16_t dport = (uint16_t)port;
        uint16_t sport = (uint16_t)(45000 + (port % 10000));

        // Create a fresh UDP socket for THIS port
        int udp_send_sock = socket(AF_INET, SOCK_DGRAM, 0);
        if (udp_send_sock < 0) {
            // If we can't create it, skip this port
            continue;
        }

        // Bind it to (local_ip, sport) exactly once
        struct sockaddr_in bind_addr;
        memset(&bind_addr, 0, sizeof(bind_addr));
        bind_addr.sin_family = AF_INET;
        bind_addr.sin_addr = local_ip;
        bind_addr.sin_port = htons(sport);

        if (bind(udp_send_sock, (struct sockaddr *)&bind_addr, sizeof(bind_addr)) < 0) {
            close(udp_send_sock);
            continue;
        }

        dst.sin_port = htons(dport);

        // Send empty UDP datagram (0-length)
        if (sendto(udp_send_sock, "", 0, 0, (struct sockaddr *)&dst, sizeof(dst)) < 0) {
            close(udp_send_sock);
            continue;
        }

        int open = udp_wait_open_or_closed(
            icmp_sock, udp_raw_recv_sock,
            local_ip, target_ip, sport, dport, TIMEOUT_MS
        );

        if (open) {
            printf("%d\n", port);
            fflush(stdout);
        }

        close(udp_send_sock);
    }

    close(udp_raw_recv_sock);
    close(icmp_sock);
}


/* ---------------- CLI ---------------- */

static void usage(const char *prog) {
    fprintf(stderr, "Usage: sudo %s -a <host> -t <TCP|UDP>\n", prog);
}

int main(int argc, char **argv) {
    const char *host = NULL;
    const char *type = NULL;

    int opt;
    while ((opt = getopt(argc, argv, "a:t:")) != -1) {
        switch (opt) {
        case 'a': host = optarg; break;
        case 't': type = optarg; break;
        default:
            usage(argv[0]);
            return 1;
        }
    }

    if (!host || !type) {
        usage(argv[0]);
        return 1;
    }

    struct in_addr target_ip;
    if (resolve_ipv4(host, &target_ip) < 0) {
        fprintf(stderr, "Failed to resolve host: %s\n", host);
        return 1;
    }

    struct in_addr local_ip;
    if (get_local_ip_to_target(target_ip, &local_ip) < 0) {
        fprintf(stderr, "Failed to determine local IP\n");
        return 1;
    }

    srand((unsigned)time(NULL) ^ (unsigned)getpid());

    if (strcasecmp(type, "TCP") == 0) {
        tcp_scan(target_ip, local_ip);
    } else if (strcasecmp(type, "UDP") == 0) {
        udp_scan(target_ip, local_ip);
    } else {
        fprintf(stderr, "Invalid type: %s (expected TCP or UDP)\n", type);
        return 1;
    }

    return 0;
}
