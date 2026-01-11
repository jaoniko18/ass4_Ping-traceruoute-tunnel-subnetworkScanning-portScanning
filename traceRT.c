#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <poll.h>
#include <time.h>

#include <sys/socket.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>

#define MAX_HOPS 30 //stop after 30 routers
#define TTL_MAX 64 // safety limit for TTL
#define PROBES_PER_HOP 3 // 3 test packets
#define TIMEOUT_MS 1000

/* -------------------- checksum -------------------- */
// took from appendix
static uint16_t csum16(const void *data, size_t len) {
    uint32_t sum = 0;
    const uint16_t *p = (const uint16_t*)data;

    while (len >= 2) {
        sum += *p++;
        len -= 2;
    }
    if (len == 1) {
        sum += *(const uint8_t*)p;
    }

    while (sum >> 16)
        sum = (sum & 0xFFFFu) + (sum >> 16);

    return (uint16_t)(~sum);
}

/* -------------------- time helpers -------------------- */
static long long now_ms_monotonic(void) { //returns the current time in ms
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000LL + ts.tv_nsec / 1000000LL;
}

static double diff_ms(long long t_recv_ms, long long t_send_ms) { //round time trip(rtt) from sender to dest and back = receive_time - send_time

    return (double)(t_recv_ms - t_send_ms);
} 

/* -------------------- get local IP used to reach dest --------------------
   We need a source IP for our custom IP header. This finds the outbound
   interface address by doing a UDP "connect" (no packets are sent). */
static int get_local_ip_for_dest(const struct in_addr *dest_ip, struct in_addr *out_src_ip) {
    int s = socket(AF_INET, SOCK_DGRAM, 0); // UDP - sock_dgram, ipv4 - af_inet
    if (s < 0) return -1;

    // allocating ipv4 socket address structure and initialiing everything to 0
    struct sockaddr_in tmp = {0};
    tmp.sin_family = AF_INET; //ipv4
    tmp.sin_port = htons(33434); // setting a port; htons - make this number readable by the netwwork
    tmp.sin_addr = *dest_ip;

    //connecting the socket 
    if (connect(s, (struct sockaddr*)&tmp, sizeof(tmp)) < 0) {
        close(s);
        return -1;
    }

    // which local ip did i choose for this dest
    struct sockaddr_in name = {0};
    socklen_t namelen = sizeof(name);
    if (getsockname(s, (struct sockaddr*)&name, &namelen) < 0) {
        close(s);
        return -1;
    }

    *out_src_ip = name.sin_addr;
    close(s);
    return 0;
}

/* -------------------- build IP+ICMP packet -------------------- */
//initializing probe 
static size_t build_probe_packet(
    uint8_t *out,
    size_t out_cap,
    struct in_addr src_ip,
    struct in_addr dst_ip,
    int ttl,
    uint16_t id,
    uint16_t seq
) {
    const size_t ip_len   = sizeof(struct iphdr);
    const size_t icmp_len = sizeof(struct icmphdr);
    const size_t payload_len = sizeof(uint64_t); // small payload (timestamp ms)
    const size_t total = ip_len + icmp_len + payload_len;


    // checking whether out_cap(buffer) is not too small
    if (out_cap < total) return 0;
    memset(out, 0, total);

    struct iphdr *ip = (struct iphdr*)out;
    struct icmphdr *icmp = (struct icmphdr*)(out + ip_len);
    uint8_t *payload = out + ip_len + icmp_len;

    // IP header (built from scratch)
    ip->version = 4;
    ip->ihl = 5; //internal header length
    ip->tos = 0;
    ip->tot_len = htons((uint16_t)total);
    ip->id = htons((uint16_t)(id ^ seq));   // any varying value is fine
    ip->frag_off = htons(0);
    ip->ttl = (uint8_t)ttl;
    ip->protocol = IPPROTO_ICMP;
    ip->saddr = src_ip.s_addr;
    ip->daddr = dst_ip.s_addr;
    ip->check = 0;
    ip->check = csum16(ip, ip_len);

    // ICMP Echo Request
    icmp->type = ICMP_ECHO;
    icmp->code = 0;
    icmp->un.echo.id = htons(id);
    icmp->un.echo.sequence = htons(seq);

    // payload: send time in ms (monotonic)
    uint64_t tsend = (uint64_t)now_ms_monotonic();
    memcpy(payload, &tsend, sizeof(tsend));

    icmp->checksum = 0;
    icmp->checksum = csum16(icmp, icmp_len + payload_len);

    return total;
}

/* -------------------- match incoming ICMP to our probe --------------------
   Returns:
     1 -> matched Time Exceeded for our probe
     2 -> matched Echo Reply for our probe
     0 -> not ours / ignore
*/
static int match_reply(
    const uint8_t *buf,
    size_t bytes,
    uint16_t id,
    uint16_t seq
) {
    // shorter that an ip header? not good
    if (bytes < sizeof(struct iphdr)) return 0;
    const struct iphdr *ip = (const struct iphdr*)buf;
    const int ip_hl = ip->ihl * 4; // computing ip header length. 1 word = 4 bytes
    if (ip_hl < 20) return 0; // ipv4 cannot be shorter than 20 bytes
    if (bytes < (size_t)ip_hl + sizeof(struct icmphdr)) return 0; //ensuring icmp header exists

    const struct icmphdr *icmp = (const struct icmphdr *)(buf + ip_hl); // moving pointer past IP header to where ICMP starts

    // Destination reached: Echo Reply
    if (icmp->type == ICMP_ECHOREPLY) {
        if (icmp->un.echo.id == htons(id) &&
            icmp->un.echo.sequence == htons(seq)) {
            return 2;
        }
        return 0;
    }

    // Intermediate hop: Time Exceeded (contains our original IP+8 bytes)
    if (icmp->type == ICMP_TIME_EXCEEDED) { //router killed my packet cause ttl expired
        // layout: outer IP | outer ICMP | inner IP | inner ICMP | ...
        size_t off = (size_t)ip_hl + sizeof(struct icmphdr); //skip outer headres
        if (bytes < off + sizeof(struct iphdr)) return 0; //ensure inner IP header exists

        const struct iphdr *inner_ip = (const struct iphdr*)(buf + off); 
        int inner_hl = inner_ip->ihl * 4; //computing inner IP header length
        if (inner_hl < 20) return 0;
        if (bytes < off + (size_t)inner_hl + sizeof(struct icmphdr)) return 0; 

        const struct icmphdr *inner_icmp =
            (const struct icmphdr*)((const uint8_t*)inner_ip + inner_hl); //locating inner ICMP header

        if (inner_icmp->type != ICMP_ECHO) return 0;

        if (inner_icmp->un.echo.id == htons(id) && //matching id and seq
            inner_icmp->un.echo.sequence == htons(seq)) { 
            return 1;
        }
        return 0;
    }

    return 0;
}

/* -------------------- main -------------------- */
int main(int argc, char *argv[]) {
    // Assignment usage: sudo ./traceroute -a <destination>
    int opt;
    const char *dest_str = NULL;
    //getting the args from terminal
    while ((opt = getopt(argc, argv, "a:")) != -1) {
        switch (opt) {
            case 'a': dest_str = optarg; break;
            default:
                fprintf(stderr, "Usage: sudo %s -a <destination>\n", argv[0]);
                return 1;
        }
    }
     //if we have troubles with getting the dst
    if (!dest_str) {
        fprintf(stderr, "Usage: sudo %s -a <destination>\n", argv[0]);
        return 1;
    }

    struct in_addr dst_ip;
    if (inet_pton(AF_INET, dest_str, &dst_ip) != 1) { //converting text IP -> binary IP
        fprintf(stderr, "Invalid IPv4 address: %s\n", dest_str);
        return 1;
    }
     //determine source ip
    struct in_addr src_ip;
    if (get_local_ip_for_dest(&dst_ip, &src_ip) < 0) {
        perror("get_local_ip_for_dest");
        return 1;
    }

    // Send socket: we build IP header => use IPPROTO_RAW + IP_HDRINCL
    int sendfd = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    if (sendfd < 0) {
        perror("socket(sendfd)");
        return 1;
    }
    int on = 1;
    if (setsockopt(sendfd, IPPROTO_IP, IP_HDRINCL, &on, sizeof(on)) < 0) {
        perror("setsockopt(IP_HDRINCL)");
        close(sendfd);
        return 1;
    }

    // Receive socket: listen for ICMP replies
    int recvfd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (recvfd < 0) {
        perror("socket(recvfd)");
        close(sendfd);
        return 1;
    }

    printf("traceroute to %s, %d hops max\n", dest_str, MAX_HOPS);

    uint16_t id = (uint16_t)getpid();  // 16-bit as required by ICMP

    struct sockaddr_in dst_sa = {0};
    dst_sa.sin_family = AF_INET;
    dst_sa.sin_addr = dst_ip;

    uint16_t seq = 1;

    int hop_limit = MAX_HOPS;
    if (hop_limit > TTL_MAX) hop_limit = TTL_MAX;
    // main logic of traceroute 
    for (int ttl = 1; ttl <= hop_limit; ttl++) {
        double rtts[PROBES_PER_HOP] = {-1, -1, -1};
        char hop_ip_str[INET_ADDRSTRLEN] = {0};
        int got_any = 0;
        int reached_dest = 0;

        //building 3 ICMP ECHO packets with different seq number
        for (int probe = 0; probe < PROBES_PER_HOP; probe++, seq++) {
            uint8_t pkt[1500]; //1500 bytes 
            size_t pkt_len = build_probe_packet(pkt, sizeof(pkt), src_ip, dst_ip, ttl, id, seq);
            if (pkt_len == 0) {
                fprintf(stderr, "Packet build failed\n");
                continue;
            }

            long long t_send = now_ms_monotonic();

            //sending em
            ssize_t sent = sendto(sendfd, pkt, pkt_len, 0,
                                  (struct sockaddr*)&dst_sa, sizeof(dst_sa));
            if (sent < 0) {
                perror("sendto");
                continue;
            }

            // Wait up to 1 second for a matching reply
            long long deadline = t_send + TIMEOUT_MS;

            while (1) {
                //its all about timing 
                long long now = now_ms_monotonic();
                int remaining = (int)(deadline - now);
                if (remaining <= 0) break;

                //preparing poll structure. poll is used istead of recvfd cause its better this way
                struct pollfd pfd = { .fd = recvfd, .events = POLLIN };
                int pr = poll(&pfd, 1, remaining);
                if (pr == 0) break; //no data arrived within remaining ms 
                if (pr < 0) {
                    if (errno == EINTR) continue;
                    perror("poll");
                    break;
                }
                //receiving ICMP packets
                uint8_t buf[2048];
                struct sockaddr_in src_sa = {0};
                socklen_t sl = sizeof(src_sa);

                ssize_t n = recvfrom(recvfd, buf, sizeof(buf), 0,
                                     (struct sockaddr*)&src_sa, &sl);
                if (n < 0) {
                    if (errno == EINTR) continue;
                    perror("recvfrom");
                    break;
                }
                //checking whether they are matching
                int m = match_reply(buf, (size_t)n, id, seq);
                if (m == 0) {
                    // not our packet, keep waiting within this probe's timeout
                    continue;
                }

                // matched
                long long t_recv = now_ms_monotonic();
                rtts[probe] = diff_ms(t_recv, t_send);
            
                //ensuring one hop IP per TTL
                if (!got_any) {
                    inet_ntop(AF_INET, &src_sa.sin_addr, hop_ip_str, sizeof(hop_ip_str));
                    got_any = 1;
                }

                // requirement: if received source IP == destination IP => end
                if (src_sa.sin_addr.s_addr == dst_ip.s_addr) {
                    reached_dest = 1;
                }

                break; // stop waiting for this probe
            }
        }

        // Print line for this TTL
        printf("%2d  ", ttl);

        if (!got_any) {
            // all three probes failed
            printf("* * *\n");
        } else {
            printf("%s  ", hop_ip_str);
            for (int i = 0; i < PROBES_PER_HOP; i++) {
                if (rtts[i] < 0) {
                    printf("* ");
                } else {
                    printf("%.3fms ", rtts[i]);
                }
            }
            printf("\n");
        }

        if (reached_dest) {
            break;
        }

        if (ttl == MAX_HOPS) {
            // requirement: if not finished after 30 hops -> failure
            printf("destination unreachable\n");
        }
    }

    close(recvfd);
    close(sendfd);
    return 0;
}
