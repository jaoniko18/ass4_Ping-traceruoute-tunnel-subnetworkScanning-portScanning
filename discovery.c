#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <poll.h>
#include <errno.h>
#include <time.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <arpa/inet.h>

#define RESPONSE_WAIT_TIME 350 // Slightly increased for stability
#define ICMP_PAYLOAD_SIZE 64

// Using a more explicit structure for the raw ICMP frame
typedef struct {
    struct icmphdr header;
    char data[ICMP_PAYLOAD_SIZE - sizeof(struct icmphdr)];
} icmp_packet_t;

// Standard 16-bit Internet Checksum
static unsigned short internet_checksum(void *vdata, int length) {
    char *data = vdata;
    unsigned int acc = 0;
    for (int i = 0; i + 1 < length; i += 2) {
        unsigned short word;
        memcpy(&word, data + i, 2);
        acc += word;
    }
    if (length & 1) {
        unsigned char word = data[length - 1];
        acc += word;
    }
    acc = (acc >> 16) + (acc & 0xffff);
    acc += (acc >> 16);
    return ~acc;
}

// Helper to prepare the ICMP request
static void prepare_echo_request(icmp_packet_t *pkt, int seq, int ident) {
    memset(pkt, 0, sizeof(*pkt));
    pkt->header.type = ICMP_ECHO;
    pkt->header.code = 0;
    pkt->header.un.echo.id = htons(ident);
    pkt->header.un.echo.sequence = htons(seq);
    
    // Optional: Add a small timestamp or dummy string to the data section
    strncpy(pkt->data, "scan-probe", sizeof(pkt->data));
    
    pkt->header.checksum = internet_checksum(pkt, sizeof(*pkt));
}

// Probes a specific address to see if it responds to ICMP
static int probe_target(int fd, struct sockaddr_in *target, int session_id) {
    icmp_packet_t req;
    char recv_buffer[512]; // Smaller buffer is sufficient for ICMP

    prepare_echo_request(&req, 1, session_id);

    if (sendto(fd, &req, sizeof(req), 0, (struct sockaddr *)target, sizeof(*target)) <= 0) {
        return 0;
    }

    // Monitoring the socket for incoming data
    struct pollfd monitor = { .fd = fd, .events = POLLIN };
    int poll_res = poll(&monitor, 1, RESPONSE_WAIT_TIME);

    //receining icmp data along with the sender's address
    if (poll_res > 0 && (monitor.revents & POLLIN)) {
        struct sockaddr_in from;
        socklen_t from_len = sizeof(from);
        ssize_t n = recvfrom(fd, recv_buffer, sizeof(recv_buffer), 0, (struct sockaddr *)&from, &from_len);

        if (n > 0) {
            struct iphdr *ip = (struct iphdr *)recv_buffer;
            int header_len = ip->ihl * 4;
            struct icmphdr *icmp = (struct icmphdr *)(recv_buffer + header_len);

            // Verify the response is an ECHO REPLY and matches our session ID
            if (icmp->type == ICMP_ECHOREPLY && ntohs(icmp->un.echo.id) == session_id) {
                return 1;
            }
        }
    }
    return 0;
}

int main(int argc, char *argv[]) {
    char *ip_input = NULL;
    int prefix_len = -1;
    int c;
    //getting flag from a terminal
    while ((c = getopt(argc, argv, "a:c:")) != -1) {
        switch (c) {
            case 'a': ip_input = optarg; break;
            case 'c': prefix_len = atoi(optarg); break;
            default: break;
        }
    }

    //error-handling
    if (!ip_input || prefix_len < 0 || prefix_len > 32) {
        fprintf(stderr, "Requirement: sudo %s -a <network_ip> -c <cidr_mask>\n", argv[0]);
        return EXIT_FAILURE;
    }
    //opening raw_socket
    int raw_sock = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (raw_sock < 0) {
        perror("Error creating raw socket (sudo required)");
        return EXIT_FAILURE;
    }

    struct in_addr base_addr;
    inet_pton(AF_INET, ip_input, &base_addr);

    // Calculate range using bitwise operations
    uint32_t host_order_ip = ntohl(base_addr.s_addr);
    uint32_t subnet_mask = (prefix_len == 0) ? 0 : (~0U << (32 - prefix_len));
    uint32_t start_ip = host_order_ip & subnet_mask;
    uint32_t end_ip = start_ip | ~subnet_mask;

    printf("--- Starting subnet scan: %s/%d ---\n", ip_input, prefix_len);

    int unique_id = getpid() & 0xFFFF;
    struct sockaddr_in dest_node = {
        .sin_family = AF_INET
    };

        int active_count = 0;
        //iterate over all usable IPs, send echo, print address reply and count how many host are alive 
        for (uint32_t current = start_ip + 1; current < end_ip; current++) {
            dest_node.sin_addr.s_addr = htonl(current);

            if (probe_target(raw_sock, &dest_node, unique_id)) {
                char printable_ip[INET_ADDRSTRLEN];
                inet_ntop(AF_INET, &dest_node.sin_addr, printable_ip, sizeof(printable_ip));
                printf("[+] Host detected: %s\n", printable_ip);
                active_count++;
            }
        }

    printf("--- Scan complete. Total active hosts: %d ---\n", active_count);

    close(raw_sock);
    return EXIT_SUCCESS;
}