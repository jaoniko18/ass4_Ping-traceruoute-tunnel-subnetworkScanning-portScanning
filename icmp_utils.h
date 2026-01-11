#ifndef ICMP_UTILS_H
#define ICMP_UTILS_H

#include <netinet/ip_icmp.h>
#include <time.h>

#define PACKETSIZE 64

struct packet {
    struct icmphdr hdr;
    char msg[PACKETSIZE - sizeof(struct icmphdr)];
};

unsigned short int calculate_checksum(void *data, unsigned int bytes);
void build_icmp_echo(struct packet *pkt, int seq, int pid);

int parse_icmp_reply(char *buf, int bytes, int pid,
                     int *seq, int *ttl,
                     struct timespec *ts_sent,
                     char *src_ip);

#endif