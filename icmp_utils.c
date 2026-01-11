#define _POSIX_C_SOURCE 200809L

#include "icmp_utils.h"

#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <time.h>      // <-- REQUIRED for clock_gettime + timespec
#include <stdint.h>    // <-- for uint16_t

unsigned short int calculate_checksum(void *data, unsigned int bytes)
{
    unsigned short *ptr = (unsigned short*)data;
    unsigned int sum = 0;

    while (bytes > 1) {
        sum += *ptr++;
        bytes -= 2;
    }
    if (bytes)
        sum += *(unsigned char*)ptr;

    while (sum >> 16)
        sum = (sum & 0xFFFFu) + (sum >> 16);

    return (unsigned short)(~sum);
}

void build_icmp_echo(struct packet *pkt, int seq, int pid)
{
    // ICMP Echo ID is 16-bit; PID can exceed 65535
    uint16_t id16 = (uint16_t)pid;

    memset(pkt, 0, sizeof(*pkt));

    pkt->hdr.type = ICMP_ECHO;
    pkt->hdr.code = 0;
    pkt->hdr.un.echo.id = htons(id16);
    pkt->hdr.un.echo.sequence = htons((uint16_t)seq);

    // Put send timestamp at the start of payload
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);

    // Ensure payload can hold it (depends on your PACKETSIZE/msg size)
    if (sizeof(ts) <= sizeof(pkt->msg)) {
        memcpy(pkt->msg, &ts, sizeof(ts));
    }

    pkt->hdr.checksum = 0;
    pkt->hdr.checksum = calculate_checksum(pkt, sizeof(*pkt));
}
