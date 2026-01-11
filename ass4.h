#ifndef ASS4_H
#define ASS4_H

/* System headers needed for exposed types */
#include <netinet/ip_icmp.h>   // struct icmphdr
#include <netinet/ip.h>        // struct iphdr
#include <netdb.h>             // struct protoent, struct hostent
#include <netinet/in.h>        // struct sockaddr_in

/* Constants */
#define PACKETSIZE 64

/* ICMP packet structure (ICMP header + payload) */
struct packet
{
    struct icmphdr hdr;
    char msg[PACKETSIZE - sizeof(struct icmphdr)];
};

/* Global variables (defined in ass4.c) */
extern int pid;
extern int loops;
extern struct protoent *proto;

/* Function prototypes */
unsigned short checksum(void *b, int len);
void display(void *buf, int bytes);
void listener(void);
void ping(struct sockaddr_in *addr);

#endif /* ASS4_H */
