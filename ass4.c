/*************************************************************************************************/
/*** ass4.c                                                                                    ***/
/*** This is an implementation of the ping program using raw sockets as listed in assignment4, ***/
/*** based off of myNuPing, which was given to us as part of the excersises                    ***/
/*************************************************************************************************/

#include <fcntl.h>        // fcntl, O_NONBLOCK
#include <errno.h>        // errno, EPERM, EACCES
#include <sys/socket.h>   // socket, sendto, recvfrom
#include <netdb.h>        // gethostbyname, getprotobyname, struct hostent, struct protoent
#include <netinet/in.h>   // sockaddr_in, AF_INET
#include <netinet/ip.h>   // struct iphdr
#include <netinet/ip_icmp.h> // struct icmphdr, ICMP_ECHO
#include <arpa/inet.h>    // inet_ntop
#include <stdlib.h>       // atoi, exit
#include <strings.h>      // bzero (legacy; ok if your course uses it)
#include <string.h>       // memcpy, memset
#include <unistd.h>       // getpid, close, sleep, fork
#include <stdio.h>        // printf, perror
#include <sys/wait.h>     // wait
#include <signal.h> // reccomended to include and use in appendix B of the assignment
#include <poll.h>
#include <unistd.h> //included for get opt


#define PACKETSIZE 64

// Only the ICMP part (without the IP wrapper)
struct packet
{
    // defined in <netinet/ip_icmp.h>
    struct icmphdr hdr;
    // fills the rest of the 64 bytes
    char msg[PACKETSIZE - sizeof(struct icmphdr)];
};

// Globals
int pid = -1;
int loops = 25;                 // default for many ping versions
struct protoent *proto = NULL;  // this struct is defined in netdb.h 
//global pointer, later assigned in the main ,used with getprotobyname() to get a numeric protocol value

/*--------------------------------------------------------------------*/
/*--- checksum - standard 1s complement checksum                   ---*/
/*--------------------------------------------------------------------*/
unsigned short checksum(void *b, int len)
{
    unsigned short *buf = (unsigned short *)b;
    unsigned int sum = 0;
    unsigned short result;

    for (sum = 0; len > 1; len -= 2)
        sum += *buf++;

    if (len == 1)
        sum += *(unsigned char *)buf;

    sum = (sum >> 16) + (sum & 0xFFFF);
    sum += (sum >> 16);
    result = (unsigned short)~sum;
    return result;
}

/*--------------------------------------------------------------------*/
/*--- display - present echo info                                  ---*/
/*--------------------------------------------------------------------*/
void display(void *buf, int bytes)
{
    int i;

    // Extract the IP header and the ICMP header from the received packet.
    struct iphdr *ip = (struct iphdr *)buf;

    // Pointer arithmetic must be done on a byte pointer (not void*).
    unsigned char *p = (unsigned char *)buf;
    struct icmphdr *icmp = (struct icmphdr *)(p + ip->ihl * 4);

    printf("----------------\n");
    for (i = 0; i < bytes; i++)
    {
        if (!(i & 15))
            printf("\n%04X:  ", i);
        printf("%02X ", ((unsigned char *)buf)[i]);
    }
    printf("\n");

    char sourceIPAddrReadable[32] = { '\0' };
    inet_ntop(AF_INET, &ip->saddr, sourceIPAddrReadable, sizeof(sourceIPAddrReadable));

    char destinationIPAddrReadable[32] = { '\0' };
    inet_ntop(AF_INET, &ip->daddr, destinationIPAddrReadable, sizeof(destinationIPAddrReadable));

    printf("IPv%d: hdr-size=%d pkt-size=%d protocol=%d TTL=%d src=%s ",
           ip->version, ip->ihl * 4, ntohs(ip->tot_len), ip->protocol,
           ip->ttl, sourceIPAddrReadable);
    printf("dst=%s\n", destinationIPAddrReadable);

    if (icmp->un.echo.id == pid)
    {
        printf("ICMP: type[%d/%d] checksum[%d] id[%d] seq[%d]\n",
               icmp->type, icmp->code, ntohs(icmp->checksum),
               icmp->un.echo.id, icmp->un.echo.sequence);
    }
}

/*--------------------------------------------------------------------*/
/*--- listener - separate process to listen for and collect messages--*/
/*--------------------------------------------------------------------*/
void listener(void)
{
    int sd;
    struct sockaddr_in addr;
    unsigned char buf[1024];

    sd = socket(PF_INET, SOCK_RAW, proto->p_proto);
    if (sd < 0)
    {
        perror("socket");
        exit(1);
    }

    for (;;)
    {
        int bytes;
        socklen_t len = sizeof(addr);

        bzero(buf, sizeof(buf));
        bytes = recvfrom(sd, buf, sizeof(buf), 0, (struct sockaddr *)&addr, &len);
        if (bytes > 0)
            display(buf, bytes);
        else
            perror("recvfrom");
    }
}

/*--------------------------------------------------------------------*/
/*--- ping - Create message and send it.                           ---*/
/*--------------------------------------------------------------------*/
void ping(struct sockaddr_in *addr)
{
    const int val = 255; //used as TTL
    size_t i; //unsigned integer, the type returned by sizeof, loop index used when filling the payload
    int j, sd, cnt = 1;
    // j counts how many iterations we've done, sd is a socket descriptor, cnt is an ICMP sequence counter
    struct packet pckt; //the packet we are going to build
    struct sockaddr_in r_addr; //this struct is defined in netinet/in.h, includes adress family, port number, ip adress.
    //ICMP does not use ports so the port number will be set to zero
    //The ip adress is itself a struct, holding the IP adress in network byte order (big endian)

    sd = socket(PF_INET, SOCK_RAW, proto->p_proto); //create raw socket, PF_INET is IPv4 protocol family, SOCK_RAW is the socket type
    
    //if the socket creation fails it returns -1
    if (sd < 0)
    {
        perror("socket"); //prints the error we get from th os
        return; //exits the function
    }

    if (setsockopt(sd, SOL_IP, IP_TTL, &val, sizeof(val)) != 0) //set TTL for outgoing packets
        perror("Set TTL option"); //if we get an error prints it but continues anyway

    if (fcntl(sd, F_SETFL, O_NONBLOCK) != 0)
        perror("Request nonblocking I/O");

    for (j = 0; j < loops; j++) // send pings 1 per second
    {
        socklen_t len = sizeof(r_addr);

        printf("Msg #%d\n", cnt);

        if (recvfrom(sd, &pckt, sizeof(pckt), 0, (struct sockaddr *)&r_addr, &len) > 0)
            printf("***Got message!***\n");

        bzero(&pckt, sizeof(pckt));

        pckt.hdr.type = ICMP_ECHO;
        pckt.hdr.un.echo.id = pid;

        for (i = 0; i < sizeof(pckt.msg) - 1; i++)
            pckt.msg[i] = (char)(i + '0');

        pckt.msg[i] = 0;

        pckt.hdr.un.echo.sequence = cnt++;
        pckt.hdr.checksum = 0;
        pckt.hdr.checksum = checksum(&pckt, sizeof(pckt));

        if (sendto(sd, &pckt, sizeof(pckt), 0, (struct sockaddr *)addr, sizeof(*addr)) <= 0)
            perror("sendto");

        sleep(1);
    }

    close(sd);
}

/*--------------------------------------------------------------------*/
/*--- main - look up host and start ping processes.                ---*/
/*--------------------------------------------------------------------*/
int main(int count, char *argv[])
{
    struct hostent *hname;
    struct sockaddr_in addr;

    loops = 0;

    if (count != 3)
    {
        printf("usage: %s <addr> <loops>\n", argv[0]);
        exit(0);
    }

    loops = atoi(argv[2]);

    pid = getpid();

    // Protocol names are typically lowercase in /etc/protocols
    proto = getprotobyname("icmp");
    if (!proto)
    {
        perror("getprotobyname");
        exit(1);
    }

    hname = gethostbyname(argv[1]);
    if (!hname)
    {
        herror("gethostbyname");
        exit(1);
    }

    bzero(&addr, sizeof(addr));
    addr.sin_family = hname->h_addrtype;
    addr.sin_port = 0;

    // Copy resolved IPv4 address into sockaddr_in
    memcpy((char *)&addr.sin_addr.s_addr, hname->h_addr_list[0], (size_t)hname->h_length);

    if (fork() == 0) /* child process */
    {
        listener();
        exit(0);
    }
    else /* parent process */
    {
        ping(&addr);
    }

    wait(0);
    return 0;
}
