// Sends COUNT 64-byte-class UDP packets, each from a new source port (raw
// socket), so every packet is a new flow. Prints elapsed seconds. Over veth the
// sender's CPU also runs the node's forwarding path.
// newflow SRC DST DPORT COUNT
#include <arpa/inet.h>
#include <netinet/ip.h>
#include <netinet/udp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
int main(int c, char **v) {
    if (c < 5) return 2;
    int s = socket(AF_INET, SOCK_RAW, IPPROTO_RAW), n = atoi(v[4]), err = 0;
    if (s < 0) { perror("socket"); return 1; }
    int buf = 1 << 22; setsockopt(s, SOL_SOCKET, SO_SNDBUF, &buf, sizeof buf);
    char p[50] = {0};
    struct iphdr *ip = (void *)p; struct udphdr *u = (void *)(p + 20);
    ip->version = 4; ip->ihl = 5; ip->ttl = 64; ip->protocol = 17; ip->tot_len = htons(sizeof p);
    ip->saddr = inet_addr(v[1]); ip->daddr = inet_addr(v[2]);
    u->dest = htons(atoi(v[3])); u->len = htons(sizeof p - 20);
    struct sockaddr_in d = {.sin_family = AF_INET, .sin_addr.s_addr = ip->daddr};
    struct timespec a, b; clock_gettime(CLOCK_MONOTONIC, &a);
    for (int i = 0; i < n; i++) {
        u->source = htons(10000 + i);
        if (sendto(s, p, sizeof p, 0, (void *)&d, sizeof d) < 0) err++;
    }
    clock_gettime(CLOCK_MONOTONIC, &b);
    printf("%.6f %d\n", b.tv_sec - a.tv_sec + (b.tv_nsec - a.tv_nsec) / 1e9, err);
    return 0;
}
