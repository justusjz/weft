// The ceiling of one TUN reader thread with offloads (IFF_VNET_HDR with
// TSO/USO), without Weft: what the kernel interface can deliver at most.
// Needs no root, only a user namespace:
//
//   cc -O2 -pthread -o tunbench scripts/bench/tunbench.c
//   unshare -Urn ./tunbench tcp|udp SECONDS [SENDERS]
//
// tcp: kernel TCP flows to 10.77.0.2 through the TUN; a minimal responder
//      ACKs everything (from another thread, on the same queue), so only
//      the reader's speed limits them.
// udp: UDP GSO superpackets (gso_size 1400) to 10.77.0.2, no ACKs needed.
//
// The reader reuses one buffer and does nothing with the data, so this is
// an upper bound. Reports payload throughput and the reader's CPU use: at
// 100%, the reader is the limit, below, the senders are.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <linux/virtio_net.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#ifndef UDP_SEGMENT
#define UDP_SEGMENT 103
#endif
#ifndef TUN_F_USO4
#define TUN_F_USO4 0x20
#define TUN_F_USO6 0x40
#endif

#define MAXFLOWS 16
// one queue for reading and writing: with a second one, the kernel would
// spread the flows' packets over both
static int tun;
static volatile int stop;
static atomic_ullong bytes, reads, gso_reads;
static int mode_tcp;

struct flow {
	uint16_t sport;
	uint32_t syn_seq;
	atomic_int synack_pending;
	// the next sequence number expected (what to ACK)
	_Atomic uint32_t ack_to;
	uint32_t acked;
};
static struct flow flows[MAXFLOWS];
static atomic_int nflows;

static double now(void) {
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec + t.tv_nsec / 1e9;
}

static int tun_open(const char *name) {
	int fd = open("/dev/net/tun", O_RDWR);
	if (fd < 0) { perror("open /dev/net/tun"); exit(1); }
	struct ifreq ifr = {0};
	strcpy(ifr.ifr_name, name);
	ifr.ifr_flags = IFF_TUN | IFF_NO_PI | IFF_VNET_HDR;
	if (ioctl(fd, TUNSETIFF, &ifr) < 0) { perror("TUNSETIFF"); exit(1); }
	unsigned off = TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6 | TUN_F_USO4 | TUN_F_USO6;
	if (ioctl(fd, TUNSETOFFLOAD, off) < 0) {
		off = TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6;
		if (ioctl(fd, TUNSETOFFLOAD, off) < 0) { perror("TUNSETOFFLOAD"); exit(1); }
		fprintf(stderr, "no USO: UDP superpackets are segmented before the TUN\n");
	}
	return fd;
}

static uint32_t csum_add(uint32_t s, const void *p, size_t n) {
	const uint8_t *b = p;
	for (size_t i = 0; i + 1 < n; i += 2) s += (b[i] << 8) | b[i + 1];
	if (n & 1) s += b[n - 1] << 8;
	return s;
}

static uint16_t csum_fold(uint32_t s) {
	while (s >> 16) s = (s & 0xffff) + (s >> 16);
	return ~s;
}

// Write a TCP segment without payload from 10.77.0.2:5001 to 10.77.0.1:dport.
static void send_tcp(uint16_t dport, uint32_t seq, uint32_t ack, uint8_t flags, int syn_opts) {
	uint8_t pkt[sizeof(struct virtio_net_hdr) + 20 + 28] = {0};
	struct iphdr *ip = (void *)(pkt + sizeof(struct virtio_net_hdr));
	struct tcphdr *tcp = (void *)((uint8_t *)ip + 20);
	int tcplen = 20 + (syn_opts ? 8 : 0);
	ip->version = 4;
	ip->ihl = 5;
	ip->ttl = 64;
	ip->protocol = IPPROTO_TCP;
	ip->tot_len = htons(20 + tcplen);
	ip->saddr = inet_addr("10.77.0.2");
	ip->daddr = inet_addr("10.77.0.1");
	ip->check = htons(csum_fold(csum_add(0, ip, 20)));
	tcp->source = htons(5001);
	tcp->dest = htons(dport);
	tcp->seq = htonl(seq);
	tcp->ack_seq = htonl(ack);
	tcp->doff = tcplen / 4;
	((uint8_t *)tcp)[13] = flags;
	tcp->window = htons(65535);
	if (syn_opts) {
		uint8_t *o = (uint8_t *)(tcp + 1);
		// MSS 1380, then window scaling by 2^10: windows of 64 MiB
		o[0] = 2; o[1] = 4; o[2] = 1380 >> 8; o[3] = 1380 & 0xff;
		o[4] = 1; o[5] = 3; o[6] = 3; o[7] = 10;
	}
	uint8_t pseudo[12];
	memcpy(pseudo, &ip->saddr, 4);
	memcpy(pseudo + 4, &ip->daddr, 4);
	pseudo[8] = 0;
	pseudo[9] = IPPROTO_TCP;
	pseudo[10] = tcplen >> 8;
	pseudo[11] = tcplen & 0xff;
	tcp->check = htons(csum_fold(csum_add(csum_add(0, pseudo, 12), tcp, tcplen)));
	if (write(tun, pkt, sizeof(struct virtio_net_hdr) + 20 + tcplen) < 0) perror("write");
}

static struct flow *find(uint16_t sport, int create) {
	int n = atomic_load(&nflows);
	for (int i = 0; i < n; i++)
		if (flows[i].sport == sport) return &flows[i];
	if (!create || n == MAXFLOWS) return NULL;
	flows[n].sport = sport;
	atomic_store(&nflows, n + 1);
	return &flows[n];
}

static void *reader(void *arg) {
	(void)arg;
	static uint8_t buf[65536 + 256];
	while (!stop) {
		ssize_t n = read(tun, buf, sizeof buf);
		if (n <= 0) {
			if (errno == EINTR || errno == EAGAIN) continue;
			perror("read");
			break;
		}
		reads++;
		struct virtio_net_hdr *h = (void *)buf;
		if (h->gso_type != VIRTIO_NET_HDR_GSO_NONE) gso_reads++;
		struct iphdr *ip = (void *)(buf + sizeof *h);
		if (ip->version != 4) continue;
		size_t ihl = ip->ihl * 4;
		if (ip->protocol == IPPROTO_UDP) {
			bytes += n - sizeof *h - ihl - 8;
		} else if (ip->protocol == IPPROTO_TCP) {
			struct tcphdr *tcp = (void *)((uint8_t *)ip + ihl);
			size_t len = n - sizeof *h - ihl - tcp->doff * 4;
			uint16_t sport = ntohs(tcp->source);
			if (tcp->syn) {
				struct flow *f = find(sport, 1);
				if (f) {
					f->syn_seq = ntohl(tcp->seq);
					atomic_store(&f->synack_pending, 1);
				}
				continue;
			}
			bytes += len;
			struct flow *f = find(sport, 0);
			if (f && len) atomic_store(&f->ack_to, ntohl(tcp->seq) + len);
		}
	}
	return NULL;
}

static void *acker(void *arg) {
	(void)arg;
	while (!stop) {
		int n = atomic_load(&nflows);
		for (int i = 0; i < n; i++) {
			struct flow *f = &flows[i];
			if (atomic_exchange(&f->synack_pending, 0)) {
				send_tcp(f->sport, 1000, f->syn_seq + 1, 0x12, 1); // SYN-ACK
				f->acked = f->syn_seq + 1;
				continue;
			}
			uint32_t a = atomic_load(&f->ack_to);
			if (a && a != f->acked) {
				send_tcp(f->sport, 1001, a, 0x10, 0); // ACK
				f->acked = a;
			}
		}
	}
	return NULL;
}

static void *sender(void *arg) {
	(void)arg;
	static char data[1 << 20];
	struct sockaddr_in dst = {.sin_family = AF_INET};
	inet_pton(AF_INET, "10.77.0.2", &dst.sin_addr);
	if (mode_tcp) {
		dst.sin_port = htons(5001);
		int s = socket(AF_INET, SOCK_STREAM, 0);
		if (connect(s, (void *)&dst, sizeof dst) < 0) { perror("connect"); return NULL; }
		while (!stop)
			if (send(s, data, sizeof data, 0) < 0) break;
	} else {
		dst.sin_port = htons(9);
		int s = socket(AF_INET, SOCK_DGRAM, 0);
		int seg = 1400, size = 8 << 20;
		if (setsockopt(s, SOL_UDP, UDP_SEGMENT, &seg, sizeof seg) < 0) perror("UDP_SEGMENT");
		setsockopt(s, SOL_SOCKET, SO_SNDBUF, &size, sizeof size);
		connect(s, (void *)&dst, sizeof dst);
		while (!stop) send(s, data, 45 * 1400, 0);
	}
	return NULL;
}

int main(int argc, char **argv) {
	if (argc < 3) {
		fprintf(stderr, "usage: tunbench tcp|udp SECONDS [SENDERS]\n");
		return 1;
	}
	mode_tcp = !strcmp(argv[1], "tcp");
	double secs = atof(argv[2]);
	int senders = argc > 3 ? atoi(argv[3]) : 1;
	if (senders < 1 || senders > MAXFLOWS) senders = 1;
	tun = tun_open("tb0");
	if (system("ip link set lo up && ip link set tb0 mtu 1500 up && ip addr add 10.77.0.1/24 dev tb0"))
		return 1;
	pthread_t r, a, s;
	pthread_create(&r, NULL, reader, NULL);
	if (mode_tcp) pthread_create(&a, NULL, acker, NULL);
	usleep(100000);
	for (int i = 0; i < senders; i++) pthread_create(&s, NULL, sender, NULL);
	usleep(500000); // warm up
	clockid_t rc;
	pthread_getcpuclockid(r, &rc);
	struct timespec c0, c1;
	unsigned long long b0 = bytes, r0 = reads, g0 = gso_reads;
	clock_gettime(rc, &c0);
	double t0 = now();
	usleep(secs * 1e6);
	double dt = now() - t0;
	clock_gettime(rc, &c1);
	unsigned long long b = bytes - b0, rd = reads - r0, g = gso_reads - g0;
	double cpu = (c1.tv_sec - c0.tv_sec) + (c1.tv_nsec - c0.tv_nsec) / 1e9;
	printf("%s, %d sender(s): %.2f Gbit/s payload, %.0f reads/s (%.0f%% superpackets), "
	       "%.0f B per read, reader CPU %.0f%%\n",
	       argv[1], senders, b * 8 / dt / 1e9, rd / dt, rd ? 100.0 * g / rd : 0,
	       rd ? (double)b / rd : 0, 100 * cpu / dt);
	fflush(stdout);
	// the threads may be blocked in reads and sends: don't wait for them
	_exit(0);
}
