// A minimal TCP throughput tool, fast enough not to be the limit (unlike
// scripts/e2e/tput.py at high rates):
//
//   cc -O2 -o blast scripts/bench/blast.c
//   blast server PORT                 (IPv6 socket, takes IPv4 too)
//   blast client HOST PORT SECONDS
#define _GNU_SOURCE
#include <netdb.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static char buf[1 << 20];

static double now(void) {
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec + t.tv_nsec / 1e9;
}

static int server(const char *port) {
	int s = socket(AF_INET6, SOCK_STREAM, 0), one = 1, zero = 0;
	setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
	setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof zero);
	struct sockaddr_in6 a = {.sin6_family = AF_INET6, .sin6_port = htons(atoi(port))};
	if (bind(s, (void *)&a, sizeof a) || listen(s, 8)) {
		perror("bind/listen");
		return 1;
	}
	for (;;) {
		int c = accept(s, NULL, NULL);
		long long total = 0;
		ssize_t n;
		double t0 = now();
		while ((n = recv(c, buf, sizeof buf, 0)) > 0) total += n;
		printf("server: %.2f Gbit/s\n", total * 8 / (now() - t0) / 1e9);
		fflush(stdout);
		close(c);
	}
}

static int client(const char *host, const char *port, double secs) {
	struct addrinfo hints = {.ai_socktype = SOCK_STREAM}, *ai;
	if (getaddrinfo(host, port, &hints, &ai)) {
		fprintf(stderr, "can't resolve %s\n", host);
		return 1;
	}
	int s = socket(ai->ai_family, SOCK_STREAM, 0);
	if (connect(s, ai->ai_addr, ai->ai_addrlen)) {
		perror("connect");
		return 1;
	}
	long long total = 0;
	double t0 = now();
	while (now() - t0 < secs) {
		ssize_t n = send(s, buf, sizeof buf, 0);
		if (n < 0) break;
		total += n;
	}
	printf("client: %.2f Gbit/s\n", total * 8 / (now() - t0) / 1e9);
	shutdown(s, SHUT_WR);
	recv(s, buf, 1, 0);
	close(s);
	return 0;
}

int main(int argc, char **argv) {
	if (argc == 3 && !strcmp(argv[1], "server")) return server(argv[2]);
	if (argc == 5 && !strcmp(argv[1], "client")) return client(argv[2], argv[3], atof(argv[4]));
	fprintf(stderr, "usage: blast server PORT | blast client HOST PORT SECONDS\n");
	return 1;
}
