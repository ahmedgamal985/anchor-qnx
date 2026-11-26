/*
 * anchor-fetch: connect to a verifier over TCP and copy what it sends to stdout.
 *
 *   anchor-fetch HOST PORT [TRIES]
 *
 * Used by the QNX self-test to fetch the verifier's credential challenge.
 * Retries the connection once a second (TRIES, default 30) because the
 * network may still be coming up (DHCP) when the self-test reaches this step.
 */
#include <errno.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

static int connect_once(const char *host, const char *port)
{
    struct addrinfo hints, *res, *ai;
    int fd = -1;

    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &res) != 0) return -1;
    for (ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

int main(int argc, char **argv)
{
    if (argc < 3 || argc > 4) {
        fprintf(stderr, "usage: anchor-fetch HOST PORT [TRIES]\n");
        return 2;
    }
    int tries = argc == 4 ? atoi(argv[3]) : 30;
    if (tries < 1) tries = 1;

    int fd = -1;
    for (int i = 0; i < tries && fd < 0; i++) {
        fd = connect_once(argv[1], argv[2]);
        if (fd < 0 && i + 1 < tries) sleep(1);
    }
    if (fd < 0) {
        fprintf(stderr, "anchor-fetch: cannot connect to %s:%s\n", argv[1], argv[2]);
        return 1;
    }

    char buf[4096];
    unsigned long total = 0;
    for (;;) {
        ssize_t n = read(fd, buf, sizeof buf);
        if (n < 0) {
            if (errno == EINTR) continue;
            perror("anchor-fetch: read");
            close(fd);
            return 1;
        }
        if (n == 0) break;
        if (fwrite(buf, 1, (size_t)n, stdout) != (size_t)n) {
            perror("anchor-fetch: write");
            close(fd);
            return 1;
        }
        total += (unsigned long)n;
    }
    close(fd);
    if (fflush(stdout) != 0) return 1;
    return total ? 0 : 1;
}
