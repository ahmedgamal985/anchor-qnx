/*
 * anchor-unhex: hex text on stdin -> bytes on stdout.
 *
 * The QNX target receives the verifier's credential challenge over the serial
 * console as hex lines; tpm2_activatecredential needs it as a binary file.
 * Whitespace is ignored; anything else that is not a hex digit is an error.
 */
#include <stdio.h>
#include <stdlib.h>

static int hexval(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int main(void)
{
    int c, hi = -1;
    unsigned long n = 0;

    while ((c = getchar()) != EOF) {
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') continue;
        int v = hexval(c);
        if (v < 0) {
            fprintf(stderr, "anchor-unhex: not a hex digit at byte %lu\n", n);
            return 2;
        }
        if (hi < 0) {
            hi = v;
        } else {
            if (putchar((hi << 4) | v) == EOF) { perror("anchor-unhex"); return 1; }
            hi = -1;
            n++;
        }
    }
    if (hi >= 0) {
        fprintf(stderr, "anchor-unhex: odd number of hex digits\n");
        return 2;
    }
    return fflush(stdout) == 0 ? 0 : 1;
}
