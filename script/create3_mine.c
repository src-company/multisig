// CreateX CREATE3 vanity miner: sender-bound salt, same address on every chain.
//
//   salt    = sender(20) ‖ 0x00 ‖ nonce(11)          (CreateX "sender-bound, no chain id")
//   guarded = keccak256(bytes32(sender) ‖ salt)
//   proxy   = keccak256(0xff ‖ CreateX ‖ guarded ‖ PROXY_HASH)[12:]
//   address = keccak256(0xd6 0x94 ‖ proxy ‖ 0x01)[12:]
//
// Sender-bound: only `sender` can ever deploy to the mined address (an open
// CREATE3 salt would let anyone put arbitrary code there first). Addresses
// with a 0x1111 guard marker in the last two bytes are skipped.
//
// Build:  gcc -O3 -march=native -pthread -o create3_mine script/create3_mine.c
// Test:   ./create3_mine --test          (must print TEST OK: matches CreateX on chain)
// Mine:   ./create3_mine <sender> <leading zero bytes> <threads> [start nonce]
// Verify: cast call 0xba5Ed099633D3B313e4D5F7bdc1305d3c28ba5Ed \
//           'computeCreate3Address(bytes32)(address)' \
//           $(cast keccak $(cast concat-hex <bytes32(sender)> <salt>)) --rpc-url <rpc>
//
// Little-endian hosts only.
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static const uint64_t RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};

#define ROTL64(x, y) (((x) << (y)) | ((x) >> (64 - (y))))

static void keccakf(uint64_t s[25]) {
    uint64_t bc0, bc1, bc2, bc3, bc4, t, b;
    for (int r = 0; r < 24; r++) {
        bc0 = s[0] ^ s[5] ^ s[10] ^ s[15] ^ s[20];
        bc1 = s[1] ^ s[6] ^ s[11] ^ s[16] ^ s[21];
        bc2 = s[2] ^ s[7] ^ s[12] ^ s[17] ^ s[22];
        bc3 = s[3] ^ s[8] ^ s[13] ^ s[18] ^ s[23];
        bc4 = s[4] ^ s[9] ^ s[14] ^ s[19] ^ s[24];
#define THETA(i, x) t = x; s[i] ^= t; s[i + 5] ^= t; s[i + 10] ^= t; s[i + 15] ^= t; s[i + 20] ^= t;
        THETA(0, bc4 ^ ROTL64(bc1, 1))
        THETA(1, bc0 ^ ROTL64(bc2, 1))
        THETA(2, bc1 ^ ROTL64(bc3, 1))
        THETA(3, bc2 ^ ROTL64(bc4, 1))
        THETA(4, bc3 ^ ROTL64(bc0, 1))
        t = s[1];
#define RP(j, n) b = s[j]; s[j] = ROTL64(t, n); t = b;
        RP(10, 1) RP(7, 3) RP(11, 6) RP(17, 10) RP(18, 15) RP(3, 21) RP(5, 28) RP(16, 36)
        RP(8, 45) RP(21, 55) RP(24, 2) RP(4, 14) RP(15, 27) RP(23, 41) RP(19, 56) RP(13, 8)
        RP(12, 25) RP(2, 43) RP(20, 62) RP(14, 18) RP(22, 39) RP(9, 61) RP(6, 20) RP(1, 44)
#define CHI(j) bc0 = s[j]; bc1 = s[j + 1]; bc2 = s[j + 2]; bc3 = s[j + 3]; bc4 = s[j + 4]; \
        s[j] ^= ~bc1 & bc2; s[j + 1] ^= ~bc2 & bc3; s[j + 2] ^= ~bc3 & bc4; s[j + 3] ^= ~bc4 & bc0; s[j + 4] ^= ~bc0 & bc1;
        CHI(0) CHI(5) CHI(10) CHI(15) CHI(20)
        s[0] ^= RC[r];
    }
}

// keccak256 of len < 136 bytes (one block).
static void keccak256(const uint8_t *in, size_t len, uint8_t out[32]) {
    uint64_t st[25] = {0};
    uint8_t *s = (uint8_t *)st;
    for (size_t i = 0; i < len; i++) s[i] ^= in[i];
    s[len] ^= 0x01;
    s[135] ^= 0x80;
    keccakf(st);
    memcpy(out, st, 32);
}

static uint8_t CREATEX[20], PROXY_HASH[32], SENDER[20];
static int ZEROS, THREADS;
static uint64_t START;
static volatile int found = 0;
static volatile uint64_t tried[64];
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;

static int hexval(char c) {
    return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
}
static void parsehex(const char *h, uint8_t *out, int n) {
    if (h[0] == '0' && (h[1] == 'x' || h[1] == 'X')) h += 2;
    for (int i = 0; i < n; i++) out[i] = (uint8_t)(hexval(h[2 * i]) << 4 | hexval(h[2 * i + 1]));
}
static void printhex(const uint8_t *b, int n) {
    printf("0x");
    for (int i = 0; i < n; i++) printf("%02x", b[i]);
}

static void derive(uint64_t nonce, uint8_t salt[32], uint8_t addr[20]) {
    uint8_t b1[64], g[32], b2[85], p[32], b3[23], a[32];
    memcpy(salt, SENDER, 20);
    salt[20] = 0x00;
    memset(salt + 21, 0, 11);
    for (int i = 0; i < 8; i++) salt[31 - i] = (uint8_t)(nonce >> (8 * i));
    memset(b1, 0, 12);
    memcpy(b1 + 12, SENDER, 20);
    memcpy(b1 + 32, salt, 32);
    keccak256(b1, 64, g);
    b2[0] = 0xff;
    memcpy(b2 + 1, CREATEX, 20);
    memcpy(b2 + 21, g, 32);
    memcpy(b2 + 53, PROXY_HASH, 32);
    keccak256(b2, 85, p);
    b3[0] = 0xd6;
    b3[1] = 0x94;
    memcpy(b3 + 2, p + 12, 20);
    b3[22] = 0x01;
    keccak256(b3, 23, a);
    memcpy(addr, a + 12, 20);
}

static void *work(void *arg) {
    int id = (int)(intptr_t)arg;
    uint8_t salt[32], addr[20];
    for (uint64_t n = START + id; !found; n += THREADS) {
        derive(n, salt, addr);
        tried[id]++;
        int ok = 1;
        for (int i = 0; i < ZEROS; i++)
            if (addr[i]) { ok = 0; break; }
        if (ok && addr[18] == 0x11 && addr[19] == 0x11) ok = 0;
        if (ok) {
            pthread_mutex_lock(&mu);
            if (!found) {
                found = 1;
                printf("FOUND\nsalt    ");
                printhex(salt, 32);
                printf("\naddress ");
                printhex(addr, 20);
                printf("\nnonce   %llu\n", (unsigned long long)n);
                fflush(stdout);
            }
            pthread_mutex_unlock(&mu);
        }
    }
    return NULL;
}

int main(int argc, char **argv) {
    parsehex("ba5Ed099633D3B313e4D5F7bdc1305d3c28ba5Ed", CREATEX, 20);
    parsehex("21c35dbe1b344a2488cf3321d6ce542f8e9f305544ff09e4993a62319a497c1f", PROXY_HASH, 32);
    if (argc == 2 && !strcmp(argv[1], "--test")) {
        // CreateX on Sepolia: deployCreate3(salt ...42) from this sender lands here.
        parsehex("3669Adc6C495400c84f9FB7b152c50ffAD9b346f", SENDER, 20);
        uint8_t salt[32], addr[20], want[20];
        parsehex("0152ee335ee76c3a2a758e74703df9917cf5f327", want, 20);
        derive(0x42, salt, addr);
        printhex(addr, 20);
        int bad = memcmp(addr, want, 20) != 0;
        printf("\n%s\n", bad ? "TEST FAILED" : "TEST OK");
        return bad;
    }
    if (argc < 4) {
        fprintf(stderr, "usage: %s <sender> <leading zero bytes> <threads> [start]\n", argv[0]);
        return 2;
    }
    parsehex(argv[1], SENDER, 20);
    ZEROS = atoi(argv[2]);
    THREADS = atoi(argv[3]);
    if (THREADS < 1 || THREADS > 64) THREADS = 1;
    START = argc > 4 ? strtoull(argv[4], NULL, 0) : 0;
    pthread_t th[64];
    for (int i = 0; i < THREADS; i++) pthread_create(&th[i], NULL, work, (void *)(intptr_t)i);
    time_t t0 = time(NULL), last = t0;
    while (!found) {
        struct timespec ts = {1, 0};
        nanosleep(&ts, NULL);
        time_t now = time(NULL);
        if (now - last >= 60) {
            uint64_t sum = 0;
            for (int i = 0; i < THREADS; i++) sum += tried[i];
            printf("progress %llu tries, %.2fM/s\n", (unsigned long long)sum, sum / 1e6 / (double)(now - t0));
            fflush(stdout);
            last = now;
        }
    }
    for (int i = 0; i < THREADS; i++) pthread_join(th[i], NULL);
    return 0;
}
