#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <time.h>
#include <openssl/evp.h>

// Try to include OpenSSL - same pattern as rsa_benchmark.c
#ifdef __APPLE__
    #include <openssl/aes.h>
    #define HAS_OPENSSL 1
#else
    #define HAS_OPENSSL 0
#endif

#include "aes.h"
#include "aes_seq.h"

#define BLOCK_SIZE 16

// ── Helper: calculate elapsed time ──────────────────────────────────────────
static double elapsed(struct timespec a, struct timespec b) {
    return (b.tv_sec - a.tv_sec) + (b.tv_nsec - a.tv_nsec) / 1e9;
}

// ── Same sbox and round_key ───────────────────────────────────────────────────
static unsigned char sbox[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
};

static unsigned char round_key[16] = {
    0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
    0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c
};

// ── Encrypt one block (local for benchmark) ───────────────────────────────────
static void encrypt_block_bench(unsigned char *input, unsigned char *output) {
    unsigned char state[BLOCK_SIZE];

    for (int i = 0; i < BLOCK_SIZE; i++)
        state[i] = input[i] ^ round_key[i];

    for (int i = 0; i < BLOCK_SIZE; i++)
        state[i] = sbox[state[i]];

    unsigned char temp = state[1];
    state[1]  = state[5];
    state[5]  = state[9];
    state[9]  = state[13];
    state[13] = temp;

    for (int i = 0; i < BLOCK_SIZE; i++)
        output[i] = state[i] ^ round_key[i];
}

// ── Sequential run (our code) ─────────────────────────────────────────────────
static double run_seq(unsigned char *plaintext, unsigned char *ciphertext, int total_blocks) {
    struct timespec ts, te;
    clock_gettime(CLOCK_MONOTONIC, &ts);

    for (int b = 0; b < total_blocks; b++) {
        encrypt_block_bench(plaintext  + b * BLOCK_SIZE,
                            ciphertext + b * BLOCK_SIZE);
    }

    clock_gettime(CLOCK_MONOTONIC, &te);
    return elapsed(ts, te);
}

// ── OpenSSL run ───────────────────────────────────────────────────────────────
#if HAS_OPENSSL
#include <openssl/evp.h>

static double run_openssl(unsigned char *plaintext, unsigned char *ciphertext, int total_blocks) {
    struct timespec ts, te;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len;

    // ECB mode = block by block, no IV needed, same as our implementation
    EVP_EncryptInit_ex(ctx, EVP_aes_128_ecb(), NULL, round_key, NULL);
    EVP_CIPHER_CTX_set_padding(ctx, 0); // disable padding, we handle block alignment

    clock_gettime(CLOCK_MONOTONIC, &ts);

    EVP_EncryptUpdate(ctx,
                      ciphertext, &len,
                      plaintext,  total_blocks * BLOCK_SIZE);

    clock_gettime(CLOCK_MONOTONIC, &te);

    EVP_CIPHER_CTX_free(ctx);
    return elapsed(ts, te);
}
#endif

// ── Thread data ───────────────────────────────────────────────────────────────
typedef struct {
    unsigned char *plaintext;
    unsigned char *ciphertext;
    int start_block;
    int end_block;
} BenchThreadData;

// ── Thread worker ─────────────────────────────────────────────────────────────
static void* bench_worker(void* arg) {
    BenchThreadData* d = (BenchThreadData*)arg;
    for (int b = d->start_block; b < d->end_block; b++) {
        encrypt_block_bench(d->plaintext  + b * BLOCK_SIZE,
                            d->ciphertext + b * BLOCK_SIZE);
    }
    return NULL;
}

// ── Parallel run ──────────────────────────────────────────────────────────────
static double run_parallel(unsigned char *plaintext, unsigned char *ciphertext,
                            int total_blocks, int num_threads) {
    pthread_t threads[num_threads];
    BenchThreadData data[num_threads];

    int blocks_per_thread = total_blocks / num_threads;

    struct timespec ts, te;
    clock_gettime(CLOCK_MONOTONIC, &ts);

    for (int i = 0; i < num_threads; i++) {
        data[i].plaintext   = plaintext;
        data[i].ciphertext  = ciphertext;
        data[i].start_block = i * blocks_per_thread;
        data[i].end_block   = (i == num_threads - 1)
                              ? total_blocks
                              : (i + 1) * blocks_per_thread;
        pthread_create(&threads[i], NULL, bench_worker, &data[i]);
    }

    for (int i = 0; i < num_threads; i++)
        pthread_join(threads[i], NULL);

    clock_gettime(CLOCK_MONOTONIC, &te);
    return elapsed(ts, te);
}

// ── Print comparison table ────────────────────────────────────────────────────
static void print_table(int total_blocks, double t_seq, double t_ossl,
                         double t_p2, double t_p4, double t_p8) {
    int total_bytes = total_blocks * BLOCK_SIZE;
    printf("\n");
    printf("╔═══════════════════════════════════════════════════════════╗\n");
    printf("║   AES Encryption Benchmark  blocks=%-5d  bytes=%-7d  ║\n", total_blocks, total_bytes);
    printf("╠═══════════════════════╦═══════════════╦═══════════════════╣\n");
    printf("║ Method                ║ Time (s)      ║ Speedup vs Seq    ║\n");
    printf("╠═══════════════════════╬═══════════════╬═══════════════════╣\n");
    printf("║ Sequential (Our Code) ║ %13.6f ║ 1.00x (baseline)  ║\n", t_seq);

#if HAS_OPENSSL
    printf("║ OpenSSL AES Library   ║ %13.6f ║ %6.2fx             ║\n", t_ossl, t_seq / t_ossl);
#else
    printf("║ OpenSSL AES Library   ║ Not Available ║ (Install OpenSSL) ║\n");
#endif

    printf("║ Parallel  2 threads   ║ %13.6f ║ %6.2fx             ║\n", t_p2, t_seq / t_p2);
    printf("║ Parallel  4 threads   ║ %13.6f ║ %6.2fx             ║\n", t_p4, t_seq / t_p4);
    printf("║ Parallel  8 threads   ║ %13.6f ║ %6.2fx             ║\n", t_p8, t_seq / t_p8);
    printf("╚═══════════════════════╩═══════════════╩═══════════════════╝\n");
    printf("\n");
}

// ── Main benchmark function ───────────────────────────────────────────────────
void run_aes_benchmark() {
    int total_blocks;

    printf("\n=== AES Encryption Benchmark ===\n");
    printf("Suggested block counts:\n");
    printf("  Small:  100000   (~1.6 MB)\n");
    printf("  Medium: 1000000  (~16 MB)\n");
    printf("  Large:  10000000 (~160 MB)\n");
    printf("\nEnter number of blocks to encrypt: ");
    scanf("%d", &total_blocks);

    int total_bytes = total_blocks * BLOCK_SIZE;

    // Allocate memory once, reuse across all runs
    unsigned char *plaintext  = (unsigned char *)malloc(total_bytes);
    unsigned char *ciphertext = (unsigned char *)malloc(total_bytes);

    // Fill plaintext with sample data
    for (int i = 0; i < total_bytes; i++)
        plaintext[i] = (unsigned char)(i % 256);

    printf("\nRunning all methods, please wait...\n");

    double t_seq = run_seq(plaintext, ciphertext, total_blocks);
    printf("  ✓ Sequential done:      %.6f s\n", t_seq);

#if HAS_OPENSSL
    double t_ossl = run_openssl(plaintext, ciphertext, total_blocks);
    printf("  ✓ OpenSSL done:         %.6f s\n", t_ossl);
#else
    double t_ossl = 0;
    printf("  ⚠ OpenSSL not available (install with: brew install openssl)\n");
#endif

    double t_p2 = run_parallel(plaintext, ciphertext, total_blocks, 2);
    printf("  ✓ Parallel  2T done:    %.6f s\n", t_p2);

    double t_p4 = run_parallel(plaintext, ciphertext, total_blocks, 4);
    printf("  ✓ Parallel  4T done:    %.6f s\n", t_p4);

    double t_p8 = run_parallel(plaintext, ciphertext, total_blocks, 8);
    printf("  ✓ Parallel  8T done:    %.6f s\n", t_p8);

    print_table(total_blocks, t_seq, t_ossl, t_p2, t_p4, t_p8);

    free(plaintext);
    free(ciphertext);
}