#include <stdio.h>
#include <stdlib.h>
#include <math.h>
#include <time.h>
#include <pthread.h>

// Try to include OpenSSL - if not available, disable benchmark
#ifdef __APPLE__
    #include <openssl/bn.h>
    #define HAS_OPENSSL 1
#else
    #define HAS_OPENSSL 0
#endif

#include "rsa.h"
#include "rsa_seq.h"

// ── Helper: calculate elapsed time ──────────────────────────────────────────
static double elapsed(struct timespec a, struct timespec b) {
    return (b.tv_sec - a.tv_sec) + (b.tv_nsec - a.tv_nsec) / 1e9;
}

// ── Sequential (our implementation) ─────────────────────────────────────────
static double run_seq(long long input, long long *out) {
    struct timespec ts, te;
    clock_gettime(CLOCK_MONOTONIC, &ts);

    long long f = 0;
    long long limit = (long long)sqrt((double)input);

    for (long long i = 2; i <= limit; i++) {
        if (input % i == 0) {
            f = i;
            break;
        }
    }

    clock_gettime(CLOCK_MONOTONIC, &te);
    *out = f;
    return elapsed(ts, te);
}

#if HAS_OPENSSL
// ── OpenSSL BN baseline ─────────────────────────────────────────────────────
static double run_openssl(long long input, long long *out) {
    struct timespec ts, te;
    clock_gettime(CLOCK_MONOTONIC, &ts);

    BIGNUM *bn_N   = BN_new();
    BIGNUM *bn_i   = BN_new();
    BIGNUM *bn_rem = BN_new();
    BN_CTX *ctx    = BN_CTX_new();

    BN_set_word(bn_N, (unsigned long)input);
    BN_set_word(bn_i, 2);

    long long limit = (long long)sqrt((double)input);
    long long f = 0;

    while (BN_get_word(bn_i) <= (unsigned long)limit) {
        BN_mod(bn_rem, bn_N, bn_i, ctx);
        if (BN_is_zero(bn_rem)) {
            f = (long long)BN_get_word(bn_i);
            break;
        }
        BN_add_word(bn_i, 1);
    }

    clock_gettime(CLOCK_MONOTONIC, &te);

    BN_free(bn_N);
    BN_free(bn_i);
    BN_free(bn_rem);
    BN_CTX_free(ctx);

    *out = f;
    return elapsed(ts, te);
}
#endif

// ── Parallel (reuse existing code) ─────────────────────────────────────────
extern long long N;
extern long long factor;
extern int found;
extern pthread_mutex_t lock;

typedef struct {
    long long start;
    long long end;
} ThreadData;

void* find_factor(void* arg);

static double run_parallel(long long input, int num_threads, long long *out) {
    N = input;
    factor = 0;
    found = 0;

    long long limit = (long long)sqrt((double)input);
    if (num_threads > limit - 1) num_threads = (int)(limit - 1);

    pthread_t threads[num_threads];
    ThreadData data[num_threads];
    long long range = limit - 2 + 1;
    long long chunk = range / num_threads;

    pthread_mutex_init(&lock, NULL);

    struct timespec ts, te;
    clock_gettime(CLOCK_MONOTONIC, &ts);

    for (int i = 0; i < num_threads; i++) {
        data[i].start = 2 + i * chunk;
        data[i].end = (i == num_threads - 1) ? limit : (2 + (i+1)*chunk - 1);
        pthread_create(&threads[i], NULL, find_factor, &data[i]);
    }

    for (int i = 0; i < num_threads; i++) {
        pthread_join(threads[i], NULL);
    }

    clock_gettime(CLOCK_MONOTONIC, &te);
    pthread_mutex_destroy(&lock);

    *out = factor;
    return elapsed(ts, te);
}

// ── Print comparison table ──────────────────────────────────────────────────
static void print_table(long long input, double t_seq, double t_ossl,
                        double t_p2, double t_p4, double t_p8) {
    printf("\n");
    printf("╔═══════════════════════════════════════════════════════════╗\n");
    printf("║     RSA Factorization Benchmark  N=%-22lld║\n", input);
    printf("╠═══════════════════════╦═══════════════╦═══════════════════╣\n");
    printf("║ Method                ║ Time (s)      ║ Speedup vs Seq    ║\n");
    printf("╠═══════════════════════╬═══════════════╬═══════════════════╣\n");
    printf("║ Sequential (Our Code) ║ %13.6f ║ 1.00x (baseline)  ║\n", t_seq);
    
#if HAS_OPENSSL
    printf("║ OpenSSL BN Library    ║ %13.6f ║ %6.2fx             ║\n", t_ossl, t_seq/t_ossl);
#else
    printf("║ OpenSSL BN Library    ║ Not Available ║ (Install OpenSSL) ║\n");
#endif
    
    printf("║ Parallel  2 threads   ║ %13.6f ║ %6.2fx             ║\n", t_p2, t_seq/t_p2);
    printf("║ Parallel  4 threads   ║ %13.6f ║ %6.2fx             ║\n", t_p4, t_seq/t_p4);
    printf("║ Parallel  8 threads   ║ %13.6f ║ %6.2fx             ║\n", t_p8, t_seq/t_p8);
    printf("╚═══════════════════════╩═══════════════╩═══════════════════╝\n");
    printf("\n");
}

// ── Main benchmark function ─────────────────────────────────────────────────
void run_rsa_benchmark() {
    long long input, f;

    printf("\n=== RSA Factorization Benchmark ===\n");
    printf("Suggested test numbers:\n");
    printf("  Small:  1689732646889 (1299709 × 1300021)\n");
    printf("  Medium: 1000000016000000063 (1000000007 × 1000000009)\n");
    printf("\nEnter number to factor: ");
    scanf("%lld", &input);

    printf("\nRunning all methods, please wait...\n");

    // Sequential
    double t_seq = run_seq(input, &f);
    printf("  ✓ Sequential done:      %.6f s (factor: %lld)\n", t_seq, f);

#if HAS_OPENSSL
    // OpenSSL
    double t_ossl = run_openssl(input, &f);
    printf("  ✓ OpenSSL done:         %.6f s\n", t_ossl);
#else
    double t_ossl = 0;
    printf("  ⚠ OpenSSL not available (install with: brew install openssl)\n");
#endif

    // Parallel 2 threads
    double t_p2 = run_parallel(input, 2, &f);
    printf("  ✓ Parallel  2T done:    %.6f s\n", t_p2);

    // Parallel 4 threads
    double t_p4 = run_parallel(input, 4, &f);
    printf("  ✓ Parallel  4T done:    %.6f s\n", t_p4);

    // Parallel 8 threads
    double t_p8 = run_parallel(input, 8, &f);
    printf("  ✓ Parallel  8T done:    %.6f s\n", t_p8);

    print_table(input, t_seq, t_ossl, t_p2, t_p4, t_p8);
}