#include <stdio.h>
#include <math.h>
#include <time.h>
#include "rsa_seq.h"

long long find_factor_seq(long long N) {
    for (long long i = 2; i <= (long long)sqrt((double)N); i++) {
        if (N % i == 0) return i;
    }
    return 0;
}

void run_rsa_seq() {
    long long N;

    printf("Enter number to factor (Sequential): ");
    // suggestion number = 1000000016000000063
    scanf("%lld", &N);

    // BUG FIX: real wall-clock time
    struct timespec ts, te;
    clock_gettime(CLOCK_MONOTONIC, &ts);

    long long f = find_factor_seq(N);

    clock_gettime(CLOCK_MONOTONIC, &te);
    double time_taken = (te.tv_sec - ts.tv_sec) + (te.tv_nsec - ts.tv_nsec) / 1e9;

    if (f != 0) {
        printf("Factor found: %lld\n", f);
    } else {
        printf("No factor found (N may be prime).\n");
    }

    printf("Execution Time (Sequential): %f seconds\n", time_taken);
}