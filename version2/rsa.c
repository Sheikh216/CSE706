#include <stdio.h>
#include <pthread.h>
#include <math.h>
#include <time.h>
#include "rsa.h"

long long N;
long long factor = 0;
int found = 0;

pthread_mutex_t lock;

typedef struct {
    long long start;
    long long end;
} ThreadData;

void* find_factor(void* arg) {
    ThreadData* data = (ThreadData*)arg;

    for (long long i = data->start; i <= data->end; i++) {
        if (found) break;

        if (N % i == 0) {
            pthread_mutex_lock(&lock);
            if (!found) {
                factor = i;
                found = 1;
            }
            pthread_mutex_unlock(&lock);
            break;
        }
    }
    return NULL;
}

void run_rsa(int num_threads) {

    // BUG FIX 1: removed "long long N" here — was shadowing the global N
    // BUG FIX 2: reset globals so re-running works correctly
    factor = 0;
    found = 0;

    printf("Enter number to factor: ");
    scanf("%lld", &N);   // now writes to the GLOBAL N that threads can see

    // BUG FIX 3: use clock_gettime for real wall-clock time
    struct timespec ts, te;
    clock_gettime(CLOCK_MONOTONIC, &ts);

    long long limit = (long long)sqrt((double)N);

    pthread_t threads[num_threads];
    ThreadData data[num_threads];
    long long chunk = limit / num_threads;

    pthread_mutex_init(&lock, NULL);

    for (int i = 0; i < num_threads; i++) {
        data[i].start = i * chunk + 2;
        data[i].end = (i == num_threads - 1) ? limit : (i + 1) * chunk + 1;
        pthread_create(&threads[i], NULL, find_factor, &data[i]);
    }

    for (int i = 0; i < num_threads; i++) {
        pthread_join(threads[i], NULL);
    }

    clock_gettime(CLOCK_MONOTONIC, &te);
    double time_taken = (te.tv_sec - ts.tv_sec) + (te.tv_nsec - ts.tv_nsec) / 1e9;

    if (factor != 0) {
        printf("Factor found: %lld\n", factor);
    } else {
        printf("No factor found (N may be prime).\n");
    }

    printf("Execution Time (Parallel, %d threads): %f seconds\n", num_threads, time_taken);

    pthread_mutex_destroy(&lock);
}