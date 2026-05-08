#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include <pthread.h>
#include <time.h>
#include "cipher.h"

#define ALPHABET_SIZE 26
#define MAX_TEXT 1000

// English letter frequencies
static float english_freq[ALPHABET_SIZE] = {
    8.2, 1.5, 2.8, 4.3, 13.0, 2.2, 2.0, 6.1, 7.0, 0.15,
    0.77, 4.0, 2.4, 6.7, 7.5, 1.9, 0.10, 6.0, 6.3, 9.0,
    2.8, 0.98, 2.4, 0.15, 2.0, 0.074
};

// Shared between all threads - static to avoid conflicts with other modules
static char global_ciphertext[MAX_TEXT];
static int best_shift = 0;
static float best_score = 999999.0;
static char best_plaintext[MAX_TEXT];
static pthread_mutex_t lock;

// ── Calculate frequency score ───────────────────────────────────────────────
// Lower score = more similar to English = better
static float frequency_score(char *text) {
    int count[ALPHABET_SIZE] = {0};
    int total = 0;

    for (int i = 0; text[i] != '\0'; i++) {
        if (isalpha(text[i])) {
            count[toupper(text[i]) - 'A']++;
            total++;
        }
    }

    if (total == 0) return 999999.0;

    float score = 0.0;
    for (int i = 0; i < ALPHABET_SIZE; i++) {
        float actual = (count[i] * 100.0) / total;
        float expected = english_freq[i];
        float diff = actual - expected;
        if (diff < 0) diff = -diff;
        score += diff;
    }
    
    return score;
}

// ── Decrypt using substitution key ──────────────────────────────────────────
static void decrypt(char *cipher, char *key, char *output) {
    for (int i = 0; cipher[i] != '\0'; i++) {
        if (isalpha(cipher[i])) {
            char c = toupper(cipher[i]);
            for (int j = 0; j < ALPHABET_SIZE; j++) {
                if (key[j] == c) {
                    output[i] = 'A' + j;
                    break;
                }
            }
        } else {
            output[i] = cipher[i];
        }
    }
    output[strlen(cipher)] = '\0';
}

// ── Thread data structure ───────────────────────────────────────────────────
typedef struct {
    int thread_id;
    int num_threads;
} ThreadData;

// ── Thread worker function ──────────────────────────────────────────────────
void* crack_worker(void* arg) {
    ThreadData* data = (ThreadData*)arg;
    
    // Each thread tries every Nth shift
    // Thread 0: shifts 0, 4, 8, 12, 16, 20, 24
    // Thread 1: shifts 1, 5, 9, 13, 17, 21, 25
    // Thread 2: shifts 2, 6, 10, 14, 18, 22
    // Thread 3: shifts 3, 7, 11, 15, 19, 23
    
    for (int shift = data->thread_id; shift < 26; shift += data->num_threads) {
        
        // Build key for this shift
        char key[ALPHABET_SIZE];
        for (int i = 0; i < ALPHABET_SIZE; i++) {
            key[i] = 'A' + (i + shift) % 26;
        }
        
        // Decrypt with this key
        char decrypted[MAX_TEXT];
        decrypt(global_ciphertext, key, decrypted);
        
        // Score the result
        float score = frequency_score(decrypted);
        
        // Update best result (needs mutex)
        pthread_mutex_lock(&lock);
        
        printf("Thread %d trying shift %2d: %s (score: %.2f)\n", 
               data->thread_id, shift, decrypted, score);
        
        if (score < best_score) {
            best_score = score;
            best_shift = shift;
            strcpy(best_plaintext, decrypted);
        }
        
        pthread_mutex_unlock(&lock);
    }
    
    return NULL;
}

// ── Main parallel cipher function ───────────────────────────────────────────
void run_cipher(int num_threads) {
    // Reset globals
    best_score = 999999.0;
    best_shift = 0;
    
    printf("Enter ciphertext to crack: ");
    getchar(); // consume newline
    fgets(global_ciphertext, MAX_TEXT, stdin);
    global_ciphertext[strcspn(global_ciphertext, "\n")] = 0;
    
    printf("\nTrying all Caesar shifts with %d threads...\n\n", num_threads);
    
    pthread_mutex_init(&lock, NULL);
    
    // Start timing
    struct timespec ts, te;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    
    // Create threads
    pthread_t threads[num_threads];
    ThreadData data[num_threads];
    
    for (int i = 0; i < num_threads; i++) {
        data[i].thread_id = i;
        data[i].num_threads = num_threads;
        pthread_create(&threads[i], NULL, crack_worker, &data[i]);
    }
    
    // Wait for all threads
    for (int i = 0; i < num_threads; i++) {
        pthread_join(threads[i], NULL);
    }
    
    // End timing
    clock_gettime(CLOCK_MONOTONIC, &te);
    double time_taken = (te.tv_sec - ts.tv_sec) + (te.tv_nsec - ts.tv_nsec) / 1e9;
    
    // Print results
    printf("\n=== Parallel Cipher Cracking Complete ===\n");
    printf("Best shift found: %d\n", best_shift);
    printf("Best score: %.2f\n", best_score);
    printf("Decrypted text: %s\n", best_plaintext);
    printf("Number of threads: %d\n", num_threads);
    printf("Execution Time (Parallel): %f seconds\n", time_taken);
    
    pthread_mutex_destroy(&lock);
}