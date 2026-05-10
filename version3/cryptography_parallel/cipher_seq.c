#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include <time.h>
#include "cipher_seq.h"

#define ALPHABET_SIZE 26
#define MAX_TEXT 1000

// English letter frequencies (A to Z) in percentage
static float english_freq[ALPHABET_SIZE] = {
    8.2, 1.5, 2.8, 4.3, 13.0, 2.2, 2.0, 6.1, 7.0, 0.15,
    0.77, 4.0, 2.4, 6.7, 7.5, 1.9, 0.10, 6.0, 6.3, 9.0,
    2.8, 0.98, 2.4, 0.15, 2.0, 0.074
};

// ── Calculate frequency score ───────────────────────────────────────────────
// Lower score = more similar to English = better
float frequency_score(char *text) {
    int count[ALPHABET_SIZE] = {0};
    int total = 0;

    // Count each letter
    for (int i = 0; text[i] != '\0'; i++) {
        if (isalpha(text[i])) {
            count[toupper(text[i]) - 'A']++;
            total++;
        }
    }

    if (total == 0) return 999999.0;

    // Compare frequencies to English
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

// ── Decrypt using a substitution key ────────────────────────────────────────
void decrypt(char *cipher, char *key, char *output) {
    for (int i = 0; cipher[i] != '\0'; i++) {
        if (isalpha(cipher[i])) {
            char c = toupper(cipher[i]);
            // Find which letter in key matches c
            for (int j = 0; j < ALPHABET_SIZE; j++) {
                if (key[j] == c) {
                    output[i] = 'A' + j;
                    break;
                }
            }
        } else {
            output[i] = cipher[i];  // Keep spaces, punctuation
        }
    }
    output[strlen(cipher)] = '\0';
}

// ── Sequential brute force (Caesar cipher - simple substitution) ────────────
void run_cipher_seq() {
    char ciphertext[MAX_TEXT];
    
    printf("Enter ciphertext to crack: ");
    getchar(); // consume newline from previous input
    fgets(ciphertext, MAX_TEXT, stdin);
    ciphertext[strcspn(ciphertext, "\n")] = 0;  // remove newline
    
    printf("\nTrying all Caesar shifts sequentially...\n\n");
    
    // Start timing
    struct timespec ts, te;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    
    int best_shift = 0;
    float best_score = 999999.0;
    char best_plaintext[MAX_TEXT];
    
    // Try all 26 possible Caesar shifts
    for (int shift = 0; shift < 26; shift++) {
        // Build key for this shift
        char key[ALPHABET_SIZE];
        for (int i = 0; i < ALPHABET_SIZE; i++) {
            key[i] = 'A' + (i + shift) % 26;
        }
        
        // Decrypt with this key
        char decrypted[MAX_TEXT];
        decrypt(ciphertext, key, decrypted);
        
        // Score the result
        float score = frequency_score(decrypted);
        
        printf("Shift %2d: %s (score: %.2f)\n", shift, decrypted, score);
        
        // Track best result
        if (score < best_score) {
            best_score = score;
            best_shift = shift;
            strcpy(best_plaintext, decrypted);
        }
    }
    
    // End timing
    clock_gettime(CLOCK_MONOTONIC, &te);
    double time_taken = (te.tv_sec - ts.tv_sec) + (te.tv_nsec - ts.tv_nsec) / 1e9;
    
    // Print results
    printf("\n=== Sequential Cipher Cracking Complete ===\n");
    printf("Best shift found: %d\n", best_shift);
    printf("Best score: %.2f\n", best_score);
    printf("Decrypted text: %s\n", best_plaintext);
    printf("Execution Time (Sequential): %f seconds\n", time_taken);
}