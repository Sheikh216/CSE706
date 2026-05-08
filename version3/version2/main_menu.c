#include <stdio.h>
#include "cipher.h"
#include "cipher_seq.h"
#include "aes.h"
#include "aes_seq.h"
#include "rsa.h"
#include "rsa_seq.h"
#include "rsa_benchmark.h" 
#include "aes_benchmark.h" 

void print_banner() {
    printf("\n");
    printf("╔═══════════════════════════════════════════════════════════╗\n");
    printf("║     Parallel Cryptographic Algorithms - CSE707 Project   ║\n");
    printf("╚═══════════════════════════════════════════════════════════╝\n");
    printf("\n");
}

void print_menu() {
    printf("┌───────────────────────────────────────────────────────────┐\n");
    printf("│  MODULE 1: Substitution Cipher Attack                    │\n");
    printf("├───────────────────────────────────────────────────────────┤\n");
    printf("│  1. Run Sequential                                        │\n");
    printf("│  2. Run Parallel (with thread count)                     │\n");
    printf("├───────────────────────────────────────────────────────────┤\n");
    printf("│  MODULE 2: AES Block Encryption                           │\n");
    printf("├───────────────────────────────────────────────────────────┤\n");
    printf("│  3. Run Sequential                                        │\n");
    printf("│  4. Run Parallel (with thread count)                     │\n");
    printf("├───────────────────────────────────────────────────────────┤\n");
    printf("│  MODULE 3: RSA Factorization Attack                       │\n");
    printf("├───────────────────────────────────────────────────────────┤\n");
    printf("│  5. Run Sequential                                        │\n");
    printf("│  6. Run Parallel (with thread count)                     │\n");
    printf("│  7. Run Benchmark (2/4/8 threads comparison)             │\n");
    printf("│  8. Run Benchmark (2/4/8 threads comparison)             │\n");
    printf("├───────────────────────────────────────────────────────────┤\n");
    printf("│  0. Exit                                                  │\n");
    printf("└───────────────────────────────────────────────────────────┘\n");
    printf("\nEnter your choice: ");
}

int main() {
    int choice, threads;

    print_banner();

    while (1) {
        print_menu();
        scanf("%d", &choice);

        if (choice == 0) {
            printf("\n✓ Thank you for using the program!\n");
            printf("✓ CSE713 - Parallel Algorithms Project\n\n");
            break;
        }

        switch (choice) {
            // ── MODULE 1: CIPHER ──────────────────────────────────────
            case 1:
                printf("\n=== Substitution Cipher Attack (Sequential) ===\n");
                run_cipher_seq();
                break;

            case 2:
                printf("\n=== Substitution Cipher Attack (Parallel) ===\n");
                printf("Enter number of threads: ");
                scanf("%d", &threads);
                run_cipher(threads);
                break;

            // ── MODULE 2: AES ─────────────────────────────────────────
            case 3:
                printf("\n=== AES Block Encryption (Sequential) ===\n");
                run_aes_seq();
                break;

            case 4:
                printf("\n=== AES Block Encryption (Parallel) ===\n");
                printf("Enter number of threads: ");
                scanf("%d", &threads);
                run_aes(threads);
                break;

            // ── MODULE 3: RSA ─────────────────────────────────────────
            case 5:
                printf("\n=== RSA Factorization Attack (Sequential) ===\n");
                run_rsa_seq();
                break;

            case 6:
                printf("\n=== RSA Factorization Attack (Parallel) ===\n");
                printf("Enter number of threads: ");
                scanf("%d", &threads);
                run_rsa(threads);
                break;
            case 7:
                printf("\n=== RSA Factorization Benchmark ===\n");
                run_rsa_benchmark();
                break;
            case 8:
                printf("\n=== AES Encryption Benchmark ===\n");
                run_aes_benchmark();
                break;

            default:
                printf("\n✗ Invalid choice! Please try again.\n");
        }

        printf("\n");
    }

    return 0;
}