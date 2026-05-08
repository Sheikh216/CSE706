#include <stdio.h>
#include "rsa.h"
#include "rsa_seq.h"

int main() {
    int choice;
    int num_threads;

    while (1) {
        printf("\n1. RSA Factorization (Sequential)\n");
        printf("2. RSA Factorization (Parallel)\n");
        printf("3. AES Encryption\n");
        printf("0. Exit\n");
        printf("Enter your choice: ");
        scanf("%d", &choice);

        if (choice == 0) {
            printf("Exiting...\n");
            break;
        }

        // BUG FIX: only ask for threads when needed
        if (choice == 2) {
            printf("Enter number of threads: ");
            scanf("%d", &num_threads);
        }

        switch (choice) {
            case 1:
                run_rsa_seq();
                break;
            case 2:
                run_rsa(num_threads);
                break;
            default:
                printf("Not implemented yet.\n");
        }
        // BUG FIX: return 0 is now OUTSIDE the while loop (moved to end of main)
    }

    return 0;   // <-- here, not inside the loop
}