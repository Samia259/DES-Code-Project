#include <stdio.h>
#include <string.h>

int main() {
    // Ciphertext (as HEX, 16 characters = 64 bits) and Key (8 characters)
    char ciphertext[17], key[9];

    printf("Enter 16-character ciphertext (HEX): ");
    scanf("%16s", ciphertext);
    printf("Enter 8-character key: ");
    scanf("%8s", key);

    // ==================== STEP 1: Convert Ciphertext HEX to Binary ====================
    printf("\n=== STEP 1: Convert HEX Ciphertext to Binary ===\n");

    int ct_bits[64], key_bits[64];

    // Convert HEX ciphertext to 64-bit binary
    printf("Ciphertext binary: ");
    for (int i = 0; i < 16; i++) {
        char ch = ciphertext[i];
        int val;
        if (ch >= '0' && ch <= '9') val = ch - '0';
        else if (ch >= 'A' && ch <= 'F') val = ch - 'A' + 10;
        else if (ch >= 'a' && ch <= 'f') val = ch - 'a' + 10;

        for (int j = 3; j >= 0; j--) {
            ct_bits[i*4 + (3-j)] = (val >> j) & 1;
            printf("%d", ct_bits[i*4 + (3-j)]);
        }
    }
    printf("\n");

    // Convert key to 64-bit binary
    printf("Key binary: ");
    for (int i = 0; i < 8; i++) {
        int ch = key[i];
        for (int j = 7; j >= 0; j--) {
            key_bits[i*8 + (7-j)] = (ch >> j) & 1;
            printf("%d", key_bits[i*8 + (7-j)]);
        }
        if (i < 7) printf(" ");
    }
    printf("\n");

    // ==================== STEP 2: Initial Permutation (IP) on Ciphertext ====================
    printf("\n=== STEP 2: Initial Permutation (IP) ===\n");

    int IP[64] = {
        58, 50, 42, 34, 26, 18, 10, 2,
        60, 52, 44, 36, 28, 20, 12, 4,
        62, 54, 46, 38, 30, 22, 14, 6,
        64, 56, 48, 40, 32, 24, 16, 8,
        57, 49, 41, 33, 25, 17, 9, 1,
        59, 51, 43, 35, 27, 19, 11, 3,
        61, 53, 45, 37, 29, 21, 13, 5,
        63, 55, 47, 39, 31, 23, 15, 7
    };

    int ip_result[64];
    printf("After IP: ");
    for (int i = 0; i < 64; i++) {
        ip_result[i] = ct_bits[IP[i] - 1];
        printf("%d", ip_result[i]);
        if ((i + 1) % 8 == 0) printf(" ");
    }
    printf("\n");

    // Split into L0 and R0 (32 bits each)
    int L0[32], R0[32];
    for (int i = 0; i < 32; i++) {
        L0[i] = ip_result[i];
        R0[i] = ip_result[i + 32];
    }

    // ==================== STEP 3: Key Schedule (Generate 16 round keys) ====================
    printf("\n=== STEP 3: Key Schedule (Same as Encryption) ===\n");

    // PC-1 permutation (64 -> 56 bits)
    int PC1[56] = {
        57, 49, 41, 33, 25, 17, 9,
        1, 58, 50, 42, 34, 26, 18,
        10, 2, 59, 51, 43, 35, 27,
        19, 11, 3, 60, 52, 44, 36,
        63, 55, 47, 39, 31, 23, 15,
        7, 62, 54, 46, 38, 30, 22,
        14, 6, 61, 53, 45, 37, 29,
        21, 13, 5, 28, 20, 12, 4
    };

    int keyed[56];
    for (int i = 0; i < 56; i++) {
        keyed[i] = key_bits[PC1[i] - 1];
    }

    // Split into C0 and D0
    int C[28], D[28];
    for (int i = 0; i < 28; i++) {
        C[i] = keyed[i];
        D[i] = keyed[i + 28];
    }

    // Shift amounts for each round
    int shifts[16] = {1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1};

    // PC-2 permutation (56 -> 48 bits)
    int PC2[48] = {
        14, 17, 11, 24, 1, 5,
        3, 28, 15, 6, 21, 10,
        23, 19, 12, 4, 26, 8,
        16, 7, 27, 20, 13, 2,
        41, 52, 31, 37, 47, 55,
        30, 40, 51, 45, 33, 48,
        44, 49, 39, 56, 34, 53,
        46, 42, 50, 36, 29, 32
    };

    int round_keys[16][48];

    for (int round = 0; round < 16; round++) {
        // Left shift C and D
        int tempC[28], tempD[28];
        for (int i = 0; i < 28; i++) {
            tempC[i] = C[(i + shifts[round]) % 28];
            tempD[i] = D[(i + shifts[round]) % 28];
        }
        for (int i = 0; i < 28; i++) {
            C[i] = tempC[i];
            D[i] = tempD[i];
        }

        // Combine C and D, apply PC-2
        int CD[56];
        for (int i = 0; i < 28; i++) CD[i] = C[i];
        for (int i = 0; i < 28; i++) CD[i + 28] = D[i];

        for (int i = 0; i < 48; i++) {
            round_keys[round][i] = CD[PC2[i] - 1];
        }

        printf("Round %d key: ", round + 1);
        for (int i = 0; i < 48; i++) {
            printf("%d", round_keys[round][i]);
            if ((i + 1) % 6 == 0) printf(" ");
        }
        printf("\n");
    }

    // ==================== STEP 4: 16 Rounds of Feistel Function (REVERSE ORDER) ====================
    printf("\n=== STEP 4: 16 Rounds (Decryption - Keys in Reverse) ===\n");

    int L[32], R[32];
    for (int i = 0; i < 32; i++) {
        L[i] = L0[i];
        R[i] = R0[i];
    }

    // Expansion table E (32 -> 48 bits)
    int E[48] = {
        32, 1, 2, 3, 4, 5,
        4, 5, 6, 7, 8, 9,
        8, 9, 10, 11, 12, 13,
        12, 13, 14, 15, 16, 17,
        16, 17, 18, 19, 20, 21,
        20, 21, 22, 23, 24, 25,
        24, 25, 26, 27, 28, 29,
        28, 29, 30, 31, 32, 1
    };

    // S-boxes (8 boxes, each 4x16)
    int S[8][4][16] = {
        // S1
        {{14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7},
         {0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8},
         {4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0},
         {15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13}},
        // S2
        {{15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10},
         {3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5},
         {0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15},
         {13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9}},
        // S3
        {{10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8},
         {13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1},
         {13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7},
         {1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12}},
        // S4
        {{7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15},
         {13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9},
         {10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4},
         {3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14}},
        // S5
        {{2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9},
         {14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6},
         {4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14},
         {11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3}},
        // S6
        {{12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11},
         {10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8},
         {9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6},
         {4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13}},
        // S7
        {{4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1},
         {13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6},
         {1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2},
         {6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12}},
        // S8
        {{13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7},
         {1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2},
         {7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8},
         {2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11}}
    };

    // P-box permutation (32 bits)
    int P[32] = {
        16, 7, 20, 21, 29, 12, 28, 17,
        1, 15, 23, 26, 5, 18, 31, 10,
        2, 8, 24, 14, 32, 27, 3, 9,
        19, 13, 30, 6, 22, 11, 4, 25
    };

    int prev_L[32], prev_R[32];

    // DES Decryption: Use keys in REVERSE order (K16, K15, ..., K1)
    for (int round = 0; round < 16; round++) {
        int key_round = 15 - round; // Reverse order!

        printf("\n--- Round %d (using Key %d) ---\n", round + 1, key_round + 1);

        // Save previous L and R
        for (int i = 0; i < 32; i++) {
            prev_L[i] = L[i];
            prev_R[i] = R[i];
        }

        // Expansion: R from 32 to 48 bits
        int expanded[48];
        printf("Expanded R: ");
        for (int i = 0; i < 48; i++) {
            expanded[i] = R[E[i] - 1];
            printf("%d", expanded[i]);
            if ((i + 1) % 6 == 0) printf(" ");
        }
        printf("\n");

        // XOR with round key (in reverse order)
        printf("XOR with key: ");
        int xor_result[48];
        for (int i = 0; i < 48; i++) {
            xor_result[i] = expanded[i] ^ round_keys[key_round][i];
            printf("%d", xor_result[i]);
            if ((i + 1) % 6 == 0) printf(" ");
        }
        printf("\n");

        // S-box substitution (48 bits -> 32 bits)
        int sbox_out[32];
        int sbox_idx = 0;
        for (int box = 0; box < 8; box++) {
            int row = xor_result[sbox_idx] * 2 + xor_result[sbox_idx + 5];
            int col = xor_result[sbox_idx + 1] * 8 + xor_result[sbox_idx + 2] * 4 +
                      xor_result[sbox_idx + 3] * 2 + xor_result[sbox_idx + 4];
            int val = S[box][row][col];
            for (int bit = 3; bit >= 0; bit--) {
                sbox_out[sbox_idx/6 * 4 + (3-bit)] = (val >> bit) & 1;
            }
            sbox_idx += 6;
        }

        printf("S-box output: ");
        for (int i = 0; i < 32; i++) {
            printf("%d", sbox_out[i]);
            if ((i + 1) % 8 == 0) printf(" ");
        }
        printf("\n");

        // P-box permutation
        int pbox_out[32];
        for (int i = 0; i < 32; i++) {
            pbox_out[i] = sbox_out[P[i] - 1];
        }

        printf("P-box output: ");
        for (int i = 0; i < 32; i++) {
            printf("%d", pbox_out[i]);
            if ((i + 1) % 8 == 0) printf(" ");
        }
        printf("\n");

        // New R = L XOR P-box output, New L = old R
        for (int i = 0; i < 32; i++) {
            L[i] = prev_R[i];
            R[i] = prev_L[i] ^ pbox_out[i];
        }

        printf("L%d: ", round + 1);
        for (int i = 0; i < 32; i++) printf("%d", L[i]);
        printf("\n");
        printf("R%d: ", round + 1);
        for (int i = 0; i < 32; i++) printf("%d", R[i]);
        printf("\n");
    }

    // ==================== STEP 5: Final Permutation ====================
    printf("\n=== STEP 5: Final Permutation ===\n");

    // Swap L16 and R16
    int temp[32];
    for (int i = 0; i < 32; i++) {
        temp[i] = L[i];
        L[i] = R[i];
        R[i] = temp[i];
    }

    // Combine L and R
    int combined[64];
    for (int i = 0; i < 32; i++) combined[i] = L[i];
    for (int i = 0; i < 32; i++) combined[i + 32] = R[i];

    // Inverse Initial Permutation (IP^-1)
    int IP_inv[64] = {
        40, 8, 48, 16, 56, 24, 64, 32,
        39, 7, 47, 15, 55, 23, 63, 31,
        38, 6, 46, 14, 54, 22, 62, 30,
        37, 5, 45, 13, 53, 21, 61, 29,
        36, 4, 44, 12, 52, 20, 60, 28,
        35, 3, 43, 11, 51, 19, 59, 27,
        34, 2, 42, 10, 50, 18, 58, 26,
        33, 1, 41, 9, 49, 17, 57, 25
    };

    int final_bits[64];
    printf("After FP: ");
    for (int i = 0; i < 64; i++) {
        final_bits[i] = combined[IP_inv[i] - 1];
        printf("%d", final_bits[i]);
        if ((i + 1) % 8 == 0) printf(" ");
    }
    printf("\n");

    // ==================== STEP 6: Convert to Plaintext ====================
    printf("\n=== STEP 6: Decrypted Plaintext ===\n");

    printf("Plaintext: ");
    for (int i = 0; i < 8; i++) {
        char ch = 0;
        for (int j = 0; j < 8; j++) {
            ch |= final_bits[i*8 + j] << (7 - j);
        }
        printf("%c", ch);
    }
    printf("\n\n");

    printf("=== DECRYPTION COMPLETE ===\n");

    return 0;
}
