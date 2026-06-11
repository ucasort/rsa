#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <gmp.h>
#include "rsa.h"

int main() {
    RSA_KEY key;
    rsa_gerar_chaves(&key, 1024);
    printf("Chaves geradas!\n");
    printf("e = "); mpz_out_str(stdout, 10, key.e); printf("\n");
    printf("d = "); mpz_out_str(stdout, 10, key.d); printf("\n");
    printf("n = "); mpz_out_str(stdout, 10, key.n); printf("\n\n");

    const char *original = "Ola, mundo RSA!";
    size_t tamanho = strlen(original);
    mpz_t cifrado[256];

    rsa_cifrar_texto(original, &key, cifrado, &tamanho);

    printf("Cifrado:\n");
    for (size_t i = 0; i < tamanho; i++) {
        mpz_out_str(stdout, 10, cifrado[i]);
        printf(" ");
    }
    printf("\n\n");

    char *decifrado = rsa_decifrar_texto(cifrado, tamanho, &key);

    printf("Original:  %s\n", original);
    printf("Decifrado: %s\n", decifrado);
    printf("Resultado: %s\n", strcmp(original, decifrado) == 0 ? "OK" : "ERRO");

    free(decifrado);
    rsa_free(&key);
    return 0;
}