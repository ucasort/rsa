#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <gmp.h>
#include "rsa.h"

void rsa_gerar_chaves(RSA_KEY *key, int bits) {
    mpz_t p, q, phi, tmp;
    mpz_inits(p, q, phi, tmp, NULL);
    mpz_inits(key->e, key->d, key->n, NULL);

    gmp_randstate_t state;
    gmp_randinit_mt(state);
    gmp_randseed_ui(state, time(NULL));

    // gera p e q primos de 'bits/2' bits cada
    mpz_urandomb(p, state, bits / 2);
    mpz_nextprime(p, p);

    do {
        mpz_urandomb(q, state, bits / 2);
        mpz_nextprime(q, q);
    } while (mpz_cmp(p, q) == 0);

    // n = p * q
    mpz_mul(key->n, p, q);

    // phi = (p-1) * (q-1)
    mpz_sub_ui(p, p, 1);
    mpz_sub_ui(q, q, 1);
    mpz_mul(phi, p, q);

    // e = 65537
    mpz_set_ui(key->e, 65537);

    // d = inverso de e mod phi
    mpz_invert(key->d, key->e, phi);

    mpz_clears(p, q, phi, tmp, NULL);
    gmp_randclear(state);
}

void rsa_cifrar(mpz_t resultado, const mpz_t msg, const RSA_KEY *key) {
    // resultado = msg^e mod n
    mpz_powm(resultado, msg, key->e, key->n);
}

void rsa_decifrar(mpz_t resultado, const mpz_t cifrado, const RSA_KEY *key) {
    // resultado = cifrado^d mod n
    mpz_powm(resultado, cifrado, key->d, key->n);
}

void rsa_cifrar_texto(const char *texto, const RSA_KEY *key, mpz_t *saida, size_t *tamanho) {
    *tamanho = strlen(texto);
    for (size_t i = 0; i < *tamanho; i++) {
        mpz_init(saida[i]);
        mpz_t m;
        mpz_init_set_ui(m, (unsigned char)texto[i]);
        rsa_cifrar(saida[i], m, key);
        mpz_clear(m);
    }
}

char *rsa_decifrar_texto(mpz_t *cifrado, size_t tamanho, const RSA_KEY *key) {
    char *texto = malloc(tamanho + 1);
    for (size_t i = 0; i < tamanho; i++) {
        mpz_t m;
        mpz_init(m);
        rsa_decifrar(m, cifrado[i], key);
        texto[i] = (char)mpz_get_ui(m);
        mpz_clear(m);
    }
    texto[tamanho] = '\0';
    return texto;
}

void rsa_free(RSA_KEY *key) {
    mpz_clears(key->e, key->d, key->n, NULL);
}