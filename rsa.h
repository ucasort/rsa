#ifndef RSA_H
#define RSA_H

#include <stdint.h>
#include <stddef.h>
#include <gmp.h>

typedef struct {
    mpz_t e;
    mpz_t d; 
    mpz_t n; 
} RSA_KEY;

void rsa_gerar_chaves(RSA_KEY *key, int bits);
void rsa_cifrar(mpz_t resultado, const mpz_t msg, const RSA_KEY *key);
void rsa_decifrar(mpz_t resultado, const mpz_t cifrado, const RSA_KEY *key);
void rsa_cifrar_texto(const char *texto, const RSA_KEY *key, mpz_t *saida, size_t *tamanho);
char *rsa_decifrar_texto(mpz_t *cifrado, size_t tamanho, const RSA_KEY *key);
void rsa_free(RSA_KEY *key);

#endif