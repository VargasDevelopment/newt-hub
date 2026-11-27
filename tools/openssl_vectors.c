/* Compare fixed, synthetic vector inputs through libcrypto's public APIs. */
#include <openssl/evp.h>
#include <openssl/hpke.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(condition)                                        \
    do {                                                        \
        if (!(condition)) {                                     \
            fprintf(stderr, "vector check %d failed\n", __LINE__); \
            exit(EXIT_FAILURE);                                 \
        }                                                       \
    } while (0)

struct bytes {
    unsigned char data[1024];
    size_t len;
};

static struct bytes from_hex(const char *text)
{
    struct bytes result;
    CHECK(OPENSSL_hexstr2buf_ex(result.data, sizeof(result.data),
                              &result.len, text, '\0') == 1);
    return result;
}

static void record(struct bytes key, struct bytes nonce, struct bytes aad,
                   struct bytes plain, struct bytes combined)
{
    EVP_CIPHER *cipher = EVP_CIPHER_fetch(NULL, "AES-256-GCM-SIV", NULL);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    unsigned char output[1024];
    int size, final;
    CHECK(cipher && ctx && key.len == 32 && nonce.len == 12);
    CHECK(plain.len > 0 && aad.len > 0);
    CHECK(EVP_EncryptInit_ex2(ctx, cipher, key.data, nonce.data, NULL) == 1);
    CHECK(EVP_EncryptUpdate(ctx, NULL, &size, aad.data, (int)aad.len) == 1);
    CHECK(EVP_EncryptUpdate(ctx, output, &size, plain.data, (int)plain.len) == 1);
    CHECK(EVP_EncryptFinal_ex(ctx, output + size, &final) == 1);
    CHECK((size_t)(size + final) == plain.len);
    CHECK(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, output + plain.len) == 1);
    if (combined.len == 0) {
        for (size_t i = 0; i < plain.len + 16; i++)
            printf("%02x", output[i]);
        putchar('\n');
        EVP_CIPHER_CTX_free(ctx);
        EVP_CIPHER_free(cipher);
        return;
    }
    CHECK(combined.len == plain.len + 16);
    CHECK(memcmp(output, combined.data, combined.len) == 0);

    for (int changed = 0; changed < 2; changed++) {
        combined.data[plain.len] ^= changed;
        CHECK(EVP_DecryptInit_ex2(ctx, cipher, key.data, nonce.data, NULL) == 1);
        CHECK(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, combined.data + plain.len) == 1);
        CHECK(EVP_DecryptUpdate(ctx, NULL, &size, aad.data, (int)aad.len) == 1);
        int ok = EVP_DecryptUpdate(ctx, output, &size, combined.data, (int)plain.len)
            && EVP_DecryptFinal_ex(ctx, output + size, &final);
        CHECK(!!ok == !changed);
        if (!changed) {
            CHECK((size_t)(size + final) == plain.len);
            CHECK(memcmp(output, plain.data, plain.len) == 0);
        }
    }
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
}

static void wrap(struct bytes key, struct bytes seed, struct bytes info,
                 struct bytes aad, struct bytes plain, struct bytes enc,
                 struct bytes combined)
{
    OSSL_HPKE_SUITE suite = { OSSL_HPKE_KEM_ID_X25519,
                             OSSL_HPKE_KDF_ID_HKDF_SHA256,
                             OSSL_HPKE_AEAD_ID_AES_GCM_128 };
    EVP_PKEY *recipient = EVP_PKEY_new_raw_private_key_ex(NULL, "X25519", NULL,
                                                         key.data, key.len);
    OSSL_HPKE_CTX *sender = OSSL_HPKE_CTX_new(OSSL_HPKE_MODE_BASE, suite,
                                            OSSL_HPKE_ROLE_SENDER, NULL, NULL);
    unsigned char public[32], encapsulation[32], output[1024];
    size_t public_size = sizeof(public), enc_size = sizeof(encapsulation);
    size_t size = sizeof(output);
    CHECK(recipient && sender);
    CHECK(EVP_PKEY_get_raw_public_key(recipient, public, &public_size) == 1);
    CHECK(OSSL_HPKE_CTX_set1_ikme(sender, seed.data, seed.len) == 1);
    CHECK(OSSL_HPKE_encap(sender, encapsulation, &enc_size, public, public_size,
                          info.data, info.len) == 1);
    CHECK(OSSL_HPKE_seal(sender, output, &size, aad.data, aad.len, plain.data, plain.len) == 1);
    if (enc.len == 0) {
        for (size_t i = 0; i < enc_size; i++)
            printf("%02x", encapsulation[i]);
        putchar(' ');
        for (size_t i = 0; i < size; i++)
            printf("%02x", output[i]);
        putchar('\n');
        OSSL_HPKE_CTX_free(sender);
        EVP_PKEY_free(recipient);
        return;
    }
    CHECK(enc_size == enc.len && memcmp(encapsulation, enc.data, enc.len) == 0);
    CHECK(size == combined.len && memcmp(output, combined.data, combined.len) == 0);
    OSSL_HPKE_CTX_free(sender);

    CHECK(combined.len > 16);
    for (int changed = 0; changed < 2; changed++) {
        OSSL_HPKE_CTX *receiver = OSSL_HPKE_CTX_new(OSSL_HPKE_MODE_BASE, suite,
                                                  OSSL_HPKE_ROLE_RECEIVER, NULL, NULL);
        CHECK(receiver);
        CHECK(OSSL_HPKE_decap(receiver, enc.data, enc.len, recipient, info.data, info.len) == 1);
        combined.data[combined.len - 1] ^= changed;
        size = sizeof(output);
        int ok = OSSL_HPKE_open(receiver, output, &size, aad.data, aad.len, combined.data, combined.len);
        CHECK(!!ok == !changed);
        if (!changed) {
            CHECK(size == plain.len && memcmp(output, plain.data, plain.len) == 0);
        }
        OSSL_HPKE_CTX_free(receiver);
    }
    EVP_PKEY_free(recipient);
}

int main(int argc, char **argv)
{
    if (argc == 7 && strcmp(argv[1], "record") == 0) {
        record(from_hex(argv[2]), from_hex(argv[3]), from_hex(argv[4]),
               from_hex(argv[5]), from_hex(argv[6]));
    } else if (argc == 6 && strcmp(argv[1], "record-fixture") == 0) {
        record(from_hex(argv[2]), from_hex(argv[3]), from_hex(argv[4]),
               from_hex(argv[5]), (struct bytes){0});
    } else if (argc == 7 && strcmp(argv[1], "wrap-fixture") == 0) {
        wrap(from_hex(argv[2]), from_hex(argv[3]), from_hex(argv[4]), from_hex(argv[5]),
             from_hex(argv[6]), (struct bytes){0}, (struct bytes){0});
    } else if (argc == 9 && strcmp(argv[1], "wrap") == 0) {
        wrap(from_hex(argv[2]), from_hex(argv[3]), from_hex(argv[4]), from_hex(argv[5]),
             from_hex(argv[6]), from_hex(argv[7]), from_hex(argv[8]));
    } else {
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}
