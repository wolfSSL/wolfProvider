/* test_mlkem.c
 *
 * Copyright (C) 2006-2026 wolfSSL Inc.
 *
 * This file is part of wolfProvider.
 *
 * wolfProvider is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * wolfProvider is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with wolfProvider. If not, see <http://www.gnu.org/licenses/>.
 */

#include "unit.h"

#include <openssl/core_names.h>
#include <openssl/param_build.h>

#ifdef WP_HAVE_MLKEM

#include <wolfssl/wolfcrypt/wc_mlkem.h>

/* Per-level metadata. */
typedef struct mlkem_test_level {
    const char* name;
    size_t pubKeySize;
    size_t privKeySize;
    size_t ctSize;
} mlkem_test_level;

static const mlkem_test_level mlkem_levels[] = {
    { "ML-KEM-512",  WC_ML_KEM_512_PUBLIC_KEY_SIZE,
        WC_ML_KEM_512_PRIVATE_KEY_SIZE, WC_ML_KEM_512_CIPHER_TEXT_SIZE },
    { "ML-KEM-768",  WC_ML_KEM_768_PUBLIC_KEY_SIZE,
        WC_ML_KEM_768_PRIVATE_KEY_SIZE, WC_ML_KEM_768_CIPHER_TEXT_SIZE },
    { "ML-KEM-1024", WC_ML_KEM_1024_PUBLIC_KEY_SIZE,
        WC_ML_KEM_1024_PRIVATE_KEY_SIZE, WC_ML_KEM_1024_CIPHER_TEXT_SIZE },
};
#define MLKEM_LEVEL_COUNT (sizeof(mlkem_levels) / sizeof(mlkem_levels[0]))


/**
 * Generate an ML-KEM key pair via wolfProvider.
 *
 * @param [in]  name  Algorithm name (e.g. "ML-KEM-512").
 * @param [out] pkey  Generated EVP_PKEY (caller frees).
 * @return  0 on success, non-zero on failure.
 */
static int wp_test_mlkem_keygen_ex(OSSL_LIB_CTX* libCtx, const char* prop,
    const char* name, EVP_PKEY** pkey)
{
    int err = 0;
    EVP_PKEY_CTX* ctx = NULL;

    ctx = EVP_PKEY_CTX_new_from_name(libCtx, name, prop);
    err = (ctx == NULL);
    if (err == 0) {
        err = EVP_PKEY_keygen_init(ctx) != 1;
    }
    if (err == 0) {
        err = EVP_PKEY_keygen(ctx, pkey) != 1;
    }
    EVP_PKEY_CTX_free(ctx);
    return err;
}

static int wp_test_mlkem_keygen(const char* name, EVP_PKEY** pkey)
{
    return wp_test_mlkem_keygen_ex(wpLibCtx, NULL, name, pkey);
}

/**
 * Extract the raw public key bytes from an ML-KEM EVP_PKEY.
 *
 * @param [in]  pkey  ML-KEM EVP_PKEY.
 * @param [out] out   Buffer for public key bytes (caller frees with OPENSSL_free).
 * @param [out] len   Length of returned key in bytes.
 * @return  0 on success, non-zero on failure.
 */
static int mlkem_get_pub(EVP_PKEY* pkey, unsigned char** out, size_t* len)
{
    int err = 0;
    size_t need = 0;

    err = EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY,
        NULL, 0, &need) != 1;
    if (err == 0) {
        *out = (unsigned char*)OPENSSL_malloc(need);
        err = (*out == NULL);
    }
    if (err == 0) {
        err = EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY,
            *out, need, len) != 1;
    }
    if (err && (*out != NULL)) {
        OPENSSL_free(*out);
        *out = NULL;
    }
    return err;
}

/**
 * Test ML-KEM key generation and that public key size matches expected.
 */
int test_mlkem_keygen(void* data)
{
    int err = 0;
    size_t i;
    EVP_PKEY* pkey1 = NULL;
    EVP_PKEY* pkey2 = NULL;
    unsigned char* pub1 = NULL;
    unsigned char* pub2 = NULL;
    size_t pub1Len = 0;
    size_t pub2Len = 0;

    (void)data;

    for (i = 0; (err == 0) && (i < MLKEM_LEVEL_COUNT); i++) {
        const mlkem_test_level* lvl = &mlkem_levels[i];
        PRINT_MSG("Keygen %s", lvl->name);

        err = wp_test_mlkem_keygen(lvl->name, &pkey1);
        if (err == 0) {
            err = wp_test_mlkem_keygen(lvl->name, &pkey2);
        }
        if (err == 0) {
            err = mlkem_get_pub(pkey1, &pub1, &pub1Len);
        }
        if (err == 0) {
            err = mlkem_get_pub(pkey2, &pub2, &pub2Len);
        }
        if (err == 0) {
            err = (pub1Len != lvl->pubKeySize);
            if (err) {
                PRINT_ERR_MSG("Unexpected pub key size: %zu vs %zu",
                    pub1Len, lvl->pubKeySize);
            }
        }
        if (err == 0) {
            err = (memcmp(pub1, pub2, pub1Len) == 0);
            if (err) {
                PRINT_ERR_MSG("Two keygens produced identical public keys");
            }
        }

        OPENSSL_free(pub1); pub1 = NULL;
        OPENSSL_free(pub2); pub2 = NULL;
        EVP_PKEY_free(pkey1); pkey1 = NULL;
        EVP_PKEY_free(pkey2); pkey2 = NULL;
    }

    return err;
}

/**
 * Test ML-KEM raw key import/export round-trip.
 *
 * For each level: keygen, read both pub and priv as key parameters,
 * import into a fresh EVP_PKEY via EVP_PKEY_fromdata, re-export, and verify
 * the bytes match exactly. Proves the OSSL_PARAM marshaling for raw keys is
 * lossless in both directions.
 * Also import the public key with private-key selection.
 */
int test_mlkem_import_export_roundtrip(void* data)
{
    int err = 0;
    size_t i;
    EVP_PKEY* k1 = NULL;
    EVP_PKEY* k2 = NULL;
    EVP_PKEY* k3 = NULL;
    EVP_PKEY_CTX* ctx = NULL;
    OSSL_PARAM* params = NULL;
    OSSL_PARAM pubParams[2];
    unsigned char* pub1 = NULL;
    unsigned char* pub2 = NULL;
    unsigned char* pub3 = NULL;
    unsigned char* priv1 = NULL;
    unsigned char* priv2 = NULL;
    size_t pub1Len = 0, pub2Len = 0, pub3Len = 0;
    size_t priv1Len = 0, priv2Len = 0;

    (void)data;

    for (i = 0; (err == 0) && (i < MLKEM_LEVEL_COUNT); i++) {
        const mlkem_test_level* lvl = &mlkem_levels[i];
        PRINT_MSG("Import/export roundtrip %s", lvl->name);

        err = wp_test_mlkem_keygen(lvl->name, &k1);
        if (err == 0) {
            err = mlkem_get_pub(k1, &pub1, &pub1Len);
        }
        if (err == 0) {
            err = EVP_PKEY_get_octet_string_param(k1, OSSL_PKEY_PARAM_PRIV_KEY,
                NULL, 0, &priv1Len) != 1;
        }
        if (err == 0) {
            priv1 = (unsigned char*)OPENSSL_malloc(priv1Len);
            err = (priv1 == NULL);
        }
        if (err == 0) {
            err = EVP_PKEY_get_octet_string_param(k1, OSSL_PKEY_PARAM_PRIV_KEY,
                priv1, priv1Len, &priv1Len) != 1;
        }

        if (err == 0) {
            ctx = EVP_PKEY_CTX_new_from_name(wpLibCtx, lvl->name, NULL);
            err = (ctx == NULL) || EVP_PKEY_fromdata_init(ctx) != 1;
        }
        if (err == 0) {
            OSSL_PARAM_BLD* bld = OSSL_PARAM_BLD_new();
            err = (bld == NULL)
                || OSSL_PARAM_BLD_push_octet_string(bld,
                    OSSL_PKEY_PARAM_PUB_KEY, pub1, pub1Len) != 1
                || OSSL_PARAM_BLD_push_octet_string(bld,
                    OSSL_PKEY_PARAM_PRIV_KEY, priv1, priv1Len) != 1;
            if (err == 0) {
                params = OSSL_PARAM_BLD_to_param(bld);
                err = (params == NULL);
            }
            OSSL_PARAM_BLD_free(bld);
        }
        if (err == 0) {
            err = EVP_PKEY_fromdata(ctx, &k2, EVP_PKEY_KEYPAIR, params) != 1;
        }
        if (err == 0) {
            err = mlkem_get_pub(k2, &pub2, &pub2Len);
        }
        if (err == 0) {
            err = EVP_PKEY_get_octet_string_param(k2, OSSL_PKEY_PARAM_PRIV_KEY,
                NULL, 0, &priv2Len) != 1;
        }
        if (err == 0) {
            priv2 = (unsigned char*)OPENSSL_malloc(priv2Len);
            err = (priv2 == NULL);
        }
        if (err == 0) {
            err = EVP_PKEY_get_octet_string_param(k2, OSSL_PKEY_PARAM_PRIV_KEY,
                priv2, priv2Len, &priv2Len) != 1;
        }
        if (err == 0) {
            err = (pub1Len != pub2Len) ||
                (memcmp(pub1, pub2, pub1Len) != 0);
            if (err) PRINT_ERR_MSG("Public key roundtrip mismatch");
        }
        if (err == 0) {
            err = (priv1Len != priv2Len) ||
                (memcmp(priv1, priv2, priv1Len) != 0);
            if (err) PRINT_ERR_MSG("Private key roundtrip mismatch");
        }
        if (err == 0) {
            const int selection = OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS |
                OSSL_KEYMGMT_SELECT_PRIVATE_KEY;
            const OSSL_PARAM* types = EVP_PKEY_fromdata_settable(ctx, selection);

            pubParams[0] = OSSL_PARAM_construct_octet_string(
                OSSL_PKEY_PARAM_PUB_KEY, pub1, pub1Len);
            pubParams[1] = OSSL_PARAM_construct_end();
            err = (OSSL_PARAM_locate_const(types, OSSL_PKEY_PARAM_PUB_KEY) ==
                NULL) || (OSSL_PARAM_locate_const(types,
                OSSL_PKEY_PARAM_PRIV_KEY) == NULL) ||
                (EVP_PKEY_fromdata_init(ctx) != 1) ||
                (EVP_PKEY_fromdata(ctx, &k3, selection, pubParams) != 1);
            if (err) PRINT_ERR_MSG("Public key import failed");
        }
        if (err == 0) {
            err = mlkem_get_pub(k3, &pub3, &pub3Len);
        }
        if (err == 0) {
            err = (pub1Len != pub3Len) ||
                (memcmp(pub1, pub3, pub1Len) != 0);
            if (err) PRINT_ERR_MSG("Imported public key mismatch");
        }

        OPENSSL_free(pub1); pub1 = NULL;
        OPENSSL_free(pub2); pub2 = NULL;
        OPENSSL_free(pub3); pub3 = NULL;
        OPENSSL_clear_free(priv1, priv1Len); priv1 = NULL; priv1Len = 0;
        OPENSSL_clear_free(priv2, priv2Len); priv2 = NULL; priv2Len = 0;
        OSSL_PARAM_free(params); params = NULL;
        EVP_PKEY_CTX_free(ctx); ctx = NULL;
        EVP_PKEY_free(k1); k1 = NULL;
        EVP_PKEY_free(k2); k2 = NULL;
        EVP_PKEY_free(k3); k3 = NULL;
    }
    return err;
}

/**
 * Test ML-KEM encapsulate / decapsulate round trip via EVP_PKEY API.
 */
int test_mlkem_encap_decap(void* data)
{
    int err = 0;
    size_t i;
    EVP_PKEY* pkey = NULL;
    EVP_PKEY_CTX* ectx = NULL;
    EVP_PKEY_CTX* dctx = NULL;
    unsigned char* ct = NULL;
    unsigned char* ss1 = NULL;
    unsigned char* ss2 = NULL;
    size_t ctLen = 0;
    size_t ss1Len = 0;
    size_t ss2Len = 0;

    (void)data;

    for (i = 0; (err == 0) && (i < MLKEM_LEVEL_COUNT); i++) {
        const mlkem_test_level* lvl = &mlkem_levels[i];
        PRINT_MSG("Encap/Decap %s", lvl->name);

        err = wp_test_mlkem_keygen(lvl->name, &pkey);

        if (err == 0) {
            ectx = EVP_PKEY_CTX_new_from_pkey(wpLibCtx, pkey, NULL);
            err = (ectx == NULL);
        }
        if (err == 0) {
            err = EVP_PKEY_encapsulate_init(ectx, NULL) != 1;
        }
        if (err == 0) {
            err = EVP_PKEY_encapsulate(ectx, NULL, &ctLen, NULL, &ss1Len) != 1;
        }
        if (err == 0) {
            err = (ctLen != lvl->ctSize) || (ss1Len != 32);
        }
        if (err == 0) {
            ct = (unsigned char*)OPENSSL_malloc(ctLen);
            ss1 = (unsigned char*)OPENSSL_malloc(ss1Len);
            ss2 = (unsigned char*)OPENSSL_malloc(ss1Len);
            err = (ct == NULL) || (ss1 == NULL) || (ss2 == NULL);
        }
        if (err == 0) {
            err = EVP_PKEY_encapsulate(ectx, ct, &ctLen, ss1, &ss1Len) != 1;
        }

        if (err == 0) {
            dctx = EVP_PKEY_CTX_new_from_pkey(wpLibCtx, pkey, NULL);
            err = (dctx == NULL);
        }
        if (err == 0) {
            err = EVP_PKEY_decapsulate_init(dctx, NULL) != 1;
        }
        if (err == 0) {
            ss2Len = ss1Len;
            err = EVP_PKEY_decapsulate(dctx, ss2, &ss2Len, ct, ctLen) != 1;
        }
        if (err == 0) {
            err = (ss1Len != ss2Len) || (memcmp(ss1, ss2, ss1Len) != 0);
            if (err) {
                PRINT_ERR_MSG("Shared secrets do not match");
            }
        }

        OPENSSL_free(ct); ct = NULL;
        OPENSSL_free(ss1); ss1 = NULL;
        OPENSSL_free(ss2); ss2 = NULL;
        EVP_PKEY_CTX_free(ectx); ectx = NULL;
        EVP_PKEY_CTX_free(dctx); dctx = NULL;
        EVP_PKEY_free(pkey); pkey = NULL;
    }

    return err;
}

typedef struct mlkem_null_result {
    int rc;
    size_t ctLen;
    size_t secretLen;
} mlkem_null_result;

static int mlkem_null_results(OSSL_LIB_CTX* libCtx, const char* prop,
    const mlkem_test_level* level, mlkem_null_result results[3])
{
    int err = 0;
    EVP_PKEY* pkey = NULL;
    EVP_PKEY_CTX* ectx = NULL;
    EVP_PKEY_CTX* dctx = NULL;
    unsigned char ct[WC_ML_KEM_1024_CIPHER_TEXT_SIZE] = { 0 };
    unsigned char secret[32] = { 0 };
    size_t ctLen = sizeof(ct);
    size_t secretLen = sizeof(secret);

    err = wp_test_mlkem_keygen_ex(libCtx, prop, level->name, &pkey);
    if (err == 0) {
        ectx = EVP_PKEY_CTX_new_from_pkey(libCtx, pkey, prop);
        err = (ectx == NULL) ||
            (EVP_PKEY_encapsulate_init(ectx, NULL) != 1);
    }
    if (err == 0) {
        results[0].rc = EVP_PKEY_encapsulate(ectx, NULL, &ctLen, secret,
            &secretLen);
        results[0].ctLen = ctLen;
        results[0].secretLen = secretLen;
        ctLen = sizeof(ct);
        secretLen = sizeof(secret);
        results[1].rc = EVP_PKEY_encapsulate(ectx, ct, &ctLen, NULL,
            &secretLen);
        results[1].ctLen = ctLen;
        results[1].secretLen = secretLen;
    }
    if (err == 0) {
        dctx = EVP_PKEY_CTX_new_from_pkey(libCtx, pkey, prop);
        err = (dctx == NULL) ||
            (EVP_PKEY_decapsulate_init(dctx, NULL) != 1);
    }
    if (err == 0) {
        ctLen = level->ctSize;
        secretLen = sizeof(secret);
        results[2].rc = EVP_PKEY_decapsulate(dctx, secret, &secretLen, NULL,
            ctLen);
        results[2].ctLen = ctLen;
        results[2].secretLen = secretLen;
    }

    EVP_PKEY_CTX_free(ectx);
    EVP_PKEY_CTX_free(dctx);
    EVP_PKEY_free(pkey);
    return err;
}

/* Compare wolfProvider NULL handling directly with the OpenSSL provider. */
int test_mlkem_mixed_null(void* data)
{
    int err = 0;
    size_t i;

    (void)data;
    for (i = 0; (err == 0) && (i < MLKEM_LEVEL_COUNT); i++) {
        mlkem_null_result osslResults[3] = { { 0 } };
        mlkem_null_result wpResults[3] = { { 0 } };
        size_t j;

        PRINT_MSG("Mixed-NULL A/B %s", mlkem_levels[i].name);
        err = mlkem_null_results(osslLibCtx, "provider=default",
            &mlkem_levels[i], osslResults);
        if (err == 0) {
            err = mlkem_null_results(wpLibCtx, NULL, &mlkem_levels[i],
                wpResults);
        }
        if (err == 0 && ((osslResults[0].rc != 1) ||
                (osslResults[1].rc != 0) || (osslResults[2].rc != 0))) {
            PRINT_ERR_MSG("Unexpected OpenSSL NULL handling: %d, %d, %d",
                osslResults[0].rc, osslResults[1].rc, osslResults[2].rc);
            err = 1;
        }
        if (err == 0 && ((osslResults[0].ctLen != mlkem_levels[i].ctSize) ||
                (osslResults[0].secretLen != 32))) {
            PRINT_ERR_MSG("Unexpected OpenSSL size query: ct=%zu, secret=%zu",
                osslResults[0].ctLen, osslResults[0].secretLen);
            err = 1;
        }
        for (j = 0; (err == 0) && (j < 3); j++) {
            if ((osslResults[j].rc != wpResults[j].rc) ||
                    (osslResults[j].ctLen != wpResults[j].ctLen) ||
                    (osslResults[j].secretLen != wpResults[j].secretLen)) {
                PRINT_ERR_MSG("wolfProvider differs from OpenSSL call %zu: "
                    "rc=%d/%d, ct=%zu/%zu, secret=%zu/%zu", j,
                    wpResults[j].rc, osslResults[j].rc,
                    wpResults[j].ctLen, osslResults[j].ctLen,
                    wpResults[j].secretLen, osslResults[j].secretLen);
                err = 1;
            }
        }
    }
    return err;
}

/**
 * Test ML-KEM decapsulate of a tampered ciphertext: must still succeed and
 * yield a different shared secret (implicit rejection).
 */
int test_mlkem_decap_tampered_ct(void* data)
{
    int err = 0;
    size_t i;
    EVP_PKEY* pkey = NULL;
    EVP_PKEY_CTX* ectx = NULL;
    EVP_PKEY_CTX* dctx = NULL;
    unsigned char* ct = NULL;
    unsigned char ss1[32];
    unsigned char ss2[32];
    size_t ctLen = 0;
    size_t ss1Len = sizeof(ss1);
    size_t ss2Len = sizeof(ss2);

    (void)data;

    for (i = 0; (err == 0) && (i < MLKEM_LEVEL_COUNT); i++) {
        const mlkem_test_level* lvl = &mlkem_levels[i];
        PRINT_MSG("Decap tampered ct %s", lvl->name);

        err = wp_test_mlkem_keygen(lvl->name, &pkey);
        if (err == 0) {
            ectx = EVP_PKEY_CTX_new_from_pkey(wpLibCtx, pkey, NULL);
            err = (ectx == NULL);
        }
        if (err == 0) {
            err = EVP_PKEY_encapsulate_init(ectx, NULL) != 1;
        }
        if (err == 0) {
            ctLen = lvl->ctSize;
            ct = (unsigned char*)OPENSSL_malloc(ctLen);
            err = (ct == NULL);
        }
        if (err == 0) {
            ss1Len = sizeof(ss1);
            err = EVP_PKEY_encapsulate(ectx, ct, &ctLen, ss1, &ss1Len) != 1;
        }
        if (err == 0) {
            ct[0] ^= 0x01;
            dctx = EVP_PKEY_CTX_new_from_pkey(wpLibCtx, pkey, NULL);
            err = (dctx == NULL);
        }
        if (err == 0) {
            err = EVP_PKEY_decapsulate_init(dctx, NULL) != 1;
        }
        if (err == 0) {
            ss2Len = sizeof(ss2);
            err = EVP_PKEY_decapsulate(dctx, ss2, &ss2Len, ct, ctLen) != 1;
            if (err) {
                PRINT_ERR_MSG("Decap of tampered ct should return implicit "
                    "secret, not fail");
            }
        }
        if (err == 0) {
            err = (ss1Len == ss2Len) &&
                (memcmp(ss1, ss2, ss1Len) == 0);
            if (err) {
                PRINT_ERR_MSG("Tampered ct produced original shared secret");
            }
        }

        OPENSSL_free(ct); ct = NULL;
        EVP_PKEY_CTX_free(ectx); ectx = NULL;
        EVP_PKEY_CTX_free(dctx); dctx = NULL;
        EVP_PKEY_free(pkey); pkey = NULL;
    }

    return err;
}

/**
 * Test ML-KEM decapsulate with a different key: produces a different secret.
 */
int test_mlkem_decap_wrong_key(void* data)
{
    int err = 0;
    size_t i;
    EVP_PKEY* keyA = NULL;
    EVP_PKEY* keyB = NULL;
    EVP_PKEY_CTX* ectx = NULL;
    EVP_PKEY_CTX* dctx = NULL;
    unsigned char* ct = NULL;
    unsigned char ss1[32];
    unsigned char ss2[32];
    size_t ctLen = 0;
    size_t ss1Len = sizeof(ss1);
    size_t ss2Len = sizeof(ss2);

    (void)data;

    for (i = 0; (err == 0) && (i < MLKEM_LEVEL_COUNT); i++) {
        const mlkem_test_level* lvl = &mlkem_levels[i];
        PRINT_MSG("Decap wrong key %s", lvl->name);

        err = wp_test_mlkem_keygen(lvl->name, &keyA);
        if (err == 0) {
            err = wp_test_mlkem_keygen(lvl->name, &keyB);
        }
        if (err == 0) {
            ectx = EVP_PKEY_CTX_new_from_pkey(wpLibCtx, keyA, NULL);
            err = (ectx == NULL);
        }
        if (err == 0) {
            err = EVP_PKEY_encapsulate_init(ectx, NULL) != 1;
        }
        if (err == 0) {
            ctLen = lvl->ctSize;
            ct = (unsigned char*)OPENSSL_malloc(ctLen);
            err = (ct == NULL);
        }
        if (err == 0) {
            ss1Len = sizeof(ss1);
            err = EVP_PKEY_encapsulate(ectx, ct, &ctLen, ss1, &ss1Len) != 1;
        }
        if (err == 0) {
            dctx = EVP_PKEY_CTX_new_from_pkey(wpLibCtx, keyB, NULL);
            err = (dctx == NULL);
        }
        if (err == 0) {
            err = EVP_PKEY_decapsulate_init(dctx, NULL) != 1;
        }
        if (err == 0) {
            ss2Len = sizeof(ss2);
            err = EVP_PKEY_decapsulate(dctx, ss2, &ss2Len, ct, ctLen) != 1;
        }
        if (err == 0) {
            err = (memcmp(ss1, ss2, ss1Len) == 0);
            if (err) {
                PRINT_ERR_MSG("Wrong-key decap produced matching secret");
            }
        }

        OPENSSL_free(ct); ct = NULL;
        EVP_PKEY_CTX_free(ectx); ectx = NULL;
        EVP_PKEY_CTX_free(dctx); dctx = NULL;
        EVP_PKEY_free(keyA); keyA = NULL;
        EVP_PKEY_free(keyB); keyB = NULL;
    }

    return err;
}

/* EVP_PKEY_dup roundtrip: dup pub must equal original pub, and an encap
 * with the dup must decap correctly with the original. */
int test_mlkem_dup(void* data)
{
    int err = 0;
    size_t i;
    EVP_PKEY* k = NULL;
    EVP_PKEY* d = NULL;
    EVP_PKEY_CTX* ectx = NULL;
    EVP_PKEY_CTX* dctx = NULL;
    unsigned char* pub1 = NULL;
    unsigned char* pub2 = NULL;
    size_t pub1Len = 0;
    size_t pub2Len = 0;
    unsigned char* ct = NULL;
    size_t ctLen = 0;
    unsigned char ss1[32];
    unsigned char ss2[32];
    size_t ss1Len;
    size_t ss2Len;

    (void)data;
    for (i = 0; (err == 0) && (i < MLKEM_LEVEL_COUNT); i++) {
        const mlkem_test_level* lvl = &mlkem_levels[i];
        PRINT_MSG("Dup %s", lvl->name);

        err = wp_test_mlkem_keygen(lvl->name, &k);
        if (err == 0) {
            d = EVP_PKEY_dup(k);
            err = (d == NULL);
        }
        if (err == 0) {
            err = EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_PUB_KEY,
                NULL, 0, &pub1Len) != 1;
        }
        if (err == 0) {
            pub1 = (unsigned char*)OPENSSL_malloc(pub1Len);
            err = (pub1 == NULL) || EVP_PKEY_get_octet_string_param(k,
                OSSL_PKEY_PARAM_PUB_KEY, pub1, pub1Len, &pub1Len) != 1;
        }
        if (err == 0) {
            err = EVP_PKEY_get_octet_string_param(d, OSSL_PKEY_PARAM_PUB_KEY,
                NULL, 0, &pub2Len) != 1;
        }
        if (err == 0) {
            pub2 = (unsigned char*)OPENSSL_malloc(pub2Len);
            err = (pub2 == NULL) || EVP_PKEY_get_octet_string_param(d,
                OSSL_PKEY_PARAM_PUB_KEY, pub2, pub2Len, &pub2Len) != 1;
        }
        if (err == 0) {
            err = (pub1Len != pub2Len) || (memcmp(pub1, pub2, pub1Len) != 0);
            if (err) PRINT_ERR_MSG("Dup pub byte mismatch");
        }
        if (err == 0) {
            ectx = EVP_PKEY_CTX_new_from_pkey(wpLibCtx, d, NULL);
            err = (ectx == NULL) || (EVP_PKEY_encapsulate_init(ectx, NULL) != 1);
        }
        if (err == 0) {
            ctLen = 0;
            ss1Len = 0;
            err = EVP_PKEY_encapsulate(ectx, NULL, &ctLen, NULL, &ss1Len) != 1;
        }
        if (err == 0) {
            ct = (unsigned char*)OPENSSL_malloc(ctLen);
            err = (ct == NULL);
        }
        if (err == 0) {
            ss1Len = sizeof(ss1);
            err = EVP_PKEY_encapsulate(ectx, ct, &ctLen, ss1, &ss1Len) != 1;
        }
        if (err == 0) {
            dctx = EVP_PKEY_CTX_new_from_pkey(wpLibCtx, k, NULL);
            err = (dctx == NULL) || (EVP_PKEY_decapsulate_init(dctx, NULL) != 1);
        }
        if (err == 0) {
            ss2Len = sizeof(ss2);
            err = EVP_PKEY_decapsulate(dctx, ss2, &ss2Len, ct, ctLen) != 1;
        }
        if (err == 0) {
            err = (ss1Len != ss2Len) || (memcmp(ss1, ss2, ss1Len) != 0);
            if (err) PRINT_ERR_MSG("Dup secret mismatch");
        }

        OPENSSL_free(pub1); pub1 = NULL; pub1Len = 0;
        OPENSSL_free(pub2); pub2 = NULL; pub2Len = 0;
        OPENSSL_free(ct); ct = NULL;
        EVP_PKEY_CTX_free(ectx); ectx = NULL;
        EVP_PKEY_CTX_free(dctx); dctx = NULL;
        EVP_PKEY_free(d); d = NULL;
        EVP_PKEY_free(k); k = NULL;
    }
    return err;
}

/* EVP_PKEY_eq: self == 1; distinct keys != 1; cross-level != 1. The non-self
 * pairs can return 0 or -1 (type mismatch) so accept any "not equal". */
int test_mlkem_match(void* data)
{
    int err = 0;
    size_t i;
    EVP_PKEY* k1 = NULL;
    EVP_PKEY* k2 = NULL;
    EVP_PKEY* k3 = NULL;

    (void)data;
    for (i = 0; (err == 0) && (i < MLKEM_LEVEL_COUNT); i++) {
        PRINT_MSG("Match %s", mlkem_levels[i].name);

        err = wp_test_mlkem_keygen(mlkem_levels[i].name, &k1);
        if (err == 0) {
            err = wp_test_mlkem_keygen(mlkem_levels[i].name, &k2);
        }
        if (err == 0) {
            err = EVP_PKEY_eq(k1, k1) != 1;
            if (err) PRINT_ERR_MSG("Self-eq failed");
        }
        if (err == 0) {
            err = EVP_PKEY_eq(k1, k2) == 1;
            if (err) PRINT_ERR_MSG("Distinct keys reported equal");
        }
        if ((err == 0) && (i + 1 < MLKEM_LEVEL_COUNT)) {
            err = wp_test_mlkem_keygen(mlkem_levels[i + 1].name, &k3);
            if (err == 0) {
                err = EVP_PKEY_eq(k1, k3) == 1;
                if (err) PRINT_ERR_MSG("Cross-level keys reported equal");
            }
            EVP_PKEY_free(k3); k3 = NULL;
        }
        EVP_PKEY_free(k1); k1 = NULL;
        EVP_PKEY_free(k2); k2 = NULL;
    }
    return err;
}

/* Decapsulate with out=NULL must return 1 and *outLen == 32. OpenSSL's wrapper
 * requires a valid ciphertext even on the size-query path, so encap first. */
int test_mlkem_decap_size_query(void* data)
{
    int err = 0;
    size_t i;
    EVP_PKEY* k = NULL;
    EVP_PKEY_CTX* ectx = NULL;
    EVP_PKEY_CTX* dctx = NULL;
    unsigned char* ct = NULL;
    size_t ctLen = 0;
    unsigned char ss[32];
    size_t ssLen;

    (void)data;
    for (i = 0; (err == 0) && (i < MLKEM_LEVEL_COUNT); i++) {
        PRINT_MSG("Decap size-query %s", mlkem_levels[i].name);

        err = wp_test_mlkem_keygen(mlkem_levels[i].name, &k);
        if (err == 0) {
            ectx = EVP_PKEY_CTX_new_from_pkey(wpLibCtx, k, NULL);
            err = (ectx == NULL) || (EVP_PKEY_encapsulate_init(ectx, NULL) != 1);
        }
        if (err == 0) {
            ctLen = 0;
            ssLen = 0;
            err = EVP_PKEY_encapsulate(ectx, NULL, &ctLen, NULL, &ssLen) != 1;
        }
        if (err == 0) {
            ct = (unsigned char*)OPENSSL_malloc(ctLen);
            err = (ct == NULL);
        }
        if (err == 0) {
            ssLen = sizeof(ss);
            err = EVP_PKEY_encapsulate(ectx, ct, &ctLen, ss, &ssLen) != 1;
        }
        if (err == 0) {
            dctx = EVP_PKEY_CTX_new_from_pkey(wpLibCtx, k, NULL);
            err = (dctx == NULL) || (EVP_PKEY_decapsulate_init(dctx, NULL) != 1);
        }
        if (err == 0) {
            ssLen = 0;
            err = EVP_PKEY_decapsulate(dctx, NULL, &ssLen, ct, ctLen) != 1;
        }
        if (err == 0) {
            err = (ssLen != 32);
            if (err) PRINT_ERR_MSG("Decap size-query returned %zu", ssLen);
        }
        OPENSSL_free(ct); ct = NULL;
        EVP_PKEY_CTX_free(ectx); ectx = NULL;
        EVP_PKEY_CTX_free(dctx); dctx = NULL;
        EVP_PKEY_free(k); k = NULL;
    }
    return err;
}

/* BITS / SECURITY_BITS / MAX_SIZE getters. */
int test_mlkem_get_params(void* data)
{
    /* FIPS 203: 512 -> 128 sec bits, 768 -> 192, 1024 -> 256 */
    static const int secBits[] = { 128, 192, 256 };
    int err = 0;
    size_t i;
    EVP_PKEY* k = NULL;

    (void)data;
    for (i = 0; (err == 0) && (i < MLKEM_LEVEL_COUNT); i++) {
        const mlkem_test_level* lvl = &mlkem_levels[i];
        PRINT_MSG("Params %s", lvl->name);

        err = wp_test_mlkem_keygen(lvl->name, &k);
        if (err == 0) {
            err = EVP_PKEY_get_bits(k) != (int)(lvl->pubKeySize * 8);
            if (err) PRINT_ERR_MSG("Wrong BITS");
        }
        if (err == 0) {
            err = EVP_PKEY_get_security_bits(k) != secBits[i];
            if (err) PRINT_ERR_MSG("Wrong SECURITY_BITS");
        }
        if (err == 0) {
            err = EVP_PKEY_get_size(k) != (int)lvl->ctSize;
            if (err) PRINT_ERR_MSG("Wrong MAX_SIZE");
        }
        EVP_PKEY_free(k); k = NULL;
    }
    return err;
}

/* Negative: import priv + mutated pub. Expect fromdata to FAIL. */
int test_mlkem_import_mismatched_pubpriv(void* data)
{
    int err = 0;
    size_t i;
    EVP_PKEY* k = NULL;
    EVP_PKEY* k2 = NULL;
    EVP_PKEY_CTX* ctx = NULL;
    OSSL_PARAM* params = NULL;
    OSSL_PARAM_BLD* bld;
    unsigned char* pub = NULL;
    unsigned char* priv = NULL;
    size_t pubLen = 0;
    size_t privLen = 0;
    int rc;

    (void)data;
    for (i = 0; (err == 0) && (i < MLKEM_LEVEL_COUNT); i++) {
        const mlkem_test_level* lvl = &mlkem_levels[i];
        PRINT_MSG("Mismatched pub/priv %s", lvl->name);

        err = wp_test_mlkem_keygen(lvl->name, &k);
        if (err == 0) {
            err = EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_PUB_KEY,
                NULL, 0, &pubLen) != 1;
        }
        if (err == 0) {
            pub = (unsigned char*)OPENSSL_malloc(pubLen);
            err = (pub == NULL) || EVP_PKEY_get_octet_string_param(k,
                OSSL_PKEY_PARAM_PUB_KEY, pub, pubLen, &pubLen) != 1;
        }
        if (err == 0) {
            err = EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_PRIV_KEY,
                NULL, 0, &privLen) != 1;
        }
        if (err == 0) {
            priv = (unsigned char*)OPENSSL_malloc(privLen);
            err = (priv == NULL) || EVP_PKEY_get_octet_string_param(k,
                OSSL_PKEY_PARAM_PRIV_KEY, priv, privLen, &privLen) != 1;
        }
        if (err == 0) {
            pub[0] ^= 0x01;
        }
        if (err == 0) {
            ctx = EVP_PKEY_CTX_new_from_name(wpLibCtx, lvl->name, NULL);
            err = (ctx == NULL) || (EVP_PKEY_fromdata_init(ctx) != 1);
        }
        if (err == 0) {
            bld = OSSL_PARAM_BLD_new();
            err = (bld == NULL)
                || OSSL_PARAM_BLD_push_octet_string(bld,
                    OSSL_PKEY_PARAM_PUB_KEY, pub, pubLen) != 1
                || OSSL_PARAM_BLD_push_octet_string(bld,
                    OSSL_PKEY_PARAM_PRIV_KEY, priv, privLen) != 1;
            if (err == 0) {
                params = OSSL_PARAM_BLD_to_param(bld);
                err = (params == NULL);
            }
            OSSL_PARAM_BLD_free(bld);
        }
        if (err == 0) {
            rc = EVP_PKEY_fromdata(ctx, &k2, EVP_PKEY_KEYPAIR, params);
            err = (rc == 1);
            if (err) PRINT_ERR_MSG("Mismatched import succeeded");
        }

        OPENSSL_free(pub); pub = NULL; pubLen = 0;
        OPENSSL_clear_free(priv, privLen); priv = NULL; privLen = 0;
        OSSL_PARAM_free(params); params = NULL;
        EVP_PKEY_CTX_free(ctx); ctx = NULL;
        EVP_PKEY_free(k); k = NULL;
        EVP_PKEY_free(k2); k2 = NULL;
    }
    return err;
}

/* Hybrid (ML-KEM + classical) groups exercised as a KEM end to end. */
static const char* const mlx_names[] = {
#ifdef WP_HAVE_X25519
    "X25519MLKEM768",
#endif
    "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024",
};
#define MLX_NAME_COUNT (sizeof(mlx_names) / sizeof(mlx_names[0]))

/* Generate a hybrid key pair via wolfProvider. */
static int wp_test_mlx_keygen(const char* name, EVP_PKEY** pkey)
{
    int err = 0;
    EVP_PKEY_CTX* ctx = NULL;

    ctx = EVP_PKEY_CTX_new_from_name(wpLibCtx, name, NULL);
    err = (ctx == NULL);
    if (err == 0) {
        err = EVP_PKEY_keygen_init(ctx) != 1;
    }
    if (err == 0) {
        err = EVP_PKEY_keygen(ctx, pkey) != 1;
    }
    EVP_PKEY_CTX_free(ctx);
    return err;
}

/* Encapsulate / decapsulate round trip for the hybrid groups. */
int test_mlx_encap_decap(void* data)
{
    int err = 0;
    size_t i;
    EVP_PKEY* pkey = NULL;
    EVP_PKEY_CTX* ectx = NULL;
    EVP_PKEY_CTX* dctx = NULL;
    unsigned char* ct = NULL;
    unsigned char* ss1 = NULL;
    unsigned char* ss2 = NULL;
    size_t ctLen = 0;
    size_t ss1Len = 0;
    size_t ss2Len = 0;

    (void)data;

    for (i = 0; (err == 0) && (i < MLX_NAME_COUNT); i++) {
        const char* name = mlx_names[i];
        PRINT_MSG("Encap/Decap %s", name);

        err = wp_test_mlx_keygen(name, &pkey);

        if (err == 0) {
            ectx = EVP_PKEY_CTX_new_from_pkey(wpLibCtx, pkey, NULL);
            err = (ectx == NULL);
        }
        if (err == 0) {
            err = EVP_PKEY_encapsulate_init(ectx, NULL) != 1;
        }
        if (err == 0) {
            err = EVP_PKEY_encapsulate(ectx, NULL, &ctLen, NULL, &ss1Len) != 1;
        }
        if (err == 0) {
            err = (ctLen == 0) || (ss1Len == 0);
        }
        if (err == 0) {
            ct = (unsigned char*)OPENSSL_malloc(ctLen);
            ss1 = (unsigned char*)OPENSSL_malloc(ss1Len);
            ss2 = (unsigned char*)OPENSSL_malloc(ss1Len);
            err = (ct == NULL) || (ss1 == NULL) || (ss2 == NULL);
        }
        if (err == 0) {
            err = EVP_PKEY_encapsulate(ectx, ct, &ctLen, ss1, &ss1Len) != 1;
        }

        if (err == 0) {
            dctx = EVP_PKEY_CTX_new_from_pkey(wpLibCtx, pkey, NULL);
            err = (dctx == NULL);
        }
        if (err == 0) {
            err = EVP_PKEY_decapsulate_init(dctx, NULL) != 1;
        }
        if (err == 0) {
            ss2Len = ss1Len;
            err = EVP_PKEY_decapsulate(dctx, ss2, &ss2Len, ct, ctLen) != 1;
        }
        if (err == 0) {
            err = (ss1Len != ss2Len) || (memcmp(ss1, ss2, ss1Len) != 0);
            if (err) {
                PRINT_ERR_MSG("Shared secrets do not match");
            }
        }

        OPENSSL_free(ct); ct = NULL;
        OPENSSL_free(ss1); ss1 = NULL;
        OPENSSL_free(ss2); ss2 = NULL;
        EVP_PKEY_CTX_free(ectx); ectx = NULL;
        EVP_PKEY_CTX_free(dctx); dctx = NULL;
        EVP_PKEY_free(pkey); pkey = NULL;
        ctLen = 0; ss1Len = 0; ss2Len = 0;
    }

    return err;
}

/* EVP_PKEY_dup roundtrip for the hybrid groups. */
int test_mlx_dup(void* data)
{
    int err = 0;
    size_t i;
    EVP_PKEY* k = NULL;
    EVP_PKEY* d = NULL;
    EVP_PKEY_CTX* ectx = NULL;
    EVP_PKEY_CTX* dctx = NULL;
    unsigned char* pub1 = NULL;
    unsigned char* pub2 = NULL;
    unsigned char* ct = NULL;
    unsigned char* ss1 = NULL;
    unsigned char* ss2 = NULL;
    unsigned char* ss3 = NULL;
    size_t pub1Len = 0;
    size_t pub2Len = 0;
    size_t ctLen = 0;
    size_t ss1Len = 0;
    size_t ss2Len = 0;
    size_t ss3Len = 0;

    (void)data;

    for (i = 0; (err == 0) && (i < MLX_NAME_COUNT); i++) {
        const char* name = mlx_names[i];
        PRINT_MSG("Dup %s", name);

        err = wp_test_mlx_keygen(name, &k);

        if (err == 0) {
            d = EVP_PKEY_dup(k);
            err = (d == NULL);
            if (err) {
                PRINT_ERR_MSG("EVP_PKEY_dup failed");
            }
        }
        if (err == 0) {
            err = EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_PUB_KEY,
                NULL, 0, &pub1Len) != 1;
        }
        if (err == 0) {
            pub1 = (unsigned char*)OPENSSL_malloc(pub1Len);
            err = (pub1 == NULL) || EVP_PKEY_get_octet_string_param(k,
                OSSL_PKEY_PARAM_PUB_KEY, pub1, pub1Len, &pub1Len) != 1;
        }
        if (err == 0) {
            err = EVP_PKEY_get_octet_string_param(d, OSSL_PKEY_PARAM_PUB_KEY,
                NULL, 0, &pub2Len) != 1;
        }
        if (err == 0) {
            pub2 = (unsigned char*)OPENSSL_malloc(pub2Len);
            err = (pub2 == NULL) || EVP_PKEY_get_octet_string_param(d,
                OSSL_PKEY_PARAM_PUB_KEY, pub2, pub2Len, &pub2Len) != 1;
            if (err) {
                PRINT_ERR_MSG("Dup public key retrieval failed");
            }
        }
        if (err == 0) {
            err = (pub1Len != pub2Len) || (memcmp(pub1, pub2, pub1Len) != 0);
            if (err) {
                PRINT_ERR_MSG("Dup pub byte mismatch");
            }
        }

        if (err == 0) {
            ectx = EVP_PKEY_CTX_new_from_pkey(wpLibCtx, d, NULL);
            err = (ectx == NULL) || (EVP_PKEY_encapsulate_init(ectx, NULL) != 1);
        }
        if (err == 0) {
            err = EVP_PKEY_encapsulate(ectx, NULL, &ctLen, NULL, &ss1Len) != 1;
        }
        if (err == 0) {
            err = (ctLen == 0) || (ss1Len == 0);
        }
        if (err == 0) {
            ct = (unsigned char*)OPENSSL_malloc(ctLen);
            ss1 = (unsigned char*)OPENSSL_malloc(ss1Len);
            ss2 = (unsigned char*)OPENSSL_malloc(ss1Len);
            ss3 = (unsigned char*)OPENSSL_malloc(ss1Len);
            err = (ct == NULL) || (ss1 == NULL) || (ss2 == NULL) ||
                (ss3 == NULL);
        }
        if (err == 0) {
            err = EVP_PKEY_encapsulate(ectx, ct, &ctLen, ss1, &ss1Len) != 1;
        }
        if (err == 0) {
            dctx = EVP_PKEY_CTX_new_from_pkey(wpLibCtx, k, NULL);
            err = (dctx == NULL) || (EVP_PKEY_decapsulate_init(dctx, NULL) != 1);
        }
        if (err == 0) {
            ss2Len = ss1Len;
            err = EVP_PKEY_decapsulate(dctx, ss2, &ss2Len, ct, ctLen) != 1;
        }
        if (err == 0) {
            err = (ss1Len != ss2Len) || (memcmp(ss1, ss2, ss1Len) != 0);
            if (err) {
                PRINT_ERR_MSG("Dup secret mismatch");
            }
        }

        if (err == 0) {
            EVP_PKEY_CTX_free(dctx);
            dctx = EVP_PKEY_CTX_new_from_pkey(wpLibCtx, d, NULL);
            err = (dctx == NULL) || (EVP_PKEY_decapsulate_init(dctx, NULL) != 1);
        }
        if (err == 0) {
            ss3Len = ss1Len;
            err = EVP_PKEY_decapsulate(dctx, ss3, &ss3Len, ct, ctLen) != 1;
        }
        if (err == 0) {
            err = (ss1Len != ss3Len) || (memcmp(ss1, ss3, ss1Len) != 0);
            if (err) {
                PRINT_ERR_MSG("Dup private key decap mismatch");
            }
        }

        OPENSSL_free(pub1); pub1 = NULL; pub1Len = 0;
        OPENSSL_free(pub2); pub2 = NULL; pub2Len = 0;
        OPENSSL_free(ct); ct = NULL;
        OPENSSL_free(ss1); ss1 = NULL;
        OPENSSL_free(ss2); ss2 = NULL;
        OPENSSL_free(ss3); ss3 = NULL;
        EVP_PKEY_CTX_free(ectx); ectx = NULL;
        EVP_PKEY_CTX_free(dctx); dctx = NULL;
        EVP_PKEY_free(d); d = NULL;
        EVP_PKEY_free(k); k = NULL;
        ctLen = 0; ss1Len = 0; ss2Len = 0; ss3Len = 0;
    }

    return err;
}

/**
 * Encapsulate with one key and decapsulate with the other.
 *
 * @param [in] lvl      Parameter set being tested.
 * @param [in] encKey   Key to encapsulate with.
 * @param [in] encCtx   Library context owning the encapsulating key.
 * @param [in] encProp  Property query for the encapsulating provider.
 * @param [in] decKey   Key to decapsulate with.
 * @param [in] decCtx   Library context owning the decapsulating key.
 * @param [in] decProp  Property query for the decapsulating provider.
 * @return  0 on success, non-zero on failure.
 */
static int mlkem_cross_use(const mlkem_test_level* lvl, EVP_PKEY* encKey,
    OSSL_LIB_CTX* encCtx, const char* encProp, EVP_PKEY* decKey,
    OSSL_LIB_CTX* decCtx, const char* decProp)
{
    int err = 0;
    EVP_PKEY_CTX* ectx = NULL;
    EVP_PKEY_CTX* dctx = NULL;
    unsigned char* ct = NULL;
    unsigned char* ss1 = NULL;
    unsigned char* ss2 = NULL;
    size_t ctLen = 0;
    size_t ss1Len = 0;
    size_t ss2Len = 0;

    ectx = EVP_PKEY_CTX_new_from_pkey(encCtx, encKey, encProp);
    err = (ectx == NULL) || (EVP_PKEY_encapsulate_init(ectx, NULL) != 1);
    if (err == 0) {
        err = EVP_PKEY_encapsulate(ectx, NULL, &ctLen, NULL, &ss1Len) != 1;
    }
    if (err == 0) {
        ct = (unsigned char*)OPENSSL_malloc(ctLen);
        ss1 = (unsigned char*)OPENSSL_malloc(ss1Len);
        err = (ct == NULL) || (ss1 == NULL);
    }
    if (err == 0) {
        err = EVP_PKEY_encapsulate(ectx, ct, &ctLen, ss1, &ss1Len) != 1;
    }
    if (err == 0) {
        err = (ctLen != lvl->ctSize);
        if (err) {
            PRINT_ERR_MSG("Unexpected ciphertext size crossing providers");
        }
    }
    if (err == 0) {
        dctx = EVP_PKEY_CTX_new_from_pkey(decCtx, decKey, decProp);
        err = (dctx == NULL) || (EVP_PKEY_decapsulate_init(dctx, NULL) != 1);
    }
    if (err == 0) {
        ss2Len = ss1Len;
        ss2 = (unsigned char*)OPENSSL_malloc(ss2Len);
        err = (ss2 == NULL);
    }
    if (err == 0) {
        err = EVP_PKEY_decapsulate(dctx, ss2, &ss2Len, ct, ctLen) != 1;
        if (err) {
            PRINT_ERR_MSG("Decapsulate of other provider's ciphertext failed");
        }
    }
    if (err == 0) {
        err = (ss1Len != ss2Len) || (memcmp(ss1, ss2, ss1Len) != 0);
        if (err) {
            PRINT_ERR_MSG("Shared secret differs across providers");
        }
    }

    OPENSSL_free(ct);
    OPENSSL_clear_free(ss1, ss1Len);
    OPENSSL_clear_free(ss2, ss2Len);
    EVP_PKEY_CTX_free(ectx);
    EVP_PKEY_CTX_free(dctx);
    return err;
}

/**
 * Export the raw public and private key through the key management export.
 *
 * EVP_PKEY_todata reaches the provider's export function, which the
 * parameter getters do not.
 *
 * @param [in]  pkey     ML-KEM key.
 * @param [out] pub      Public key bytes (caller frees).
 * @param [out] pubLen   Length of public key.
 * @param [out] priv     Private key bytes (caller frees).
 * @param [out] privLen  Length of private key.
 * @return  0 on success, non-zero on failure.
 */
static int mlkem_export_raw_pair(EVP_PKEY* pkey, unsigned char** pub,
    size_t* pubLen, unsigned char** priv, size_t* privLen)
{
    int err;
    OSSL_PARAM* params = NULL;
    const OSSL_PARAM* p;

    *pub = NULL;
    *priv = NULL;

    err = EVP_PKEY_todata(pkey, EVP_PKEY_KEYPAIR, &params) != 1;
    if (err) {
        PRINT_ERR_MSG("Export of raw key from provider failed");
    }
    if (err == 0) {
        p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PUB_KEY);
        err = (p == NULL)
            || (OSSL_PARAM_get_octet_string(p, (void**)pub, 0, pubLen) != 1);
    }
    if (err == 0) {
        p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PRIV_KEY);
        err = (p == NULL)
            || (OSSL_PARAM_get_octet_string(p, (void**)priv, 0, privLen) != 1);
    }
    if (err) {
        OPENSSL_free(*pub);
        *pub = NULL;
    }

    OSSL_PARAM_free(params);
    return err;
}

/**
 * Move a raw ML-KEM key from one provider to the other and use it.
 *
 * Exports the raw public and private keys from a key generated in the
 * source provider through the key management export, imports them into the
 * destination provider and checks the public key read back is unchanged.
 * Each key then decapsulates a ciphertext made for the other, so both
 * imported halves are shown to be usable rather than merely byte equal.
 *
 * @param [in] lvl      Parameter set being tested.
 * @param [in] srcCtx   Library context to generate the key in.
 * @param [in] srcProp  Property query for the source provider.
 * @param [in] dstCtx   Library context to import the key into.
 * @param [in] dstProp  Property query for the destination provider.
 * @return  0 on success, non-zero on failure.
 */
static int mlkem_cross_transfer(const mlkem_test_level* lvl,
    OSSL_LIB_CTX* srcCtx, const char* srcProp, OSSL_LIB_CTX* dstCtx,
    const char* dstProp)
{
    int err = 0;
    EVP_PKEY* src = NULL;
    EVP_PKEY* dst = NULL;
    EVP_PKEY_CTX* ctx = NULL;
    OSSL_PARAM* params = NULL;
    unsigned char* pub = NULL;
    unsigned char* pub2 = NULL;
    unsigned char* priv = NULL;
    size_t pubLen = 0;
    size_t pub2Len = 0;
    size_t privLen = 0;

    err = wp_test_mlkem_keygen_ex(srcCtx, srcProp, lvl->name, &src);
    if (err == 0) {
        err = mlkem_export_raw_pair(src, &pub, &pubLen, &priv, &privLen);
    }
    if (err == 0) {
        err = (pubLen != lvl->pubKeySize) || (privLen != lvl->privKeySize);
        if (err) {
            PRINT_ERR_MSG("Raw key sizes do not match the parameter set");
        }
    }

    if (err == 0) {
        ctx = EVP_PKEY_CTX_new_from_name(dstCtx, lvl->name, dstProp);
        err = (ctx == NULL) || (EVP_PKEY_fromdata_init(ctx) != 1);
    }
    if (err == 0) {
        OSSL_PARAM_BLD* bld = OSSL_PARAM_BLD_new();

        err = (bld == NULL)
            || OSSL_PARAM_BLD_push_octet_string(bld,
                OSSL_PKEY_PARAM_PUB_KEY, pub, pubLen) != 1
            || OSSL_PARAM_BLD_push_octet_string(bld,
                OSSL_PKEY_PARAM_PRIV_KEY, priv, privLen) != 1;
        if (err == 0) {
            params = OSSL_PARAM_BLD_to_param(bld);
            err = (params == NULL);
        }
        OSSL_PARAM_BLD_free(bld);
    }
    if (err == 0) {
        err = EVP_PKEY_fromdata(ctx, &dst, EVP_PKEY_KEYPAIR, params) != 1;
        if (err) {
            PRINT_ERR_MSG("Import of raw key into other provider failed");
        }
    }
    if (err == 0) {
        err = mlkem_get_pub(dst, &pub2, &pub2Len);
    }
    if (err == 0) {
        err = (pubLen != pub2Len) || (memcmp(pub, pub2, pubLen) != 0);
        if (err) {
            PRINT_ERR_MSG("Public key changed crossing providers");
        }
    }
    if (err == 0) {
        err = mlkem_cross_use(lvl, dst, dstCtx, dstProp, src, srcCtx,
            srcProp);
    }
    /* And the other way round, so the imported private key decapsulates. */
    if (err == 0) {
        err = mlkem_cross_use(lvl, src, srcCtx, srcProp, dst, dstCtx,
            dstProp);
    }

    OPENSSL_free(pub);
    OPENSSL_free(pub2);
    OPENSSL_clear_free(priv, privLen);
    OSSL_PARAM_free(params);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(src);
    EVP_PKEY_free(dst);
    return err;
}

/**
 * Test raw ML-KEM keys moving between wolfProvider and OpenSSL.
 *
 * Covers both directions for every parameter set. wolfProvider has no
 * ASN.1 encoder for ML-KEM, so the raw parameter interface is the only
 * way a key can cross between providers.
 */
int test_mlkem_cross_provider_raw(void* data)
{
    int err = 0;
    size_t i;

    (void)data;

    for (i = 0; (err == 0) && (i < MLKEM_LEVEL_COUNT); i++) {
        const mlkem_test_level* lvl = &mlkem_levels[i];

        PRINT_MSG("Cross-provider raw key OpenSSL to wolfProvider %s",
            lvl->name);
        err = mlkem_cross_transfer(lvl, osslLibCtx, "provider=default",
            wpLibCtx, NULL);
        if (err == 0) {
            PRINT_MSG("Cross-provider raw key wolfProvider to OpenSSL %s",
                lvl->name);
            err = mlkem_cross_transfer(lvl, wpLibCtx, NULL, osslLibCtx,
                "provider=default");
        }
    }
    return err;
}

/* Largest hybrid public key: ML-KEM-1024 plus a P-384 point. */
#define WP_MLX_MATCH_PUB_SZ     2048

/* Import a public-only hybrid key from its encoding. */
static int wp_test_mlx_import_pub(const char* name, unsigned char* pub,
    size_t len, EVP_PKEY** pkey)
{
    int err;
    EVP_PKEY_CTX* ctx;
    OSSL_PARAM params[2];

    params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, pub,
        len);
    params[1] = OSSL_PARAM_construct_end();
    ctx = EVP_PKEY_CTX_new_from_name(wpLibCtx, name, NULL);
    err = (ctx == NULL) || (EVP_PKEY_fromdata_init(ctx) != 1) ||
          (EVP_PKEY_fromdata(ctx, pkey, EVP_PKEY_PUBLIC_KEY, params) != 1);
    EVP_PKEY_CTX_free(ctx);
    return err;
}

/*
 * EVP_PKEY_eq on hybrid keys: equal to a key holding the same public key, and
 * unequal when only one component (ML-KEM or classical) differs.
 */
int test_mlx_match(void* data)
{
    /* Where the two components meet in each group's public encoding:
     * X25519MLKEM768 puts ML-KEM first, the NIST-curve groups the point. */
    static const struct {
        const char* name;
        size_t split;
    } groups[] = {
    #ifdef WP_HAVE_X25519
        { "X25519MLKEM768",     WC_ML_KEM_768_PUBLIC_KEY_SIZE },
    #endif
        { "SecP256r1MLKEM768",  65 },
        { "SecP384r1MLKEM1024", 97 },
    };
    int err = 0;
    size_t i;

    (void)data;

    for (i = 0; (err == 0) && (i < sizeof(groups) / sizeof(groups[0])); i++) {
        EVP_PKEY* k = NULL;
        EVP_PKEY* k2 = NULL;
        unsigned char* pub = NULL;
        unsigned char* pub2 = NULL;
        size_t pubLen = 0;
        size_t pub2Len = 0;
        size_t split = groups[i].split;
        unsigned char mix[WP_MLX_MATCH_PUB_SZ];
        int v;

        PRINT_MSG("EVP_PKEY_eq on %s", groups[i].name);
        err = wp_test_mlx_keygen(groups[i].name, &k);
        if (err == 0) {
            err = wp_test_mlx_keygen(groups[i].name, &k2);
        }
        if (err == 0) {
            err = mlkem_get_pub(k, &pub, &pubLen);
        }
        if (err == 0) {
            err = mlkem_get_pub(k2, &pub2, &pub2Len);
        }
        if (err == 0) {
            err = (pubLen != pub2Len) || (pubLen > sizeof(mix)) ||
                  (split >= pubLen);
        }
        /* v 0: k's own public key; v 1 and 2: one component from k2. */
        for (v = 0; (err == 0) && (v < 3); v++) {
            EVP_PKEY* m = NULL;

            memcpy(mix, pub, pubLen);
            if (v == 1) {
                memcpy(mix, pub2, split);
            }
            else if (v == 2) {
                memcpy(mix + split, pub2 + split, pubLen - split);
            }
            err = wp_test_mlx_import_pub(groups[i].name, mix, pubLen, &m);
            /* Exactly 1 for the same key, exactly 0 (not an error) else. */
            if ((err == 0) && (EVP_PKEY_eq(k, m) != ((v == 0) ? 1 : 0))) {
                PRINT_ERR_MSG("%s: EVP_PKEY_eq wrong for variant %d",
                    groups[i].name, v);
                err = 1;
            }
            EVP_PKEY_free(m);
        }

        OPENSSL_free(pub);
        OPENSSL_free(pub2);
        EVP_PKEY_free(k2);
        EVP_PKEY_free(k);
    }

    return err;
}

/*
 * Concurrency: threads share one key, each operation with its own
 * EVP_PKEY_CTX. The wolfCrypt key holds hash state that every operation
 * updates, so the provider must hold the key mutex. Run this under
 * ThreadSanitizer - a plain pass proves little on its own.
 */
#if defined(HAVE_PTHREAD) && !defined(WP_SINGLE_THREADED)

#include <pthread.h>

#define WP_MLKEM_CONC_THREADS   4
#define WP_MLKEM_CONC_ITERS     30
/* Fits the largest ciphertext, secret and public key of the tested groups. */
#define WP_MLKEM_CONC_BUF_SZ    2048

/* Per-thread state; pkey is deliberately shared by every worker. */
typedef struct {
    EVP_PKEY* pkey;
    int       err;
} wp_mlkem_conc_arg;

/* Encapsulate and decapsulate with the shared key, then duplicate it, compare
 * the copy and read the public key. Dup, match and get_params each encode the
 * key through their own dispatch entry, and encoding updates the key too. */
static void* wp_mlkem_conc_worker(void* arg)
{
    wp_mlkem_conc_arg* a = (wp_mlkem_conc_arg*)arg;
    unsigned char ct[WP_MLKEM_CONC_BUF_SZ];
    unsigned char ss[WP_MLKEM_CONC_BUF_SZ];
    unsigned char ss2[WP_MLKEM_CONC_BUF_SZ];
    unsigned char pub[WP_MLKEM_CONC_BUF_SZ];
    int err = 0;
    int i;

    for (i = 0; (err == 0) && (i < WP_MLKEM_CONC_ITERS); i++) {
        EVP_PKEY_CTX* ctx;
        size_t ctLen = sizeof(ct);
        size_t ssLen = sizeof(ss);
        size_t ss2Len = sizeof(ss2);
        size_t pubLen = 0;
        EVP_PKEY* dup = NULL;

        ctx = EVP_PKEY_CTX_new_from_pkey(wpLibCtx, a->pkey, NULL);
        err = (ctx == NULL);
        if (err == 0) {
            err = (EVP_PKEY_encapsulate_init(ctx, NULL) != 1) ||
                  (EVP_PKEY_encapsulate(ctx, ct, &ctLen, ss, &ssLen) != 1);
        }
        if (err == 0) {
            err = (EVP_PKEY_decapsulate_init(ctx, NULL) != 1) ||
                  (EVP_PKEY_decapsulate(ctx, ss2, &ss2Len, ct, ctLen) != 1);
        }
        if (err == 0) {
            err = (ss2Len != ssLen) || (memcmp(ss, ss2, ssLen) != 0);
        }
        if (err == 0) {
            dup = EVP_PKEY_dup(a->pkey);
            err = (dup == NULL) || (EVP_PKEY_eq(a->pkey, dup) != 1);
        }
        if (err == 0) {
            err = EVP_PKEY_get_octet_string_param(a->pkey,
                OSSL_PKEY_PARAM_PUB_KEY, pub, sizeof(pub), &pubLen) != 1;
        }
        EVP_PKEY_free(dup);
        EVP_PKEY_CTX_free(ctx);
    }

    a->err = err;
    return NULL;
}

int test_mlkem_concurrent_ops(void* data)
{
    /* Pure ML-KEM, and both hybrid families: the classical half (ECC or
     * X25519) also uses the shared key. */
    static const char* const names[] = {
        "ML-KEM-768", "SecP256r1MLKEM768",
    #ifdef WP_HAVE_X25519
        "X25519MLKEM768",
    #endif
    };
    int err = 0;
    size_t n;

    (void)data;

    for (n = 0; (err == 0) && (n < sizeof(names) / sizeof(names[0])); n++) {
        EVP_PKEY* pkey = NULL;
        wp_mlkem_conc_arg args[WP_MLKEM_CONC_THREADS];
        pthread_t threads[WP_MLKEM_CONC_THREADS];
        int created = 0;
        int i;

        PRINT_MSG("One %s key shared by %d threads", names[n],
            WP_MLKEM_CONC_THREADS);
        err = wp_test_mlkem_keygen(names[n], &pkey);
        for (i = 0; (err == 0) && (i < WP_MLKEM_CONC_THREADS); i++) {
            args[i].pkey = pkey;
            args[i].err = 0;
            if (pthread_create(&threads[i], NULL, wp_mlkem_conc_worker,
                    &args[i]) != 0) {
                err = 1;
            }
            else {
                created++;
            }
        }
        for (i = 0; i < created; i++) {
            pthread_join(threads[i], NULL);
            if (args[i].err != 0) {
                PRINT_ERR_MSG("%s: concurrent thread %d failed", names[n], i);
                err = 1;
            }
        }
        EVP_PKEY_free(pkey);
    }

    return err;
}

/* Per-thread state of the first use test. */
typedef struct {
    TEST_GATE*  gate;
    const char* name;
    int         err;
} wp_mlkem_first_use_arg;

/* Run cold, key generation in every thread races for the same self tests. */
static void* wp_mlkem_first_use_worker(void* arg)
{
    wp_mlkem_first_use_arg* a = (wp_mlkem_first_use_arg*)arg;
    EVP_PKEY* pkey = NULL;

    test_gate_wait(a->gate);
    a->err = wp_test_mlkem_keygen(a->name, &pkey);
    EVP_PKEY_free(pkey);
    return NULL;
}

int test_mlkem_concurrent_first_use(void* data)
{
    static const char* const names[] = {
        "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "SecP256r1MLKEM768",
        "ML-KEM-768",
    };
    int err = 0;
    TEST_GATE gate = TEST_GATE_INIT;
    wp_mlkem_first_use_arg args[sizeof(names) / sizeof(names[0])];
    pthread_t threads[sizeof(names) / sizeof(names[0])];
    int count = (int)(sizeof(names) / sizeof(names[0]));
    int created = 0;
    int i;

    (void)data;

    PRINT_MSG("ML-KEM and hybrid key generation in %d threads", count);
    for (i = 0; (err == 0) && (i < count); i++) {
        args[i].gate = &gate;
        args[i].name = names[i];
        args[i].err = 0;
        if (pthread_create(&threads[i], NULL, wp_mlkem_first_use_worker,
                &args[i]) != 0) {
            err = 1;
        }
        else {
            created++;
        }
    }
    test_gate_open(&gate, created);
    for (i = 0; i < created; i++) {
        pthread_join(threads[i], NULL);
        if (args[i].err != 0) {
            PRINT_ERR_MSG("Concurrent %s key generation failed", names[i]);
            err = 1;
        }
    }

    return err;
}

#else

int test_mlkem_concurrent_ops(void* data)
{
    (void)data;

    PRINT_MSG("No pthreads in this build - ML-KEM concurrency test not run");

    return 0;
}

int test_mlkem_concurrent_first_use(void* data)
{
    (void)data;

    PRINT_MSG("No pthreads in this build - ML-KEM first use test not run");

    return 0;
}

#endif /* HAVE_PTHREAD && !WP_SINGLE_THREADED */

#endif /* WP_HAVE_MLKEM */
