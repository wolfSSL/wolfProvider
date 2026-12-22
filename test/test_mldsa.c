/* test_mldsa.c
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
#include <openssl/encoder.h>
#include <openssl/decoder.h>
#include <openssl/x509.h>

#ifdef WP_HAVE_MLDSA

#include <wolfssl/wolfcrypt/wc_mldsa.h>

/* Per-level metadata. */
typedef struct mldsa_test_level {
    const char* name;
    size_t pubKeySize;
    size_t sigSize;
} mldsa_test_level;

static const mldsa_test_level mldsa_levels[] = {
    { "ML-DSA-44", ML_DSA_LEVEL2_PUB_KEY_SIZE, ML_DSA_LEVEL2_SIG_SIZE },
    { "ML-DSA-65", ML_DSA_LEVEL3_PUB_KEY_SIZE, ML_DSA_LEVEL3_SIG_SIZE },
    { "ML-DSA-87", ML_DSA_LEVEL5_PUB_KEY_SIZE, ML_DSA_LEVEL5_SIG_SIZE },
};
#define MLDSA_LEVEL_COUNT (sizeof(mldsa_levels) / sizeof(mldsa_levels[0]))


static const unsigned char mldsa_test_msg[] =
    "wolfProvider ML-DSA test message bytes for FIPS 204 sign/verify";
#define MLDSA_TEST_MSG_LEN (sizeof(mldsa_test_msg) - 1)


/**
 * Generate an ML-DSA key pair via wolfProvider.
 *
 * @param [in]  name  Algorithm name (e.g. "ML-DSA-44").
 * @param [out] pkey  Generated EVP_PKEY (caller frees).
 * @return  0 on success, non-zero on failure.
 */
static int mldsa_keygen_ex(OSSL_LIB_CTX* libCtx, const char* prop,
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

static int mldsa_keygen(const char* name, EVP_PKEY** pkey)
{
    return mldsa_keygen_ex(wpLibCtx, NULL, name, pkey);
}

/**
 * Extract the raw public key bytes from an ML-DSA EVP_PKEY.
 */
static int mldsa_get_pub(EVP_PKEY* pkey, unsigned char** out, size_t* len)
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
 * Sign a message with the given ML-DSA EVP_PKEY using the digest-sign API
 * (which for ML-DSA passes the whole message to the one-shot signer).
 */
static int mldsa_sign_msg_ex(OSSL_LIB_CTX* libCtx, const char* prop,
    EVP_PKEY* pkey, const unsigned char* msg, size_t msgLen,
    unsigned char** sigOut, size_t* sigLenOut)
{
    int err = 0;
    EVP_MD_CTX* mdctx = NULL;
    size_t sigLen = 0;
    unsigned char* sig = NULL;

    mdctx = EVP_MD_CTX_new();
    err = (mdctx == NULL);
    if (err == 0) {
        err = EVP_DigestSignInit_ex(mdctx, NULL, NULL, libCtx, prop, pkey,
            NULL) != 1;
    }
    if (err == 0) {
        err = EVP_DigestSign(mdctx, NULL, &sigLen, msg, msgLen) != 1;
    }
    if (err == 0) {
        sig = (unsigned char*)OPENSSL_malloc(sigLen);
        err = (sig == NULL);
    }
    if (err == 0) {
        err = EVP_DigestSign(mdctx, sig, &sigLen, msg, msgLen) != 1;
    }
    if (err == 0) {
        *sigOut = sig;
        *sigLenOut = sigLen;
    }
    else {
        OPENSSL_free(sig);
    }
    EVP_MD_CTX_free(mdctx);
    return err;
}

static int mldsa_sign_msg(EVP_PKEY* pkey, const unsigned char* msg,
    size_t msgLen, unsigned char** sigOut, size_t* sigLenOut)
{
    return mldsa_sign_msg_ex(wpLibCtx, NULL, pkey, msg, msgLen, sigOut,
        sigLenOut);
}

/**
 * Verify a signature on a message with the given ML-DSA EVP_PKEY.
 *
 * @return  1 if verified, 0 if not (does not set err on bad sig).
 */
static int mldsa_verify_msg_ex(OSSL_LIB_CTX* libCtx, const char* prop,
    EVP_PKEY* pkey, const unsigned char* msg, size_t msgLen,
    const unsigned char* sig, size_t sigLen)
{
    int ok = 0;
    int rc;
    EVP_MD_CTX* mdctx = NULL;

    mdctx = EVP_MD_CTX_new();
    if (mdctx == NULL) {
        return 0;
    }
    rc = EVP_DigestVerifyInit_ex(mdctx, NULL, NULL, libCtx, prop, pkey,
        NULL);
    if (rc == 1) {
        rc = EVP_DigestVerify(mdctx, sig, sigLen, msg, msgLen);
        if (rc == 1) {
            ok = 1;
        }
    }
    EVP_MD_CTX_free(mdctx);
    return ok;
}

static int mldsa_verify_msg(EVP_PKEY* pkey, const unsigned char* msg,
    size_t msgLen, const unsigned char* sig, size_t sigLen)
{
    return mldsa_verify_msg_ex(wpLibCtx, NULL, pkey, msg, msgLen, sig,
        sigLen);
}

/**
 * Test ML-DSA key generation; verify pub-key size and that two keys differ.
 */
int test_mldsa_keygen(void* data)
{
    int err = 0;
    size_t i;
    EVP_PKEY* k1 = NULL;
    EVP_PKEY* k2 = NULL;
    unsigned char* p1 = NULL;
    unsigned char* p2 = NULL;
    size_t p1Len = 0;
    size_t p2Len = 0;

    (void)data;

    for (i = 0; (err == 0) && (i < MLDSA_LEVEL_COUNT); i++) {
        const mldsa_test_level* lvl = &mldsa_levels[i];
        PRINT_MSG("Keygen %s", lvl->name);

        err = mldsa_keygen(lvl->name, &k1);
        if (err == 0) {
            err = mldsa_keygen(lvl->name, &k2);
        }
        if (err == 0) {
            err = mldsa_get_pub(k1, &p1, &p1Len);
        }
        if (err == 0) {
            err = mldsa_get_pub(k2, &p2, &p2Len);
        }
        if (err == 0) {
            err = (p1Len != lvl->pubKeySize);
            if (err) {
                PRINT_ERR_MSG("Unexpected pub key size %zu vs %zu",
                    p1Len, lvl->pubKeySize);
            }
        }
        if (err == 0) {
            err = (memcmp(p1, p2, p1Len) == 0);
        }

        OPENSSL_free(p1); p1 = NULL;
        OPENSSL_free(p2); p2 = NULL;
        EVP_PKEY_free(k1); k1 = NULL;
        EVP_PKEY_free(k2); k2 = NULL;
    }
    return err;
}

/**
 * Test ML-DSA raw key import/export round-trip.
 *
 * For each level: keygen, export both pub and priv, import into a fresh
 * EVP_PKEY, re-export, and verify the bytes match exactly.
 */
int test_mldsa_import_export_roundtrip(void* data)
{
    int err = 0;
    size_t i;
    EVP_PKEY* k1 = NULL;
    EVP_PKEY* k2 = NULL;
    EVP_PKEY_CTX* ctx = NULL;
    OSSL_PARAM* params = NULL;
    unsigned char* pub1 = NULL;
    unsigned char* pub2 = NULL;
    unsigned char* priv1 = NULL;
    unsigned char* priv2 = NULL;
    size_t pub1Len = 0, pub2Len = 0, priv1Len = 0, priv2Len = 0;

    (void)data;

    for (i = 0; (err == 0) && (i < MLDSA_LEVEL_COUNT); i++) {
        const mldsa_test_level* lvl = &mldsa_levels[i];
        PRINT_MSG("Import/export roundtrip %s", lvl->name);

        err = mldsa_keygen(lvl->name, &k1);
        if (err == 0) {
            err = mldsa_get_pub(k1, &pub1, &pub1Len);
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
            err = mldsa_get_pub(k2, &pub2, &pub2Len);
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

        OPENSSL_free(pub1); pub1 = NULL;
        OPENSSL_free(pub2); pub2 = NULL;
        OPENSSL_clear_free(priv1, priv1Len); priv1 = NULL; priv1Len = 0;
        OPENSSL_clear_free(priv2, priv2Len); priv2 = NULL; priv2Len = 0;
        OSSL_PARAM_free(params); params = NULL;
        EVP_PKEY_CTX_free(ctx); ctx = NULL;
        EVP_PKEY_free(k1); k1 = NULL;
        EVP_PKEY_free(k2); k2 = NULL;
    }
    return err;
}

/**
 * Test ML-DSA sign / verify round-trip via the digest-sign EVP API.
 */
int test_mldsa_sign_verify(void* data)
{
    int err = 0;
    size_t i;
    EVP_PKEY* pkey = NULL;
    unsigned char* sig = NULL;
    size_t sigLen = 0;

    (void)data;

    for (i = 0; (err == 0) && (i < MLDSA_LEVEL_COUNT); i++) {
        const mldsa_test_level* lvl = &mldsa_levels[i];
        PRINT_MSG("Sign/verify %s", lvl->name);

        err = mldsa_keygen(lvl->name, &pkey);
        if (err == 0) {
            err = mldsa_sign_msg(pkey, mldsa_test_msg, MLDSA_TEST_MSG_LEN,
                &sig, &sigLen);
        }
        if (err == 0) {
            err = (sigLen > lvl->sigSize);
            if (err) {
                PRINT_ERR_MSG("Sig len %zu exceeds expected max %zu",
                    sigLen, lvl->sigSize);
            }
        }
        if (err == 0) {
            err = mldsa_verify_msg(pkey, mldsa_test_msg, MLDSA_TEST_MSG_LEN,
                sig, sigLen) != 1;
        }

        OPENSSL_free(sig); sig = NULL;
        EVP_PKEY_free(pkey); pkey = NULL;
    }
    return err;
}

/**
 * Test ML-DSA verify with a single-bit-flipped signature: must fail.
 */
int test_mldsa_verify_tampered_sig(void* data)
{
    int err = 0;
    size_t i;
    EVP_PKEY* pkey = NULL;
    unsigned char* sig = NULL;
    size_t sigLen = 0;

    (void)data;

    for (i = 0; (err == 0) && (i < MLDSA_LEVEL_COUNT); i++) {
        const mldsa_test_level* lvl = &mldsa_levels[i];
        PRINT_MSG("Tampered sig %s", lvl->name);

        err = mldsa_keygen(lvl->name, &pkey);
        if (err == 0) {
            err = mldsa_sign_msg(pkey, mldsa_test_msg, MLDSA_TEST_MSG_LEN,
                &sig, &sigLen);
        }
        if (err == 0) {
            sig[0] ^= 0x01;
            err = mldsa_verify_msg(pkey, mldsa_test_msg, MLDSA_TEST_MSG_LEN,
                sig, sigLen) == 1;
            if (err) {
                PRINT_ERR_MSG("Tampered signature verified");
            }
        }

        OPENSSL_free(sig); sig = NULL;
        EVP_PKEY_free(pkey); pkey = NULL;
    }
    return err;
}

/**
 * Test ML-DSA verify with a single-bit-flipped message: must fail.
 */
int test_mldsa_verify_tampered_msg(void* data)
{
    int err = 0;
    size_t i;
    EVP_PKEY* pkey = NULL;
    unsigned char* sig = NULL;
    size_t sigLen = 0;
    unsigned char tampered[MLDSA_TEST_MSG_LEN];

    (void)data;

    for (i = 0; (err == 0) && (i < MLDSA_LEVEL_COUNT); i++) {
        const mldsa_test_level* lvl = &mldsa_levels[i];
        PRINT_MSG("Tampered msg %s", lvl->name);

        err = mldsa_keygen(lvl->name, &pkey);
        if (err == 0) {
            err = mldsa_sign_msg(pkey, mldsa_test_msg, MLDSA_TEST_MSG_LEN,
                &sig, &sigLen);
        }
        if (err == 0) {
            memcpy(tampered, mldsa_test_msg, MLDSA_TEST_MSG_LEN);
            tampered[0] ^= 0x01;
            err = mldsa_verify_msg(pkey, tampered, MLDSA_TEST_MSG_LEN,
                sig, sigLen) == 1;
            if (err) {
                PRINT_ERR_MSG("Tampered message verified");
            }
        }

        OPENSSL_free(sig); sig = NULL;
        EVP_PKEY_free(pkey); pkey = NULL;
    }
    return err;
}

/**
 * Test ML-DSA verify with a different key: must fail.
 */
int test_mldsa_verify_wrong_key(void* data)
{
    int err = 0;
    size_t i;
    EVP_PKEY* keyA = NULL;
    EVP_PKEY* keyB = NULL;
    unsigned char* sig = NULL;
    size_t sigLen = 0;

    (void)data;

    for (i = 0; (err == 0) && (i < MLDSA_LEVEL_COUNT); i++) {
        const mldsa_test_level* lvl = &mldsa_levels[i];
        PRINT_MSG("Wrong key %s", lvl->name);

        err = mldsa_keygen(lvl->name, &keyA);
        if (err == 0) {
            err = mldsa_keygen(lvl->name, &keyB);
        }
        if (err == 0) {
            err = mldsa_sign_msg(keyA, mldsa_test_msg, MLDSA_TEST_MSG_LEN,
                &sig, &sigLen);
        }
        if (err == 0) {
            err = mldsa_verify_msg(keyB, mldsa_test_msg, MLDSA_TEST_MSG_LEN,
                sig, sigLen) == 1;
            if (err) {
                PRINT_ERR_MSG("Wrong key verified");
            }
        }

        OPENSSL_free(sig); sig = NULL;
        EVP_PKEY_free(keyA); keyA = NULL;
        EVP_PKEY_free(keyB); keyB = NULL;
    }
    return err;
}

/* Helper: digest_sign-only short message sign, returns sig (caller frees). */
static int mldsa_dsign_short(EVP_PKEY* k, const unsigned char* msg,
    size_t msgLen, unsigned char** sig, size_t* sigLen)
{
    EVP_MD_CTX* mdctx = EVP_MD_CTX_new();
    int err = (mdctx == NULL);

    if (err == 0) {
        err = EVP_DigestSignInit_ex(mdctx, NULL, NULL, wpLibCtx, NULL, k,
            NULL) != 1;
    }
    if (err == 0) {
        err = EVP_DigestSign(mdctx, NULL, sigLen, msg, msgLen) != 1;
    }
    if (err == 0) {
        *sig = (unsigned char*)OPENSSL_malloc(*sigLen);
        err = (*sig == NULL);
    }
    if (err == 0) {
        err = EVP_DigestSign(mdctx, *sig, sigLen, msg, msgLen) != 1;
    }
    EVP_MD_CTX_free(mdctx);
    return err;
}

/* EVP_PKEY_dup roundtrip: dup pub matches; sign with dup, verify with orig. */
int test_mldsa_dup(void* data)
{
    static const unsigned char msg[32] = "ML-DSA dup test message vector!";
    int err = 0;
    size_t i;
    EVP_PKEY* k = NULL;
    EVP_PKEY* d = NULL;
    unsigned char* pub1 = NULL;
    unsigned char* pub2 = NULL;
    size_t pub1Len = 0;
    size_t pub2Len = 0;
    unsigned char* sig = NULL;
    size_t sigLen = 0;

    (void)data;
    for (i = 0; (err == 0) && (i < MLDSA_LEVEL_COUNT); i++) {
        const mldsa_test_level* lvl = &mldsa_levels[i];
        PRINT_MSG("Dup %s", lvl->name);

        err = mldsa_keygen(lvl->name, &k);
        if (err == 0) {
            d = EVP_PKEY_dup(k);
            err = (d == NULL);
        }
        if (err == 0) {
            err = mldsa_get_pub(k, &pub1, &pub1Len);
        }
        if (err == 0) {
            err = mldsa_get_pub(d, &pub2, &pub2Len);
        }
        if (err == 0) {
            err = (pub1Len != pub2Len) || (memcmp(pub1, pub2, pub1Len) != 0);
            if (err) PRINT_ERR_MSG("Dup pub byte mismatch");
        }
        if (err == 0) {
            err = mldsa_dsign_short(d, msg, sizeof(msg), &sig, &sigLen);
        }
        if (err == 0) {
            err = mldsa_verify_msg(k, msg, sizeof(msg), sig, sigLen) != 1;
            if (err) PRINT_ERR_MSG("Verify-with-orig of dup-sig failed");
        }

        OPENSSL_free(pub1); pub1 = NULL; pub1Len = 0;
        OPENSSL_free(pub2); pub2 = NULL; pub2Len = 0;
        OPENSSL_free(sig); sig = NULL; sigLen = 0;
        EVP_PKEY_free(d); d = NULL;
        EVP_PKEY_free(k); k = NULL;
    }
    return err;
}

/* EVP_PKEY_eq for ML-DSA. */
int test_mldsa_match(void* data)
{
    int err = 0;
    size_t i;
    EVP_PKEY* k1 = NULL;
    EVP_PKEY* k2 = NULL;
    EVP_PKEY* k3 = NULL;

    (void)data;
    for (i = 0; (err == 0) && (i < MLDSA_LEVEL_COUNT); i++) {
        PRINT_MSG("Match %s", mldsa_levels[i].name);

        err = mldsa_keygen(mldsa_levels[i].name, &k1);
        if (err == 0) {
            err = mldsa_keygen(mldsa_levels[i].name, &k2);
        }
        if (err == 0) {
            err = EVP_PKEY_eq(k1, k1) != 1;
            if (err) PRINT_ERR_MSG("Self-eq failed");
        }
        if (err == 0) {
            err = EVP_PKEY_eq(k1, k2) == 1;
            if (err) PRINT_ERR_MSG("Distinct keys reported equal");
        }
        if ((err == 0) && (i + 1 < MLDSA_LEVEL_COUNT)) {
            err = mldsa_keygen(mldsa_levels[i + 1].name, &k3);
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

/* EVP_MD_CTX_copy_ex on a partial digest_sign accumulator. Both ctxs must
 * produce signatures that verify under the original key. */
int test_mldsa_dupctx(void* data)
{
    static const unsigned char part1[] = "mldsa-dupctx-pt1";
    static const unsigned char part2[] = "mldsa-dupctx-pt2";
    int err = 0;
    size_t i;
    EVP_PKEY* k = NULL;
    EVP_MD_CTX* a = NULL;
    EVP_MD_CTX* b = NULL;
    unsigned char* sigA = NULL;
    unsigned char* sigB = NULL;
    size_t sigALen = 0;
    size_t sigBLen = 0;
    unsigned char msg[sizeof(part1) + sizeof(part2)];

    (void)data;
    XMEMCPY(msg, part1, sizeof(part1));
    XMEMCPY(msg + sizeof(part1), part2, sizeof(part2));

    for (i = 0; (err == 0) && (i < MLDSA_LEVEL_COUNT); i++) {
        PRINT_MSG("Dupctx %s", mldsa_levels[i].name);

        err = mldsa_keygen(mldsa_levels[i].name, &k);
        if (err == 0) {
            a = EVP_MD_CTX_new();
            err = (a == NULL);
        }
        if (err == 0) {
            err = EVP_DigestSignInit_ex(a, NULL, NULL, wpLibCtx, NULL, k,
                NULL) != 1;
        }
        if (err == 0) {
            err = EVP_DigestSignUpdate(a, part1, sizeof(part1)) != 1;
        }
        if (err == 0) {
            b = EVP_MD_CTX_new();
            err = (b == NULL);
        }
        if (err == 0) {
            err = EVP_MD_CTX_copy_ex(b, a) != 1;
        }
        if (err == 0) {
            err = EVP_DigestSignUpdate(a, part2, sizeof(part2)) != 1
                || EVP_DigestSignUpdate(b, part2, sizeof(part2)) != 1;
        }
        if (err == 0) {
            err = EVP_DigestSignFinal(a, NULL, &sigALen) != 1
                || EVP_DigestSignFinal(b, NULL, &sigBLen) != 1;
        }
        if (err == 0) {
            sigA = (unsigned char*)OPENSSL_malloc(sigALen);
            sigB = (unsigned char*)OPENSSL_malloc(sigBLen);
            err = (sigA == NULL) || (sigB == NULL);
        }
        if (err == 0) {
            err = EVP_DigestSignFinal(a, sigA, &sigALen) != 1
                || EVP_DigestSignFinal(b, sigB, &sigBLen) != 1;
        }
        if (err == 0) {
            err = mldsa_verify_msg(k, msg, sizeof(msg), sigA, sigALen) != 1
                || mldsa_verify_msg(k, msg, sizeof(msg), sigB, sigBLen) != 1;
            if (err) PRINT_ERR_MSG("Dupctx sig verify failed");
        }

        EVP_MD_CTX_free(a); a = NULL;
        EVP_MD_CTX_free(b); b = NULL;
        OPENSSL_free(sigA); sigA = NULL; sigALen = 0;
        OPENSSL_free(sigB); sigB = NULL; sigBLen = 0;
        EVP_PKEY_free(k); k = NULL;
    }
    return err;
}

/* One-shot EVP_PKEY_sign / EVP_PKEY_verify path (not digest_sign). */
int test_mldsa_oneshot_sign_verify(void* data)
{
    static const unsigned char msg[] = "mldsa-one-shot!!";
    int err = 0;
    size_t i;
    EVP_PKEY* k = NULL;
    EVP_PKEY_CTX* sctx = NULL;
    EVP_PKEY_CTX* vctx = NULL;
    unsigned char* sig = NULL;
    size_t sigLen = 0;

    (void)data;
    for (i = 0; (err == 0) && (i < MLDSA_LEVEL_COUNT); i++) {
        PRINT_MSG("One-shot sign/verify %s", mldsa_levels[i].name);

        err = mldsa_keygen(mldsa_levels[i].name, &k);
        if (err == 0) {
            sctx = EVP_PKEY_CTX_new_from_pkey(wpLibCtx, k, NULL);
            err = (sctx == NULL) || (EVP_PKEY_sign_init(sctx) != 1);
        }
        if (err == 0) {
            sigLen = 0;
            err = EVP_PKEY_sign(sctx, NULL, &sigLen, msg, sizeof(msg)) != 1;
        }
        if (err == 0) {
            sig = (unsigned char*)OPENSSL_malloc(sigLen);
            err = (sig == NULL);
        }
        if (err == 0) {
            err = EVP_PKEY_sign(sctx, sig, &sigLen, msg, sizeof(msg)) != 1;
        }
        if (err == 0) {
            vctx = EVP_PKEY_CTX_new_from_pkey(wpLibCtx, k, NULL);
            err = (vctx == NULL) || (EVP_PKEY_verify_init(vctx) != 1);
        }
        if (err == 0) {
            err = EVP_PKEY_verify(vctx, sig, sigLen, msg, sizeof(msg)) != 1;
        }

        OPENSSL_free(sig); sig = NULL; sigLen = 0;
        EVP_PKEY_CTX_free(sctx); sctx = NULL;
        EVP_PKEY_CTX_free(vctx); vctx = NULL;
        EVP_PKEY_free(k); k = NULL;
    }
    return err;
}

/* BITS / SECURITY_BITS / MAX_SIZE getters. */
int test_mldsa_get_params(void* data)
{
    /* FIPS 204: ML-DSA-44 -> 128 sec bits, -65 -> 192, -87 -> 256 */
    static const int secBits[] = { 128, 192, 256 };
    int err = 0;
    size_t i;
    EVP_PKEY* k = NULL;

    (void)data;
    for (i = 0; (err == 0) && (i < MLDSA_LEVEL_COUNT); i++) {
        const mldsa_test_level* lvl = &mldsa_levels[i];
        PRINT_MSG("Params %s", lvl->name);

        err = mldsa_keygen(lvl->name, &k);
        if (err == 0) {
            err = EVP_PKEY_get_bits(k) != (int)(lvl->pubKeySize * 8);
            if (err) PRINT_ERR_MSG("Wrong BITS");
        }
        if (err == 0) {
            err = EVP_PKEY_get_security_bits(k) != secBits[i];
            if (err) PRINT_ERR_MSG("Wrong SECURITY_BITS");
        }
        if (err == 0) {
            err = EVP_PKEY_get_size(k) != (int)lvl->sigSize;
            if (err) PRINT_ERR_MSG("Wrong MAX_SIZE");
        }
        EVP_PKEY_free(k); k = NULL;
    }
    return err;
}

/* HashML-DSA digest choices and whether init must accept them. */
typedef struct mldsa_prehash_case {
    const char* keyName;
    const char* mdName;
    int ok;
} mldsa_prehash_case;

static const mldsa_prehash_case mldsa_prehash_cases[] = {
    { "ML-DSA-44", "SHA-256", 1 },
#ifdef WP_HAVE_SHA384
    { "ML-DSA-65", "SHA-384", 1 },
#endif /* WP_HAVE_SHA384 */
#ifdef WP_HAVE_SHA512
    { "ML-DSA-87", "SHA-512", 1 },
#endif /* WP_HAVE_SHA512 */
    { "ML-DSA-65", "SHA-1",   0 },
#ifndef WOLFSSL_MLDSA_ALLOW_WEAK_PREHASH
    /* Digest weaker than the parameter set (FIPS 204 sec 5.4). */
    { "ML-DSA-65", "SHA-256", 0 },
    { "ML-DSA-87", "SHA-384", 0 },
#endif /* !WOLFSSL_MLDSA_ALLOW_WEAK_PREHASH */
};
#define MLDSA_PREHASH_CASE_COUNT \
    (sizeof(mldsa_prehash_cases) / sizeof(mldsa_prehash_cases[0]))

/* A digest name selects HashML-DSA: allowed digests round-trip, others fail
 * at init. */
int test_mldsa_digest_sign_prehash(void* data)
{
    int err = 0;
    size_t i;
    EVP_PKEY* k = NULL;
    EVP_MD_CTX* mdctx = NULL;
    unsigned char sig[ML_DSA_LEVEL5_SIG_SIZE];
    size_t sigLen = 0;
    int rc;

    (void)data;
    for (i = 0; (err == 0) && (i < MLDSA_PREHASH_CASE_COUNT); i++) {
        const mldsa_prehash_case* c = &mldsa_prehash_cases[i];
        PRINT_MSG("HashML-DSA %s with %s", c->keyName, c->mdName);

        err = mldsa_keygen(c->keyName, &k);
        if (err == 0) {
            mdctx = EVP_MD_CTX_new();
            err = (mdctx == NULL);
        }
        if (err == 0) {
            rc = EVP_DigestSignInit_ex(mdctx, NULL, c->mdName, wpLibCtx, NULL,
                k, NULL);
            err = ((rc == 1) != c->ok);
            if (err) PRINT_ERR_MSG("DigestSignInit result unexpected");
        }
        if ((err == 0) && c->ok) {
            sigLen = sizeof(sig);
            err = EVP_DigestSign(mdctx, sig, &sigLen, mldsa_test_msg,
                MLDSA_TEST_MSG_LEN) != 1;
            if (err) PRINT_ERR_MSG("EVP_DigestSign (pre-hash) failed");
        }
        EVP_MD_CTX_free(mdctx);
        mdctx = NULL;
        if (err == 0) {
            mdctx = EVP_MD_CTX_new();
            err = (mdctx == NULL);
        }
        if (err == 0) {
            rc = EVP_DigestVerifyInit_ex(mdctx, NULL, c->mdName, wpLibCtx,
                NULL, k, NULL);
            err = ((rc == 1) != c->ok);
            if (err) PRINT_ERR_MSG("DigestVerifyInit result unexpected");
        }
        if ((err == 0) && c->ok) {
            err = EVP_DigestVerify(mdctx, sig, sigLen, mldsa_test_msg,
                MLDSA_TEST_MSG_LEN) != 1;
            if (err) PRINT_ERR_MSG("EVP_DigestVerify (pre-hash) failed");
        }
        EVP_MD_CTX_free(mdctx);
        mdctx = NULL;
        EVP_PKEY_free(k);
        k = NULL;
    }
    return err;
}

/* Negative: import priv + mutated pub. Expect fromdata to FAIL. */
int test_mldsa_import_mismatched_pubpriv(void* data)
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
    for (i = 0; (err == 0) && (i < MLDSA_LEVEL_COUNT); i++) {
        const mldsa_test_level* lvl = &mldsa_levels[i];
        PRINT_MSG("Mismatched pub/priv %s", lvl->name);

        err = mldsa_keygen(lvl->name, &k);
        if (err == 0) {
            err = mldsa_get_pub(k, &pub, &pubLen);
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

/* FIPS 204 permits an empty message: sign and verify zero-length input. */
int test_mldsa_empty_message(void* data)
{
    int err = 0;
    size_t i;
    EVP_PKEY* k = NULL;
    EVP_MD_CTX* mdctx = NULL;
    unsigned char* sig = NULL;
    size_t sigLen = 0;

    (void)data;
    for (i = 0; (err == 0) && (i < MLDSA_LEVEL_COUNT); i++) {
        PRINT_MSG("Empty message %s", mldsa_levels[i].name);

        err = mldsa_keygen(mldsa_levels[i].name, &k);
        if (err == 0) {
            mdctx = EVP_MD_CTX_new();
            err = (mdctx == NULL);
        }
        if (err == 0) {
            err = EVP_DigestSignInit_ex(mdctx, NULL, NULL, wpLibCtx, NULL, k,
                NULL) != 1;
        }
        /* No update calls: message is the empty string. */
        if (err == 0) {
            err = EVP_DigestSign(mdctx, NULL, &sigLen, NULL, 0) != 1;
        }
        if (err == 0) {
            sig = (unsigned char*)OPENSSL_malloc(sigLen);
            err = (sig == NULL);
        }
        if (err == 0) {
            err = EVP_DigestSign(mdctx, sig, &sigLen, NULL, 0) != 1;
            if (err) PRINT_ERR_MSG("Empty-message sign failed");
        }
        if (err == 0) {
            err = mldsa_verify_msg(k, NULL, 0, sig, sigLen) != 1;
            if (err) PRINT_ERR_MSG("Empty-message verify failed");
        }

        OPENSSL_free(sig); sig = NULL; sigLen = 0;
        EVP_MD_CTX_free(mdctx); mdctx = NULL;
        EVP_PKEY_free(k); k = NULL;
    }
    return err;
}

/* Reinitialize a sign context with a NULL key: the key already on the
 * context must be reused (OpenSSL reinit contract). */
int test_mldsa_reinit_null_key(void* data)
{
    static const unsigned char msg[] = "mldsa-reinit-msg";
    int err = 0;
    EVP_PKEY* k = NULL;
    EVP_MD_CTX* mdctx = NULL;
    unsigned char* sig = NULL;
    size_t sigLen = 0;

    (void)data;
    PRINT_MSG("Reinit with NULL key reuses context key");

    err = mldsa_keygen("ML-DSA-44", &k);
    if (err == 0) {
        mdctx = EVP_MD_CTX_new();
        err = (mdctx == NULL);
    }
    if (err == 0) {
        err = EVP_DigestSignInit_ex(mdctx, NULL, NULL, wpLibCtx, NULL, k,
            NULL) != 1;
    }
    /* Reinit with NULL pkey: reuse the key already attached. */
    if (err == 0) {
        err = EVP_DigestSignInit_ex(mdctx, NULL, NULL, wpLibCtx, NULL, NULL,
            NULL) != 1;
        if (err) PRINT_ERR_MSG("Reinit with NULL key failed");
    }
    if (err == 0) {
        err = EVP_DigestSign(mdctx, NULL, &sigLen, msg, sizeof(msg)) != 1;
    }
    if (err == 0) {
        sig = (unsigned char*)OPENSSL_malloc(sigLen);
        err = (sig == NULL);
    }
    if (err == 0) {
        err = EVP_DigestSign(mdctx, sig, &sigLen, msg, sizeof(msg)) != 1;
    }
    if (err == 0) {
        err = mldsa_verify_msg(k, msg, sizeof(msg), sig, sigLen) != 1;
        if (err) PRINT_ERR_MSG("Sign after NULL-key reinit did not verify");
    }

    OPENSSL_free(sig);
    EVP_MD_CTX_free(mdctx);
    EVP_PKEY_free(k);
    return err;
}

/* Encode a key to PEM in wpLibCtx for the given selection/structure, then
 * decode it back via the wolfProvider decoder. The decoded key signs a
 * message that the original public key must verify. */
int test_mldsa_encode_decode(void* data)
{
    static const unsigned char msg[] = "mldsa-encode-decode-msg!";
    int err = 0;
    size_t i;
    EVP_PKEY* k = NULL;
    EVP_PKEY* privDec = NULL;
    EVP_PKEY* pubDec = NULL;
    OSSL_ENCODER_CTX* ectx = NULL;
    OSSL_DECODER_CTX* dctx = NULL;
    unsigned char* privPem = NULL;
    unsigned char* pubPem = NULL;
    const unsigned char* p = NULL;
    size_t privPemLen = 0;
    size_t pubPemLen = 0;
    unsigned char* sig = NULL;
    size_t sigLen = 0;

    (void)data;
    for (i = 0; (err == 0) && (i < MLDSA_LEVEL_COUNT); i++) {
        const mldsa_test_level* lvl = &mldsa_levels[i];
        PRINT_MSG("Encode/decode %s", lvl->name);

        err = mldsa_keygen(lvl->name, &k);

        /* Private-key PEM (PrivateKeyInfo) round-trip. */
        if (err == 0) {
            ectx = OSSL_ENCODER_CTX_new_for_pkey(k,
                EVP_PKEY_KEYPAIR, "PEM", "PrivateKeyInfo", NULL);
            err = (ectx == NULL);
        }
        if (err == 0) {
            err = OSSL_ENCODER_to_data(ectx, &privPem, &privPemLen) != 1;
            if (err) PRINT_ERR_MSG("Private PEM encode failed");
        }
        if (err == 0) {
            p = privPem;
            dctx = OSSL_DECODER_CTX_new_for_pkey(&privDec, "PEM", NULL,
                lvl->name, EVP_PKEY_KEYPAIR, wpLibCtx, NULL);
            err = (dctx == NULL);
        }
        if (err == 0) {
            err = OSSL_DECODER_from_data(dctx, &p, &privPemLen) != 1;
            if (err) PRINT_ERR_MSG("Private PEM decode failed");
        }
        if (err == 0) {
            err = (privDec == NULL);
        }
        if (err == 0) {
            err = mldsa_dsign_short(privDec, msg, sizeof(msg), &sig, &sigLen);
            if (err) PRINT_ERR_MSG("Sign with decoded private key failed");
        }
        if (err == 0) {
            err = mldsa_verify_msg(k, msg, sizeof(msg), sig, sigLen) != 1;
            if (err) PRINT_ERR_MSG("Decoded private key sig did not verify");
        }
        OSSL_ENCODER_CTX_free(ectx); ectx = NULL;
        OSSL_DECODER_CTX_free(dctx); dctx = NULL;
        OPENSSL_free(privPem); privPem = NULL; privPemLen = 0;
        OPENSSL_free(sig); sig = NULL; sigLen = 0;

        /* Public-key PEM (SubjectPublicKeyInfo) round-trip. */
        if (err == 0) {
            ectx = OSSL_ENCODER_CTX_new_for_pkey(k,
                OSSL_KEYMGMT_SELECT_PUBLIC_KEY, "PEM", "SubjectPublicKeyInfo",
                NULL);
            err = (ectx == NULL);
        }
        if (err == 0) {
            err = OSSL_ENCODER_to_data(ectx, &pubPem, &pubPemLen) != 1;
            if (err) PRINT_ERR_MSG("Public PEM encode failed");
        }
        if (err == 0) {
            p = pubPem;
            dctx = OSSL_DECODER_CTX_new_for_pkey(&pubDec, "PEM", NULL,
                lvl->name, OSSL_KEYMGMT_SELECT_PUBLIC_KEY, wpLibCtx, NULL);
            err = (dctx == NULL);
        }
        if (err == 0) {
            err = OSSL_DECODER_from_data(dctx, &p, &pubPemLen) != 1;
            if (err) PRINT_ERR_MSG("Public PEM decode failed");
        }
        if (err == 0) {
            err = (pubDec == NULL);
        }
        /* Sign with the original private key, verify with the decoded pub. */
        if (err == 0) {
            err = mldsa_dsign_short(k, msg, sizeof(msg), &sig, &sigLen);
        }
        if (err == 0) {
            err = mldsa_verify_msg(pubDec, msg, sizeof(msg), sig, sigLen) != 1;
            if (err) PRINT_ERR_MSG("Decoded public key did not verify sig");
        }

        OSSL_ENCODER_CTX_free(ectx); ectx = NULL;
        OSSL_DECODER_CTX_free(dctx); dctx = NULL;
        OPENSSL_free(pubPem); pubPem = NULL; pubPemLen = 0;
        OPENSSL_free(sig); sig = NULL; sigLen = 0;
        EVP_PKEY_free(privDec); privDec = NULL;
        EVP_PKEY_free(pubDec); pubDec = NULL;
        EVP_PKEY_free(k); k = NULL;
    }
    return err;
}

/* Build a minimal self-signed X509 with an ML-DSA key, sign it via the
 * provider (driving the signature AlgorithmIdentifier), and verify it. */
int test_mldsa_x509_sign_verify(void* data)
{
    int err = 0;
    size_t i;
    EVP_PKEY* k = NULL;
    X509* cert = NULL;
    EVP_MD_CTX* mdctx = NULL;
    X509_NAME* name = NULL;
    ASN1_INTEGER* serial = NULL;
    int rc;

    (void)data;
    for (i = 0; (err == 0) && (i < MLDSA_LEVEL_COUNT); i++) {
        const mldsa_test_level* lvl = &mldsa_levels[i];
        PRINT_MSG("X509 sign/verify %s", lvl->name);

        err = mldsa_keygen(lvl->name, &k);
        if (err == 0) {
            cert = X509_new();
            err = (cert == NULL);
        }
        if (err == 0) {
            err = X509_set_version(cert, 2) != 1;
        }
        if (err == 0) {
            serial = ASN1_INTEGER_new();
            err = (serial == NULL) || (ASN1_INTEGER_set(serial, 1) != 1)
                || (X509_set_serialNumber(cert, serial) != 1);
        }
        if (err == 0) {
            err = (X509_gmtime_adj(X509_getm_notBefore(cert), 0) == NULL);
        }
        if (err == 0) {
            err = (X509_gmtime_adj(X509_getm_notAfter(cert),
                60L * 60L * 24L) == NULL);
        }
        if (err == 0) {
            err = X509_set_pubkey(cert, k) != 1;
        }
        if (err == 0) {
            name = X509_get_subject_name(cert);
            err = (name == NULL) || (X509_NAME_add_entry_by_txt(name, "CN",
                MBSTRING_ASC, (const unsigned char*)"mldsa-test", -1, -1, 0)
                != 1);
        }
        if (err == 0) {
            err = X509_set_issuer_name(cert, name) != 1;
        }
        if (err == 0) {
            mdctx = EVP_MD_CTX_new();
            err = (mdctx == NULL);
        }
        if (err == 0) {
            err = EVP_DigestSignInit_ex(mdctx, NULL, NULL, wpLibCtx, NULL, k,
                NULL) != 1;
        }
        if (err == 0) {
            rc = X509_sign_ctx(cert, mdctx);
            err = (rc <= 0);
            if (err) PRINT_ERR_MSG("X509_sign_ctx failed");
        }
        if (err == 0) {
            err = X509_verify(cert, k) != 1;
            if (err) PRINT_ERR_MSG("X509_verify failed");
        }

        ASN1_INTEGER_free(serial); serial = NULL;
        EVP_MD_CTX_free(mdctx); mdctx = NULL;
        X509_free(cert); cert = NULL;
        EVP_PKEY_free(k); k = NULL;
    }
    return err;
}

/* A public-only key must not be able to sign: pure streaming sign must reject
 * it rather than producing a bogus signature. */
int test_mldsa_pubonly_sign_fails(void* data)
{
    int err = 0;
    EVP_PKEY* k = NULL;
    EVP_PKEY* pubKey = NULL;
    EVP_PKEY_CTX* ctx = NULL;
    EVP_MD_CTX* mdctx = NULL;
    OSSL_PARAM_BLD* bld = NULL;
    OSSL_PARAM* params = NULL;
    unsigned char* pub = NULL;
    size_t pubLen = 0;
    unsigned char sig[5000];
    size_t sigLen = sizeof(sig);
    const unsigned char msg[] = "no private key here";

    (void)data;
    PRINT_MSG("Public-only key cannot sign");

    err = mldsa_keygen("ML-DSA-65", &k);
    if (err == 0) {
        err = mldsa_get_pub(k, &pub, &pubLen);
    }
    if (err == 0) {
        ctx = EVP_PKEY_CTX_new_from_name(wpLibCtx, "ML-DSA-65", NULL);
        err = (ctx == NULL) || (EVP_PKEY_fromdata_init(ctx) != 1);
    }
    if (err == 0) {
        bld = OSSL_PARAM_BLD_new();
        err = (bld == NULL) || OSSL_PARAM_BLD_push_octet_string(bld,
            OSSL_PKEY_PARAM_PUB_KEY, pub, pubLen) != 1;
        if (err == 0) {
            params = OSSL_PARAM_BLD_to_param(bld);
            err = (params == NULL);
        }
        OSSL_PARAM_BLD_free(bld);
    }
    if (err == 0) {
        err = EVP_PKEY_fromdata(ctx, &pubKey, EVP_PKEY_PUBLIC_KEY, params) != 1;
    }
    if (err == 0) {
        mdctx = EVP_MD_CTX_new();
        err = (mdctx == NULL);
    }
    /* DigestSignInit may succeed; the final sign must fail with no private. */
    if (err == 0) {
        if (EVP_DigestSignInit_ex(mdctx, NULL, NULL, wpLibCtx, NULL, pubKey,
                NULL) == 1) {
            err = (EVP_DigestSign(mdctx, sig, &sigLen, msg, sizeof(msg)) == 1);
        }
        if (err) PRINT_ERR_MSG("public-only key produced a signature");
    }

    EVP_MD_CTX_free(mdctx);
    OSSL_PARAM_free(params);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pubKey);
    EVP_PKEY_free(k);
    OPENSSL_free(pub);
    return err;
}

#ifdef WP_HAVE_EPKI_TEST
int test_mldsa_encode_epki(void* data)
{
    int err = 0;
    EVP_PKEY* pkey = NULL;

    (void)data;

    /* Generate an ML-DSA-44 key via wolfProvider. */
    err = mldsa_keygen("ML-DSA-44", &pkey);

    /* wolfProvider self round-trip (DER and PEM): the encoder output is decoded
     * back by wolfProvider and must match. Stock-OpenSSL interop for ML-DSA
     * encrypted keys depends on separate ML-DSA/PQC work and is not asserted
     * here. */
    if (err == 0) {
        PRINT_MSG("EncryptedPrivateKeyInfo DER: wolfProvider -> wolfProvider");
        err = test_epki_encode_decode(pkey, "DER", "provider=libwolfprov",
            wpLibCtx);
    }
    if (err == 0) {
        PRINT_MSG("EncryptedPrivateKeyInfo PEM: wolfProvider -> wolfProvider");
        err = test_epki_encode_decode(pkey, "PEM", "provider=libwolfprov",
            wpLibCtx);
    }
    if (err == 0) {
        PRINT_MSG("PrivateKeyInfo DER with cipher set must encrypt");
        err = test_pki_cipher_encrypts(pkey, "DER", "provider=libwolfprov",
            wpLibCtx, 1);
    }
    if (err == 0) {
        PRINT_MSG("PrivateKeyInfo PEM with cipher set must encrypt");
        err = test_pki_cipher_encrypts(pkey, "PEM", "provider=libwolfprov",
            wpLibCtx, 1);
    }

    EVP_PKEY_free(pkey);

    return err;
}
#endif /* WP_HAVE_EPKI_TEST */


int test_mldsa_encoder_import_object(void *data)
{
    int err;
    EVP_PKEY* pkey;

    (void)data;

    pkey = EVP_PKEY_Q_keygen(osslLibCtx, NULL, "ML-DSA-44");
    err = (pkey == NULL);
    if (err == 0) {
        err = test_encoder_import_object("ML-DSA-44", pkey);
    }
    EVP_PKEY_free(pkey);

    return err;
}

/**
 * Export the raw public and private key through the key management export.
 *
 * EVP_PKEY_todata reaches the provider's export function, which the
 * parameter getters do not.
 *
 * @param [in]  pkey     ML-DSA key.
 * @param [out] pub      Public key bytes (caller frees).
 * @param [out] pubLen   Length of public key.
 * @param [out] priv     Private key bytes (caller frees).
 * @param [out] privLen  Length of private key.
 * @return  0 on success, non-zero on failure.
 */
static int mldsa_get_raw_pair(EVP_PKEY* pkey, unsigned char** pub,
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
 * Move a raw ML-DSA key from one provider to the other and use it.
 *
 * The imported key signs and the original verifies, and the other way
 * round, so the transfer is shown to be usable rather than byte equal.
 *
 * @param [in] lvl      Parameter set being tested.
 * @param [in] srcCtx   Library context to generate the key in.
 * @param [in] srcProp  Property query for the source provider.
 * @param [in] dstCtx   Library context to import the key into.
 * @param [in] dstProp  Property query for the destination provider.
 * @return  0 on success, non-zero on failure.
 */
static int mldsa_cross_transfer(const mldsa_test_level* lvl,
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
    unsigned char* sig = NULL;
    size_t pubLen = 0;
    size_t pub2Len = 0;
    size_t privLen = 0;
    size_t sigLen = 0;

    err = mldsa_keygen_ex(srcCtx, srcProp, lvl->name, &src);
    if (err == 0) {
        err = mldsa_get_raw_pair(src, &pub, &pubLen, &priv, &privLen);
    }
    if (err == 0) {
        err = (pubLen != lvl->pubKeySize);
        if (err) {
            PRINT_ERR_MSG("Raw public key size does not match the level");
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
        err = mldsa_get_pub(dst, &pub2, &pub2Len);
    }
    if (err == 0) {
        err = (pubLen != pub2Len) || (memcmp(pub, pub2, pubLen) != 0);
        if (err) {
            PRINT_ERR_MSG("Public key changed crossing providers");
        }
    }
    /* The imported key signs, the original verifies. */
    if (err == 0) {
        err = mldsa_sign_msg_ex(dstCtx, dstProp, dst, mldsa_test_msg,
            MLDSA_TEST_MSG_LEN, &sig, &sigLen);
    }
    if (err == 0) {
        err = mldsa_verify_msg_ex(srcCtx, srcProp, src, mldsa_test_msg,
            MLDSA_TEST_MSG_LEN, sig, sigLen) != 1;
        if (err) {
            PRINT_ERR_MSG("Signature from imported key did not verify");
        }
    }

    /* And the other way round, so the imported public key is used too. */
    if (err == 0) {
        OPENSSL_free(sig);
        sig = NULL;
        sigLen = 0;
        err = mldsa_sign_msg_ex(srcCtx, srcProp, src, mldsa_test_msg,
            MLDSA_TEST_MSG_LEN, &sig, &sigLen);
    }
    if (err == 0) {
        err = mldsa_verify_msg_ex(dstCtx, dstProp, dst, mldsa_test_msg,
            MLDSA_TEST_MSG_LEN, sig, sigLen) != 1;
        if (err) {
            PRINT_ERR_MSG("Imported key did not verify the original's "
                "signature");
        }
    }

    OPENSSL_free(pub);
    OPENSSL_free(pub2);
    OPENSSL_free(sig);
    OPENSSL_clear_free(priv, privLen);
    OSSL_PARAM_free(params);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(src);
    EVP_PKEY_free(dst);
    return err;
}

/**
 * Test raw ML-DSA keys moving between wolfProvider and OpenSSL.
 */
int test_mldsa_cross_provider_raw(void* data)
{
    int err = 0;
    size_t i;

    (void)data;

    for (i = 0; (err == 0) && (i < MLDSA_LEVEL_COUNT); i++) {
        const mldsa_test_level* lvl = &mldsa_levels[i];

        PRINT_MSG("Cross-provider raw key OpenSSL to wolfProvider %s",
            lvl->name);
        err = mldsa_cross_transfer(lvl, osslLibCtx, "provider=default",
            wpLibCtx, NULL);
        if (err == 0) {
            PRINT_MSG("Cross-provider raw key wolfProvider to OpenSSL %s",
                lvl->name);
            err = mldsa_cross_transfer(lvl, wpLibCtx, NULL, osslLibCtx,
                "provider=default");
        }
    }
    return err;
}

/*
 * Concurrency: threads share one key, each operation with its own context.
 * The wolfCrypt key holds SHAKE state that signing and verifying update, so
 * the provider must hold the key mutex. Run this under ThreadSanitizer - a
 * plain pass proves little on its own.
 */
#if defined(HAVE_PTHREAD) && !defined(WP_SINGLE_THREADED)

#include <pthread.h>

#define WP_MLDSA_CONC_THREADS   4
#define WP_MLDSA_CONC_ITERS     30
#define WP_MLDSA_CONC_SIG_SZ    4096    /* > ML-DSA-65 signature */

/* Sign/verify API paths cycled by each worker (see wp_mldsa_conc_once). */
static const int wp_mldsa_conc_modes[] = {
    0, 1, 3,
#ifdef WP_HAVE_SHA512
    2, 4                                /* HashML-DSA needs SHA-512 */
#endif
};
#define WP_MLDSA_CONC_MODES \
    (int)(sizeof(wp_mldsa_conc_modes) / sizeof(wp_mldsa_conc_modes[0]))

/* Per-thread state; pkey is deliberately shared by every worker. */
typedef struct {
    EVP_PKEY* pkey;
    int       err;
} wp_mldsa_conc_arg;

/* Sign then verify once with the shared key. Each API path takes the key
 * mutex at its own call site. mode 0: streamed pure ML-DSA (EVP_DigestSign),
 * 1: one-shot EVP_PKEY_sign, 2: HashML-DSA with a SHA-512 pre-hash; 3 and 4
 * repeat 1 and 2 deterministically, which takes the seeded signing branch. */
static int wp_mldsa_conc_once(EVP_PKEY* pkey, int mode)
{
    static const unsigned char msg[] = "ML-DSA shared key";
    unsigned char sig[WP_MLDSA_CONC_SIG_SZ];
    size_t sigLen = sizeof(sig);
    unsigned int det = 1;
    OSSL_PARAM params[2];
    OSSL_PARAM* signParams = NULL;
    const char* md;
    int err;

    if (mode >= 3) {
        params[0] = OSSL_PARAM_construct_uint(
            OSSL_SIGNATURE_PARAM_DETERMINISTIC, &det);
        params[1] = OSSL_PARAM_construct_end();
        signParams = params;
        mode -= 2;
    }
    md = (mode == 2) ? "SHA-512" : NULL;

    if (mode == 1) {
        EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_pkey(wpLibCtx, pkey, NULL);

        err = (ctx == NULL) || (EVP_PKEY_sign_init_ex(ctx, signParams) != 1) ||
              (EVP_PKEY_sign(ctx, sig, &sigLen, msg, sizeof(msg)) != 1) ||
              (EVP_PKEY_verify_init(ctx) != 1) ||
              (EVP_PKEY_verify(ctx, sig, sigLen, msg, sizeof(msg)) != 1);
        EVP_PKEY_CTX_free(ctx);
    }
    else {
        EVP_MD_CTX* mdctx = EVP_MD_CTX_new();

        err = (mdctx == NULL) ||
              (EVP_DigestSignInit_ex(mdctx, NULL, md, wpLibCtx, NULL, pkey,
                  signParams) != 1) ||
              (EVP_DigestSign(mdctx, sig, &sigLen, msg, sizeof(msg)) != 1) ||
              (EVP_DigestVerifyInit_ex(mdctx, NULL, md, wpLibCtx, NULL, pkey,
                  NULL) != 1) ||
              (EVP_DigestVerify(mdctx, sig, sigLen, msg, sizeof(msg)) != 1);
        EVP_MD_CTX_free(mdctx);
    }
    return err;
}

/* Cycle through the sign/verify API paths on the shared key. */
static void* wp_mldsa_conc_worker(void* arg)
{
    wp_mldsa_conc_arg* a = (wp_mldsa_conc_arg*)arg;
    int err = 0;
    int i;

    for (i = 0; (err == 0) && (i < WP_MLDSA_CONC_ITERS); i++) {
        err = wp_mldsa_conc_once(a->pkey,
            wp_mldsa_conc_modes[i % WP_MLDSA_CONC_MODES]);
    }

    a->err = err;
    return NULL;
}

int test_mldsa_concurrent_ops(void* data)
{
    int err;
    EVP_PKEY* pkey = NULL;
    wp_mldsa_conc_arg args[WP_MLDSA_CONC_THREADS];
    pthread_t threads[WP_MLDSA_CONC_THREADS];
    int created = 0;
    int i;

    (void)data;

    PRINT_MSG("One ML-DSA-65 key shared by %d threads", WP_MLDSA_CONC_THREADS);
    err = mldsa_keygen("ML-DSA-65", &pkey);
    for (i = 0; (err == 0) && (i < WP_MLDSA_CONC_THREADS); i++) {
        args[i].pkey = pkey;
        args[i].err = 0;
        if (pthread_create(&threads[i], NULL, wp_mldsa_conc_worker,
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
            PRINT_ERR_MSG("Concurrent thread %d failed", i);
            err = 1;
        }
    }
    EVP_PKEY_free(pkey);

    return err;
}

/* Per-thread state of the first use test. */
typedef struct {
    TEST_GATE*  gate;
    const char* digest;     /* NULL to generate a key instead */
    int         err;
} wp_mldsa_first_use_arg;

/* Digest a byte with wolfProvider. */
static int wp_mldsa_conc_digest(const char* name)
{
    int err;
    unsigned char in = 0;
    unsigned char out[EVP_MAX_MD_SIZE];
    EVP_MD* md = EVP_MD_fetch(wpLibCtx, name, NULL);
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();

    err = (md == NULL) || (ctx == NULL);
    if (err == 0) {
        err = (EVP_DigestInit_ex(ctx, md, NULL) != 1) ||
              (EVP_DigestUpdate(ctx, &in, sizeof(in)) != 1);
    }
    if ((err == 0) && ((EVP_MD_get_flags(md) & EVP_MD_FLAG_XOF) != 0)) {
        err = EVP_DigestFinalXOF(ctx, out, 32) != 1;
    }
    else if (err == 0) {
        err = EVP_DigestFinal_ex(ctx, out, NULL) != 1;
    }
    EVP_MD_CTX_free(ctx);
    EVP_MD_free(md);
    return err;
}

/* Run cold, key generation and the digests race for the same self tests. */
static void* wp_mldsa_first_use_worker(void* arg)
{
    wp_mldsa_first_use_arg* a = (wp_mldsa_first_use_arg*)arg;
    EVP_PKEY* pkey = NULL;

    test_gate_wait(a->gate);
    if (a->digest != NULL) {
        a->err = wp_mldsa_conc_digest(a->digest);
    }
    else {
        a->err = mldsa_keygen("ML-DSA-65", &pkey);
        EVP_PKEY_free(pkey);
    }
    return NULL;
}

int test_mldsa_concurrent_first_use(void* data)
{
    static const char* const digests[] = {
        NULL, NULL, "SHA2-256",
    #ifdef WP_HAVE_SHA3_256
        "SHA3-256",
    #endif
    #ifdef WP_HAVE_SHAKE_256
        "SHAKE-256", "SHAKE-256",
    #endif
    };
    int err = 0;
    TEST_GATE gate = TEST_GATE_INIT;
    wp_mldsa_first_use_arg args[sizeof(digests) / sizeof(digests[0])];
    pthread_t threads[sizeof(digests) / sizeof(digests[0])];
    int count = (int)(sizeof(digests) / sizeof(digests[0]));
    int created = 0;
    int i;

    (void)data;

    PRINT_MSG("ML-DSA-65 key generation and digests in %d threads", count);
    for (i = 0; (err == 0) && (i < count); i++) {
        args[i].gate = &gate;
        args[i].digest = digests[i];
        args[i].err = 0;
        if (pthread_create(&threads[i], NULL, wp_mldsa_first_use_worker,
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
            PRINT_ERR_MSG("Concurrent %s failed",
                (digests[i] != NULL) ? digests[i] : "key generation");
            err = 1;
        }
    }

    return err;
}

#else

int test_mldsa_concurrent_ops(void* data)
{
    (void)data;

    PRINT_MSG("No pthreads in this build - ML-DSA concurrency test not run");

    return 0;
}

int test_mldsa_concurrent_first_use(void* data)
{
    (void)data;

    PRINT_MSG("No pthreads in this build - ML-DSA first use test not run");

    return 0;
}

#endif /* HAVE_PTHREAD && !WP_SINGLE_THREADED */

#endif /* WP_HAVE_MLDSA */
