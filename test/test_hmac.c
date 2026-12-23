/* test_hmac.c
 *
 * Copyright (C) 2006-2025 wolfSSL Inc.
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

#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/err.h>

#include <wolfprovider/internal.h>

#include "unit.h"

#ifdef WP_HAVE_HMAC

static int test_mac_gen_pkey(OSSL_LIB_CTX* libCtx, const char* md,
    const char* pkeyType, unsigned char *pswd, int pswdSz, unsigned char *msg,
    int len, unsigned char *mac, int *macLen)
{
    int err;
    EVP_MD_CTX*   ctx = NULL;
    EVP_PKEY_CTX* pctx = NULL;
    EVP_PKEY*     pkey = NULL;

    err = (ctx = EVP_MD_CTX_new()) == NULL;
    if (err == 0) {
        err = (pkey = EVP_PKEY_new_raw_private_key_ex(libCtx, pkeyType, NULL,
            pswd, pswdSz)) == NULL;
    }
    if (err == 0) {
        err = EVP_DigestSignInit_ex(ctx, &pctx, md, libCtx, NULL, pkey,
            NULL) != 1;
    }
    if (err == 0) {
        err = EVP_DigestSignUpdate(ctx, msg, len/2) != 1;
    }
    if (err == 0) {
        err = EVP_DigestSignUpdate(ctx, msg + len/2, len - len/2) != 1;
    }
    if (err == 0) {
        size_t mlen = (size_t)*macLen;

        err = EVP_DigestSignFinal(ctx, mac, &mlen) != 1;
        *macLen = (int)mlen;
    }
    if (err == 0) {
        PRINT_BUFFER("MAC", mac, *macLen);
    }

    EVP_PKEY_free(pkey);
    EVP_MD_CTX_free(ctx);

    return err;
}

static int test_mac_gen_mac(OSSL_LIB_CTX* libCtx, const char* md,
    const char* pkeyType, unsigned char *pswd, int pswdSz, unsigned char *msg,
    int len, unsigned char *mac, int *macLen)
{
    int err;
    EVP_MAC*      emac = NULL;
    EVP_MAC_CTX*  mctx = NULL;
    size_t outLen;
    OSSL_PARAM    params[3];

    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST,
        (char*)md, 0);
    params[1] = OSSL_PARAM_construct_octet_string(OSSL_MAC_PARAM_KEY,
        (void*)pswd, pswdSz);
    params[2] = OSSL_PARAM_construct_end();

    err = (emac = EVP_MAC_fetch(libCtx, pkeyType, NULL)) == NULL;
    if (err == 0) {
        err = (mctx = EVP_MAC_CTX_new(emac)) == NULL;
    }
    if (err == 0) {
        err = EVP_MAC_CTX_set_params(mctx, params) != 1;
    }
    if (err == 0) {
        err = (EVP_MAC_init(mctx, NULL, 0, NULL)) != 1;
    }
    if (err == 0) {
        err = (EVP_MAC_update(mctx, msg, len)) != 1;
    }
    if (err == 0) {
        err = (EVP_MAC_final(mctx, mac, &outLen, *macLen)) != 1;
    }
    if (err == 0) {
        *macLen = (int)outLen;
        PRINT_BUFFER("MAC", mac, *macLen);
    }

    EVP_MAC_CTX_free(mctx);
    EVP_MAC_free(emac);

    return err;
}

static int test_hmac_create_mac_helper(void *data, const char* md,
    unsigned char* pswd, int pswdSz)
{
    int ret;
    unsigned char exp[128];
    int expLen;
    unsigned char mac[128];
    int macLen;
    unsigned char msg[] = "Test message";
    int len;

    (void)data;
    len    = sizeof(msg);
    macLen = sizeof(mac);
    expLen = sizeof(exp);

    /* generate mac using OpenSSL */
    ret = test_mac_gen_mac(osslLibCtx, md, "HMAC", pswd, pswdSz, msg,
            len, exp, &expLen);
    if (ret != 0) {
        PRINT_MSG("Generate MAC using OpenSSL failed");
    }

    if (ret == 0) {
        memset(mac, 0, sizeof(mac));
        ret = test_mac_gen_mac(wpLibCtx, md, "HMAC", pswd, pswdSz, msg,
            len, mac, &macLen);
        if (ret != 0) {
            PRINT_MSG("Generate MAC using wolfSSL failed");
        }
    }

    if (ret == 0) {
        if (macLen != expLen) {
            PRINT_MSG("generated length and expected length differ");
            ret = -1;
        }
        else {
            if (memcmp(mac, exp, expLen) != 0) {
                PRINT_MSG("generated mac and expected mac differ");
                ret = -1;
            }
        }
    }

    return ret;
}

static int test_hmac_create_pkey_helper(void *data, const char* md,
    unsigned char* pswd, int pswdSz)
{
    int ret;
    unsigned char exp[128];
    int expLen;
    unsigned char mac[128];
    int macLen;
    unsigned char msg[] = "Test message";
    int len;

    (void)data;
    len    = sizeof(msg);
    macLen = sizeof(mac);
    expLen = sizeof(exp);

    /* generate mac using OpenSSL */
    ret = test_mac_gen_pkey(osslLibCtx, md, "HMAC", pswd, pswdSz, msg,
            len, exp, &expLen);
    if (ret != 0) {
        PRINT_MSG("Generate MAC using OpenSSL failed");
    }

    if (ret == 0) {
        memset(mac, 0, sizeof(mac));
        ret = test_mac_gen_pkey(wpLibCtx, md, "HMAC", pswd, pswdSz, msg,
            len, mac, &macLen);
        if (ret != 0) {
            PRINT_MSG("Generate MAC using wolfSSL failed");
        }
    }

    if (ret == 0) {
        if (macLen != expLen) {
            PRINT_MSG("generated length and expected length differ");
            ret = -1;
        }
        else {
            if (memcmp(mac, exp, expLen) != 0) {
                PRINT_MSG("generated mac and expected mac differ");
                ret = -1;
            }
        }
    }

    return ret;
}

static int test_hmac_create_helper(void *data, const char* md,
    unsigned char* pswd, int pswdSz)
{
    int err;

    err = test_hmac_create_mac_helper(data, md, pswd, pswdSz);
    if (err == 0) {
        err = test_hmac_create_pkey_helper(data, md, pswd, pswdSz);
    }

    return err;
}

int test_hmac_create(void *data)
{
    int ret = 0;
    unsigned char pswd[] = "My empire of dirt";
#ifdef WP_HAVE_SHA1
    unsigned char bigPswd[100];

    PRINT_MSG("Testing with SHA1");
    ret = test_hmac_create_helper(data, "SHA-1", pswd, sizeof(pswd));
#ifndef TEST_HMAC_SHORT_KEY_REFUSED
    if (ret == 0) {
        PRINT_MSG("Testing with SHA1, 0 length key");
        ret = test_hmac_create_helper(data, "SHA-1", pswd, 0);
    }
#endif
    if (ret == 0) {
        PRINT_MSG("Testing with SHA1, key length larger than block size");
        RAND_bytes(bigPswd, sizeof(bigPswd));
        ret = test_hmac_create_helper(data, "SHA-1", bigPswd,
                  sizeof(bigPswd));
    }
#endif

#ifdef WP_HAVE_SHA224
    if (ret == 0) {
        PRINT_MSG("Testing with SHA224");
        ret = test_hmac_create_helper(data, "SHA-224", pswd, sizeof(pswd));
    }
#endif

#ifdef WP_HAVE_SHA256
    if (ret == 0) {
        PRINT_MSG("Testing with SHA256");
        ret = test_hmac_create_helper(data, "SHA-256", pswd, sizeof(pswd));
    }
#endif

#ifdef WP_HAVE_SHA384
    if (ret == 0) {
        PRINT_MSG("Testing with SHA384");
        ret = test_hmac_create_helper(data, "SHA-384", pswd, sizeof(pswd));
    }
#endif

#ifdef WP_HAVE_SHA512
    if (ret == 0) {
        PRINT_MSG("Testing with SHA512");
        ret = test_hmac_create_helper(data, "SHA-512", pswd, sizeof(pswd));
    }
#endif

#ifdef WP_HAVE_SHA3
#ifdef WP_HAVE_SHA3_224
    if (ret == 0) {
        PRINT_MSG("Testing with SHA3-224");
        ret = test_hmac_create_helper(data, "SHA3-224", pswd, sizeof(pswd));
    }
#endif
#ifdef WP_HAVE_SHA3_256
    if (ret == 0) {
        PRINT_MSG("Testing with SHA3-256");
        ret = test_hmac_create_helper(data, "SHA3-256", pswd, sizeof(pswd));
    }
#endif
#ifdef WP_HAVE_SHA3_384
    if (ret == 0) {
        PRINT_MSG("Testing with SHA3-384");
        ret = test_hmac_create_helper(data, "SHA3-384", pswd, sizeof(pswd));
    }
#endif
#ifdef WP_HAVE_SHA3_512
    if (ret == 0) {
        PRINT_MSG("Testing with SHA3-512");
        ret = test_hmac_create_helper(data, "SHA3-512", pswd, sizeof(pswd));
    }
#endif
#endif /* WP_HAVE_SHA3 */
    return ret;
}

/* HMAC init with a key but no digest must fail cleanly, not size the key
 * buffer from a negative wc_HashGetBlockSize() (~4 GiB allocation). */
int test_hmac_key_no_digest(void *data)
{
    int err = 0;
    EVP_MAC *emac = NULL;
    EVP_MAC_CTX *mctx = NULL;
    unsigned char key[16];

    (void)data;

    memset(key, 0x0B, sizeof(key));

    emac = EVP_MAC_fetch(wpLibCtx, "HMAC", NULL);
    if (emac == NULL) {
        err = 1;
    }
    if (err == 0) {
        mctx = EVP_MAC_CTX_new(emac);
        err = mctx == NULL;
    }
    if (err == 0) {
        if (EVP_MAC_init(mctx, key, sizeof(key), NULL) == 1) {
            PRINT_ERR_MSG("HMAC init succeeded without a digest");
            err = 1;
        }
    }

    EVP_MAC_CTX_free(mctx);
    EVP_MAC_free(emac);
    return err;
}

/* A context with no usable key must not produce a MAC. */
static int test_hmac_no_key(unsigned char* key, int keyLen)
{
    int err;
    EVP_MAC* mac;
    EVP_MAC_CTX* ctx = NULL;
    OSSL_PARAM params[2];
    char digest[] = "SHA-256";
    unsigned char msg[] = "Test message";
    unsigned char out[64];
    unsigned char exp[64];
    size_t outLen = 0;
    int expLen = sizeof(exp);

    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, digest,
        0);
    params[1] = OSSL_PARAM_construct_end();

    err = (mac = EVP_MAC_fetch(wpLibCtx, "HMAC", NULL)) == NULL;
    if (err == 0) {
        err = (ctx = EVP_MAC_CTX_new(mac)) == NULL;
    }
    if ((err == 0) && (EVP_MAC_init(ctx, NULL, 0, params) == 1)) {
        PRINT_ERR_MSG("HMAC init worked with no key");
        err = 1;
    }
#ifdef TEST_HMAC_SHORT_KEY_REFUSED
    if (err == 0) {
        err = EVP_MAC_init(ctx, key, keyLen, params) != 1;
    }
    if ((err == 0) && (EVP_MAC_init(ctx, key, keyLen - 1, NULL) == 1)) {
        PRINT_ERR_MSG("HMAC accepted a 104-bit key on a keyed context");
        err = 1;
    }
    if ((err == 0) && (EVP_MAC_init(ctx, NULL, 0, NULL) == 1)) {
        PRINT_ERR_MSG("HMAC init worked with no key after a refused key");
        err = 1;
    }
#endif
    if ((err == 0) && (EVP_MAC_update(ctx, msg, sizeof(msg)) == 1)) {
        PRINT_ERR_MSG("HMAC update worked with no key");
        err = 1;
    }
    if ((err == 0) && (EVP_MAC_final(ctx, out, &outLen, sizeof(out)) == 1)) {
        PRINT_ERR_MSG("HMAC produced a MAC with no key");
        err = 1;
    }
    ERR_clear_error();

    if (err == 0) {
        err = EVP_MAC_init(ctx, key, keyLen, params) != 1;
    }
    if (err == 0) {
        err = EVP_MAC_update(ctx, msg, sizeof(msg)) != 1;
    }
    if (err == 0) {
        err = EVP_MAC_final(ctx, out, &outLen, sizeof(out)) != 1;
    }
    if (err == 0) {
        err = test_mac_gen_mac(osslLibCtx, "SHA-256", "HMAC", key, keyLen, msg,
            sizeof(msg), exp, &expLen);
    }
    if ((err == 0) && ((outLen != (size_t)expLen) ||
            (memcmp(out, exp, outLen) != 0))) {
        PRINT_ERR_MSG("HMAC does not match once a key is set");
        err = 1;
    }

    EVP_MAC_CTX_free(ctx);
    EVP_MAC_free(mac);
    return err;
}

/* A FIPS module refuses an HMAC key under 112 bits. */
int test_hmac_short_key(void *data)
{
    int err;
    unsigned char key[14];
#ifdef TEST_HMAC_SHORT_KEY_REFUSED
    unsigned char msg[] = "Test message";
    unsigned char mac[64];
    int macLen = sizeof(mac);
#endif

    memset(key, 0x0b, sizeof(key));

    PRINT_MSG("Testing with a 112-bit key");
    err = test_hmac_create_helper(data, "SHA-256", key, sizeof(key));
#ifdef TEST_HMAC_SHORT_KEY_REFUSED
    if (err == 0) {
        PRINT_MSG("Testing a 104-bit key is refused");
        if (test_mac_gen_mac(wpLibCtx, "SHA-256", "HMAC", key,
                sizeof(key) - 1, msg, sizeof(msg), mac, &macLen) == 0) {
            PRINT_ERR_MSG("HMAC accepted a 104-bit key");
            err = 1;
        }
    }
    if (err == 0) {
        macLen = sizeof(mac);
        if (test_mac_gen_pkey(wpLibCtx, "SHA-256", "HMAC", key,
                sizeof(key) - 1, msg, sizeof(msg), mac, &macLen) == 0) {
            PRINT_ERR_MSG("HMAC signing accepted a 104-bit key");
            err = 1;
        }
    }
    ERR_clear_error();
#else
    if (err == 0) {
        PRINT_MSG("Testing with a 104-bit key");
        err = test_hmac_create_helper(data, "SHA-256", key, sizeof(key) - 1);
    }
#endif
    if (err == 0) {
        PRINT_MSG("Testing a context with no usable key");
        err = test_hmac_no_key(key, sizeof(key));
    }

    return err;
}

/******************************************************************************/

/**
 * Test that HMAC produces consistent results when data is fed in many small
 * updates vs. a single large update. Exercises the chunked update path
 * (F-1639).
 */
static int test_hmac_multi_update_helper(OSSL_LIB_CTX *libCtx)
{
    int err;
    EVP_MAC *emac = NULL;
    EVP_MAC_CTX *ctx = NULL;
    OSSL_PARAM params[3];
    char digest[] = "SHA-256";
    unsigned char key[] = "test-hmac-multi-update-key";
    unsigned char data[4096];
    unsigned char macOne[32];
    unsigned char macMulti[32];
    size_t macOneSz = sizeof(macOne);
    size_t macMultiSz = sizeof(macMulti);
    size_t i;

    RAND_bytes(data, sizeof(data));

    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST,
        digest, 0);
    params[1] = OSSL_PARAM_construct_octet_string(OSSL_MAC_PARAM_KEY,
        (void *)key, sizeof(key));
    params[2] = OSSL_PARAM_construct_end();

    err = (emac = EVP_MAC_fetch(libCtx, "HMAC", NULL)) == NULL;

    /* Single update */
    if (err == 0) {
        err = (ctx = EVP_MAC_CTX_new(emac)) == NULL;
    }
    if (err == 0) {
        err = EVP_MAC_CTX_set_params(ctx, params) != 1;
    }
    if (err == 0) {
        err = EVP_MAC_init(ctx, NULL, 0, NULL) != 1;
    }
    if (err == 0) {
        err = EVP_MAC_update(ctx, data, sizeof(data)) != 1;
    }
    if (err == 0) {
        err = EVP_MAC_final(ctx, macOne, &macOneSz, sizeof(macOne)) != 1;
    }
    EVP_MAC_CTX_free(ctx);
    ctx = NULL;

    /* Many small updates (128 bytes each) */
    if (err == 0) {
        err = (ctx = EVP_MAC_CTX_new(emac)) == NULL;
    }
    if (err == 0) {
        err = EVP_MAC_CTX_set_params(ctx, params) != 1;
    }
    if (err == 0) {
        err = EVP_MAC_init(ctx, NULL, 0, NULL) != 1;
    }
    for (i = 0; err == 0 && i < sizeof(data); i += 128) {
        err = EVP_MAC_update(ctx, data + i, 128) != 1;
    }
    if (err == 0) {
        err = EVP_MAC_final(ctx, macMulti, &macMultiSz,
            sizeof(macMulti)) != 1;
    }
    if (err == 0) {
        if (macOneSz != macMultiSz ||
            memcmp(macOne, macMulti, macOneSz) != 0) {
            PRINT_ERR_MSG("Multi-update HMAC doesn't match single update");
            err = 1;
        }
    }

    EVP_MAC_CTX_free(ctx);
    EVP_MAC_free(emac);
    return err;
}

int test_hmac_multi_update(void *data)
{
    int err;

    (void)data;

    PRINT_MSG("HMAC multi-update with OpenSSL");
    err = test_hmac_multi_update_helper(osslLibCtx);
    if (err == 0) {
        PRINT_MSG("HMAC multi-update with wolfProvider");
        err = test_hmac_multi_update_helper(wpLibCtx);
    }
    return err;
}

/* A second init on the same context, with no key supplied, must reproduce the
 * first MAC. */
static int test_hmac_reinit_helper(OSSL_LIB_CTX *libCtx)
{
    int err;
    EVP_MAC *emac = NULL;
    EVP_MAC_CTX *ctx = NULL;
    OSSL_PARAM params[2];
    char digest[] = "SHA-256";
    unsigned char key[] = "test-hmac-reinit-key";
    unsigned char data[128];
    unsigned char macOne[32];
    unsigned char macTwo[32];
    size_t macOneSz = sizeof(macOne);
    size_t macTwoSz = sizeof(macTwo);

    memset(data, 0x41, sizeof(data));

    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST,
        digest, 0);
    params[1] = OSSL_PARAM_construct_end();

    err = (emac = EVP_MAC_fetch(libCtx, "HMAC", NULL)) == NULL;

    if (err == 0) {
        err = (ctx = EVP_MAC_CTX_new(emac)) == NULL;
    }
    if (err == 0) {
        err = EVP_MAC_init(ctx, key, sizeof(key), params) != 1
           || EVP_MAC_update(ctx, data, sizeof(data)) != 1
           || EVP_MAC_final(ctx, macOne, &macOneSz, sizeof(macOne)) != 1;
    }
    if (err == 0) {
        err = EVP_MAC_init(ctx, NULL, 0, NULL) != 1
           || EVP_MAC_update(ctx, data, sizeof(data)) != 1
           || EVP_MAC_final(ctx, macTwo, &macTwoSz, sizeof(macTwo)) != 1;
    }
    if (err == 0 && ((macOneSz != macTwoSz) ||
            (memcmp(macOne, macTwo, macOneSz) != 0))) {
        PRINT_ERR_MSG("MAC after re-init doesn't match the first MAC");
        err = 1;
    }

    EVP_MAC_CTX_free(ctx);
    EVP_MAC_free(emac);
    return err;
}

int test_hmac_reinit(void *data)
{
    int err;

    (void)data;

    PRINT_MSG("HMAC re-init with OpenSSL");
    err = test_hmac_reinit_helper(osslLibCtx);
    if (err == 0) {
        PRINT_MSG("HMAC re-init with wolfProvider");
        err = test_hmac_reinit_helper(wpLibCtx);
    }
    return err;
}

int test_hmac_dup(void *data)
{
    int ret = 0;
    EVP_MAC* emac = NULL;
    EVP_MAC_CTX* src = NULL;
    EVP_MAC_CTX* dup = NULL;
    OSSL_PARAM params[3];
    char digest[] = "SHA-256";
    unsigned char key[] = "My empire of dirt";
    unsigned char prefix[] = "dup-prefix";
    unsigned char tailA[] = "-tail-a";
    unsigned char tailB[] = "-tail-b";
    unsigned char msgA[sizeof(prefix) + sizeof(tailA)];
    unsigned char msgB[sizeof(prefix) + sizeof(tailB)];
    unsigned char macA[32];
    unsigned char macB[32];
    unsigned char expA[32];
    unsigned char expB[32];
    size_t macASz = sizeof(macA);
    size_t macBSz = sizeof(macB);
    int expASz = sizeof(expA);
    int expBSz = sizeof(expB);

    (void)data;

    PRINT_MSG("Testing HMAC context dup");

    /* Build full messages for one-shot expected MAC calculations. */
    memcpy(msgA, prefix, sizeof(prefix));
    memcpy(msgA + sizeof(prefix), tailA, sizeof(tailA));
    memcpy(msgB, prefix, sizeof(prefix));
    memcpy(msgB + sizeof(prefix), tailB, sizeof(tailB));

    /* Compute expected MACs. */
    ret = test_mac_gen_mac(wpLibCtx, "SHA-256", "HMAC", key, sizeof(key),
        msgA, (int)sizeof(msgA), expA, &expASz);
    if (ret != 0) {
        PRINT_MSG("Generate expected MAC A failed");
    }
    if (ret == 0) {
        ret = test_mac_gen_mac(wpLibCtx, "SHA-256", "HMAC", key, sizeof(key),
            msgB, (int)sizeof(msgB), expB, &expBSz);
        if (ret != 0) {
            PRINT_MSG("Generate expected MAC B failed");
        }
    }

    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST,
        digest, 0);
    params[1] = OSSL_PARAM_construct_octet_string(OSSL_MAC_PARAM_KEY,
        (void*)key, sizeof(key));
    params[2] = OSSL_PARAM_construct_end();

    if (ret == 0) {
        ret = (emac = EVP_MAC_fetch(wpLibCtx, "HMAC", NULL)) == NULL;
    }
    if (ret == 0) {
        ret = (src = EVP_MAC_CTX_new(emac)) == NULL;
    }
    if (ret == 0) {
        ret = EVP_MAC_CTX_set_params(src, params) != 1;
    }
    if (ret == 0) {
        ret = EVP_MAC_init(src, NULL, 0, NULL) != 1;
    }
    if (ret == 0) {
        ret = EVP_MAC_update(src, prefix, sizeof(prefix)) != 1;
    }
    /* Duplicate after partial update. */
    if (ret == 0) {
        ret = (dup = EVP_MAC_CTX_dup(src)) == NULL;
    }
    if (ret == 0) {
        ret = EVP_MAC_update(src, tailA, sizeof(tailA)) != 1;
    }
    if (ret == 0) {
        ret = EVP_MAC_update(dup, tailB, sizeof(tailB)) != 1;
    }
    if (ret == 0) {
        ret = EVP_MAC_final(src, macA, &macASz, sizeof(macA)) != 1;
    }
    if (ret == 0) {
        ret = EVP_MAC_final(dup, macB, &macBSz, sizeof(macB)) != 1;
    }
    if (ret == 0) {
        if ((macASz != (size_t)expASz) || (memcmp(macA, expA, macASz) != 0)) {
            PRINT_MSG("Duplicated source context MAC mismatch");
            ret = -1;
        }
    }
    if (ret == 0) {
        if ((macBSz != (size_t)expBSz) || (memcmp(macB, expB, macBSz) != 0)) {
            PRINT_MSG("Duplicated destination context MAC mismatch");
            ret = -1;
        }
    }

    EVP_MAC_CTX_free(dup);
    EVP_MAC_CTX_free(src);
    EVP_MAC_free(emac);

    return ret;
}

int test_mac_key_match(void *data)
{
    int ret = 0;
    EVP_PKEY *pkey1 = NULL;
    EVP_PKEY *pkey2 = NULL;
    EVP_PKEY *pkey3 = NULL;
    unsigned char key1[] = "matching-key-value-1234";
    unsigned char key2[] = "different-key-value-567";

    (void)data;

    PRINT_MSG("Testing MAC key match with CRYPTO_memcmp");

    /* Create two keys with the same key material. */
    pkey1 = EVP_PKEY_new_raw_private_key_ex(wpLibCtx, "HMAC", NULL,
        key1, sizeof(key1));
    if (pkey1 == NULL) {
        PRINT_MSG("Failed to create pkey1");
        ret = 1;
    }
    if (ret == 0) {
        pkey2 = EVP_PKEY_new_raw_private_key_ex(wpLibCtx, "HMAC", NULL,
            key1, sizeof(key1));
        if (pkey2 == NULL) {
            PRINT_MSG("Failed to create pkey2");
            ret = 1;
        }
    }

    /* Verify same keys match. */
    if (ret == 0) {
        if (EVP_PKEY_eq(pkey1, pkey2) != 1) {
            PRINT_MSG("Same keys should match but don't");
            ret = -1;
        }
    }

    /* Create a third key with different material. */
    if (ret == 0) {
        pkey3 = EVP_PKEY_new_raw_private_key_ex(wpLibCtx, "HMAC", NULL,
            key2, sizeof(key2));
        if (pkey3 == NULL) {
            PRINT_MSG("Failed to create pkey3");
            ret = 1;
        }
    }

    /* Verify different keys don't match. */
    if (ret == 0) {
        if (EVP_PKEY_eq(pkey1, pkey3) == 1) {
            PRINT_MSG("Different keys should not match but do");
            ret = -1;
        }
    }

    EVP_PKEY_free(pkey3);
    EVP_PKEY_free(pkey2);
    EVP_PKEY_free(pkey1);

    return ret;
}

int test_mac_sig_dup(void *data)
{
    int ret = 0;
    EVP_MD_CTX *ctx = NULL;
    EVP_MD_CTX *dupCtx = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    EVP_PKEY *pkey = NULL;
    unsigned char key[] = "My empire of dirt";
    unsigned char prefix[] = "dup-prefix";
    unsigned char tailA[] = "-tail-a";
    unsigned char tailB[] = "-tail-b";
    unsigned char msgA[sizeof(prefix) + sizeof(tailA)];
    unsigned char msgB[sizeof(prefix) + sizeof(tailB)];
    unsigned char macA[64];
    unsigned char macB[64];
    unsigned char expA[64];
    unsigned char expB[64];
    size_t macASz = sizeof(macA);
    size_t macBSz = sizeof(macB);
    int expASz = sizeof(expA);
    int expBSz = sizeof(expB);

    (void)data;

    PRINT_MSG("Testing MAC sig context dup (ref counting)");

    /* Build full messages for expected MAC computation. */
    memcpy(msgA, prefix, sizeof(prefix));
    memcpy(msgA + sizeof(prefix), tailA, sizeof(tailA));
    memcpy(msgB, prefix, sizeof(prefix));
    memcpy(msgB + sizeof(prefix), tailB, sizeof(tailB));

    /* Compute expected MACs via one-shot HMAC. */
    ret = test_mac_gen_mac(wpLibCtx, "SHA-256", "HMAC", key, sizeof(key),
        msgA, (int)sizeof(msgA), expA, &expASz);
    if (ret == 0) {
        ret = test_mac_gen_mac(wpLibCtx, "SHA-256", "HMAC", key, sizeof(key),
            msgB, (int)sizeof(msgB), expB, &expBSz);
    }

    if (ret == 0) {
        pkey = EVP_PKEY_new_raw_private_key_ex(wpLibCtx, "HMAC", NULL,
            key, sizeof(key));
        if (pkey == NULL) {
            PRINT_MSG("Failed to create HMAC pkey");
            ret = 1;
        }
    }

    if (ret == 0) {
        ctx = EVP_MD_CTX_new();
        if (ctx == NULL) {
            ret = 1;
        }
    }
    if (ret == 0) {
        ret = EVP_DigestSignInit_ex(ctx, &pctx, "SHA-256", wpLibCtx, NULL,
            pkey, NULL) != 1;
    }
    if (ret == 0) {
        ret = EVP_DigestSignUpdate(ctx, prefix, sizeof(prefix)) != 1;
    }

    /* Duplicate the signing context mid-stream. */
    if (ret == 0) {
        dupCtx = EVP_MD_CTX_new();
        if (dupCtx == NULL) {
            ret = 1;
        }
    }
    if (ret == 0) {
        ret = EVP_MD_CTX_copy_ex(dupCtx, ctx) != 1;
    }

    /* Feed different tails and finalize. */
    if (ret == 0) {
        ret = EVP_DigestSignUpdate(ctx, tailA, sizeof(tailA)) != 1;
    }
    if (ret == 0) {
        ret = EVP_DigestSignFinal(ctx, macA, &macASz) != 1;
    }
    if (ret == 0) {
        ret = EVP_DigestSignUpdate(dupCtx, tailB, sizeof(tailB)) != 1;
    }
    if (ret == 0) {
        ret = EVP_DigestSignFinal(dupCtx, macB, &macBSz) != 1;
    }

    /* Verify each branch matches its expected MAC. */
    if (ret == 0) {
        if ((macASz != (size_t)expASz) || (memcmp(macA, expA, macASz) != 0)) {
            PRINT_MSG("Source sig context MAC mismatch after dup");
            ret = -1;
        }
    }
    if (ret == 0) {
        if ((macBSz != (size_t)expBSz) || (memcmp(macB, expB, macBSz) != 0)) {
            PRINT_MSG("Duplicated sig context MAC mismatch");
            ret = -1;
        }
    }

    EVP_MD_CTX_free(dupCtx);
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);

    return ret;
}

/* The two-pass EVP_DigestSignFinal() contract: a NULL signature buffer is a
 * size query that reports the MAC length without finalizing, so the same
 * context can then produce the MAC into the allocated buffer. */
int test_hmac_size_query(void *data)
{
    int ret = 0;
    EVP_MD_CTX* ctx = NULL;
    EVP_PKEY* pkey = NULL;
    unsigned char key[32];
    unsigned char msg[32];
    unsigned char mac[EVP_MAX_MD_SIZE];
    size_t macSz = 0;

    (void)data;

    memset(key, 0x0b, sizeof(key));
    memset(msg, 0x41, sizeof(msg));

    PRINT_MSG("Testing HMAC EVP_DigestSignFinal size query (NULL buffer)");

    pkey = EVP_PKEY_new_raw_private_key_ex(wpLibCtx, "HMAC", NULL, key,
        sizeof(key));
    if (pkey == NULL) {
        ret = 1;
    }
    if (ret == 0) {
        ctx = EVP_MD_CTX_new();
        if (ctx == NULL) {
            ret = 1;
        }
    }
    if (ret == 0) {
        ret = EVP_DigestSignInit_ex(ctx, NULL, "SHA-256", wpLibCtx, NULL, pkey,
            NULL) != 1;
    }
    if (ret == 0) {
        ret = EVP_DigestSignUpdate(ctx, msg, sizeof(msg)) != 1;
    }

    /* First pass - NULL buffer must report the MAC size. */
    if (ret == 0) {
        if (EVP_DigestSignFinal(ctx, NULL, &macSz) != 1) {
            PRINT_MSG("HMAC size query failed");
            ret = 1;
        }
        else if (macSz != (size_t)EVP_MD_get_size(EVP_sha256())) {
            PRINT_ERR_MSG("HMAC size query reported %zu, expected %d", macSz,
                EVP_MD_get_size(EVP_sha256()));
            ret = 1;
        }
    }

    /* Second pass - the same context must still produce the MAC. */
    if (ret == 0) {
        if (EVP_DigestSignFinal(ctx, mac, &macSz) != 1) {
            PRINT_MSG("HMAC sign after size query failed");
            ret = 1;
        }
    }
    if (ret == 0) {
        PRINT_BUFFER("MAC", mac, (int)macSz);
    }

    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);

    return ret;
}

static int test_hmac_tls_record_mac(EVP_PKEY* pkey,
    const unsigned char* header, const unsigned char* msg, size_t msgLen,
    size_t tlsDataSize, unsigned char* mac, size_t* macLen)
{
    int ret;
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    EVP_PKEY_CTX* pctx = NULL;

    ret = ctx == NULL;
    if (ret == 0) {
        ret = EVP_DigestSignInit_ex(ctx, &pctx, "SHA-256", wpLibCtx, NULL,
            pkey, NULL) != 1;
    }
    if ((ret == 0) && (tlsDataSize > 0)) {
        OSSL_PARAM params[2];

        params[0] = OSSL_PARAM_construct_size_t(OSSL_MAC_PARAM_TLS_DATA_SIZE,
            &tlsDataSize);
        params[1] = OSSL_PARAM_construct_end();
        ret = EVP_PKEY_CTX_set_params(pctx, params) != 1;
    }
    if (ret == 0) {
        ret = EVP_DigestSignUpdate(ctx, header, 13) != 1;
    }
    if (ret == 0) {
        ret = EVP_DigestSignUpdate(ctx, msg, msgLen) != 1;
    }
    if (ret == 0) {
        ret = EVP_DigestSignFinal(ctx, mac, macLen) != 1;
    }

    EVP_MD_CTX_free(ctx);

    return ret;
}

/* Setting TLS_DATA_SIZE must not change the record MAC. */
int test_hmac_tls_data_size(void *data)
{
    int ret = 0;
    unsigned char key[32];
    unsigned char header[13];
    /* Whole record: 100 bytes of data, 32 byte MAC and 12 bytes of padding. */
    unsigned char record[144];
    size_t msgLen = 100;
    unsigned char mac[EVP_MAX_MD_SIZE];
    unsigned char macTls[EVP_MAX_MD_SIZE];
    size_t macSz = sizeof(mac);
    size_t macTlsSz = sizeof(macTls);
    EVP_PKEY* pkey = NULL;
    EVP_MAC* hmacAlg = NULL;

    (void)data;

    memset(key, 0x0b, sizeof(key));
    memset(header, 0x03, sizeof(header));
    memset(record, 0x41, sizeof(record));

    PRINT_MSG("Testing HMAC with OSSL_MAC_PARAM_TLS_DATA_SIZE");

    hmacAlg = EVP_MAC_fetch(wpLibCtx, "HMAC", NULL);
    if (hmacAlg == NULL) {
        ret = 1;
    }
    else {
        const OSSL_PARAM* settable = EVP_MAC_settable_ctx_params(hmacAlg);

        if ((settable == NULL) || (OSSL_PARAM_locate_const(settable,
                OSSL_MAC_PARAM_TLS_DATA_SIZE) == NULL)) {
            PRINT_MSG("TLS_DATA_SIZE is not settable");
            ret = 1;
        }
        EVP_MAC_free(hmacAlg);
    }
    if (ret == 0) {
        pkey = EVP_PKEY_new_raw_private_key_ex(wpLibCtx, "HMAC", NULL, key,
            sizeof(key));
        if (pkey == NULL) {
            ret = 1;
        }
    }
    if (ret == 0) {
        ret = test_hmac_tls_record_mac(pkey, header, record, msgLen, 0, mac,
            &macSz);
    }
    if (ret == 0) {
        ret = test_hmac_tls_record_mac(pkey, header, record, msgLen,
            sizeof(record), macTls, &macTlsSz);
    }
    if (ret == 0) {
        if ((macSz != macTlsSz) || (memcmp(mac, macTls, macSz) != 0)) {
            PRINT_MSG("MAC differs when TLS_DATA_SIZE is set");
            ret = 1;
        }
    }
    if (ret == 0) {
        PRINT_BUFFER("MAC", macTls, (int)macTlsSz);
    }

    EVP_PKEY_free(pkey);

    return ret;
}

/* Blocks a hash processes for a message of len bytes, including the block
 * holding the padding and encoded length. */
static int test_hmac_hash_blocks(size_t len, size_t blockSz, size_t lenSz)
{
    return (int)(len / blockSz) + 1 +
        (((len % blockSz) >= (blockSz - lenSz)) ? 1 : 0);
}

/* The dummy blocks hashed in final must make the total number of blocks the
 * same for every data length in a record of a fixed padded size. */
int test_hmac_tls_dummy_blocks(void *data)
{
    static const struct {
        enum wc_HashType type;
        size_t macSize;
        size_t blockSz;
        size_t lenSz;
    } hashes[] = {
        { WC_HASH_TYPE_SHA256, 32, 64,  8  },
#ifdef WP_HAVE_SHA384
        { WC_HASH_TYPE_SHA384, 48, 128, 16 },
#endif
    };
    int ret = 0;
    size_t h;

    (void)data;

    PRINT_MSG("Testing TLS record MAC block equalization");

    for (h = 0; (ret == 0) && (h < sizeof(hashes) / sizeof(*hashes)); h++) {
        size_t tlsDataSize = hashes[h].macSize + 1 + 300;
        size_t maxLen = tlsDataSize - hashes[h].macSize;
        size_t dataLen;
        int total = 0;

        /* Sweeping every data length covers both sides of each padding
         * boundary of the hash. */
        for (dataLen = 0; dataLen <= maxLen; dataLen++) {
            int blocks = test_hmac_hash_blocks(13 + dataLen, hashes[h].blockSz,
                hashes[h].lenSz);
            int dummy = wp_hmac_tls_dummy_blocks(hashes[h].type,
                hashes[h].macSize, tlsDataSize, 13 + dataLen);

            if (dataLen == 0) {
                total = blocks + dummy;
            }
            else if (blocks + dummy != total) {
                PRINT_ERR_MSG("Data length %d hashes %d blocks, expected %d",
                    (int)dataLen, blocks + dummy, total);
                ret = 1;
                break;
            }
        }
    }

    return ret;
}

#endif /* WP_HAVE_HMAC */

