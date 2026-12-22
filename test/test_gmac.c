/* test_gmac.c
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

#include "unit.h"

#ifdef WP_HAVE_GMAC

static int test_gmac_gen_mac(OSSL_LIB_CTX* libCtx, const char *c,
    unsigned char* iv, int ivSz, unsigned char *key, int keySz,
    unsigned char *msg, int len, unsigned char *out, int *outLen)
{
    int err;
    EVP_MAC*      emac = NULL;
    EVP_MAC_CTX*  mctx = NULL;
    size_t        outSz;
    OSSL_PARAM    params[4];

    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_CIPHER,
        (char*)c, 0);
    params[1] = OSSL_PARAM_construct_octet_string(OSSL_MAC_PARAM_KEY,
        (void*)key, keySz);
    params[2] = OSSL_PARAM_construct_octet_string(OSSL_MAC_PARAM_IV,
        (void*)iv, ivSz);
    params[3] = OSSL_PARAM_construct_end();

    err = (emac = EVP_MAC_fetch(libCtx, "GMAC", NULL)) == NULL;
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
        err = (EVP_MAC_final(mctx, out, &outSz, *outLen)) != 1;
    }
    if (err == 0) {
        *outLen = (int)outSz;
        PRINT_BUFFER("GMAC", out, *outLen);
    }

    EVP_MAC_CTX_free(mctx);
    EVP_MAC_free(emac);

    return err;
}

static int test_gmac_create_helper(unsigned char *in, int inSz,
    unsigned char* iv, int ivSz, unsigned char *key, int keySz, const char* c)
{
    int ret;
    unsigned char exp[16];
    int expLen = sizeof(exp);
    unsigned char mac[16];
    int macLen = sizeof(mac);

    /* generate mac using OpenSSL */
    ret = test_gmac_gen_mac(osslLibCtx, c, iv, ivSz, key, keySz, in, inSz,
        exp, &expLen);
    if (ret != 0) {
        PRINT_MSG("Generate MAC using OpenSSL failed");
    }

    if (ret == 0) {
        memset(mac, 0, sizeof(mac));
        ret = test_gmac_gen_mac(wpLibCtx, c, iv, ivSz, key, keySz, in, inSz,
            mac, &macLen);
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

/* A FIPS build takes the short IV only with the v7 indicator, and refuses it
 * when built with WC_FIPS_AESGCM_NO_SHORT_NONCES. */
#if !defined(HAVE_FIPS) || (FIPS_VERSION_GE(7,0) && \
    defined(WC_HAVE_FIPS_INDICATOR) && !defined(FIPS_NO_WRAPPERS) && \
    !defined(WC_FIPS_AESGCM_NO_SHORT_NONCES))
#define TEST_GMAC_SHORT_IV

#ifdef HAVE_FIPS
#define TEST_GMAC_FIPS_INDICATOR
/* OpenSSL names the parameter from 3.4; the provider always has it. */
#ifdef OSSL_MAC_PARAM_FIPS_APPROVED_INDICATOR
    #define TEST_GMAC_PARAM_FIPS_IND OSSL_MAC_PARAM_FIPS_APPROVED_INDICATOR
#else
    #define TEST_GMAC_PARAM_FIPS_IND "fips-indicator"
#endif
#endif

/* One MAC on a reused context, with the indicator expected after it. */
typedef struct GmacShortIvStep {
    const char* msg;
    int setKey;
    int ivSz;
    int indicator;
} GmacShortIvStep;

/* MAC with wolfProvider, then compare with OpenSSL and check the indicator. */
static int test_gmac_short_iv_step(EVP_MAC_CTX* mctx,
    const GmacShortIvStep* step)
{
    static unsigned char key[32] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    };
    static unsigned char iv[12] = {
        0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7,
        0xa8, 0xa9, 0xaa, 0xab
    };
    static unsigned char in[] = "I'm gonna break my rusty cage and run";
    int err;
    unsigned char exp[16];
    int expLen = sizeof(exp);
    unsigned char mac[16];
    size_t macLen = 0;
    OSSL_PARAM params[3];
#ifdef TEST_GMAC_FIPS_INDICATOR
    int indicator = -1;
    OSSL_PARAM getParams[2];

    getParams[0] = OSSL_PARAM_construct_int(TEST_GMAC_PARAM_FIPS_IND,
        &indicator);
    getParams[1] = OSSL_PARAM_construct_end();
#endif

    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_CIPHER,
        (char*)"AES-256-GCM", 0);
    params[1] = OSSL_PARAM_construct_octet_string(OSSL_MAC_PARAM_IV, iv,
        step->ivSz);
    params[2] = OSSL_PARAM_construct_end();

    PRINT_MSG("GMAC %s", step->msg);
    err = test_gmac_gen_mac(osslLibCtx, "AES-256-GCM", iv, step->ivSz, key,
        sizeof(key), in, sizeof(in), exp, &expLen);
    if (err == 0) {
        err = EVP_MAC_init(mctx, step->setKey ? key : NULL,
            step->setKey ? sizeof(key) : 0, params) != 1;
    }
    if (err == 0) {
        err = EVP_MAC_update(mctx, in, sizeof(in)) != 1;
    }
    if (err == 0) {
        err = EVP_MAC_final(mctx, mac, &macLen, sizeof(mac)) != 1;
    }
    if ((err == 0) && ((macLen != (size_t)expLen) ||
            (memcmp(mac, exp, macLen) != 0))) {
        PRINT_MSG("generated mac and expected mac differ");
        err = 1;
    }
#ifdef TEST_GMAC_FIPS_INDICATOR
    if ((err == 0) && (EVP_MAC_CTX_get_params(mctx, getParams) != 1)) {
        PRINT_MSG("GMAC FIPS indicator not readable");
        err = 1;
    }
    if ((err == 0) && (indicator != step->indicator)) {
        PRINT_MSG("GMAC FIPS indicator is %d", indicator);
        err = 1;
    }
#endif

    return err;
}

/*
 * GMAC with an IV under 96 bits creates the same MAC as OpenSSL. FIPS v7 flags
 * it, and the key until it is set again, as not approved.
 */
static int test_gmac_short_iv(void)
{
    static const GmacShortIvStep steps[] = {
        { "96-bit IV reads as approved",                1, 12, 1 },
        { "64-bit IV reads as not approved",            0,  8, 0 },
        { "96-bit IV, same key, is still not approved", 0, 12, 0 },
        { "96-bit IV, key set again, reads as approved", 1, 12, 1 }
    };
    static const GmacShortIvStep dupStep =
        { "96-bit IV on a copy of a marked key",        0, 12, 0 };
    int err = 0;
    size_t i;
    EVP_MAC* emac = NULL;
    EVP_MAC_CTX* mctx = NULL;
    EVP_MAC_CTX* dupCtx = NULL;

    emac = EVP_MAC_fetch(wpLibCtx, "GMAC", NULL);
    if (emac == NULL) {
        err = 1;
    }
    if (err == 0) {
        mctx = EVP_MAC_CTX_new(emac);
        if (mctx == NULL) {
            err = 1;
        }
    }
    for (i = 0; (err == 0) && (i < (sizeof(steps) / sizeof(*steps))); i++) {
        err = test_gmac_short_iv_step(mctx, &steps[i]);
        /* The copy is made while the key is marked. */
        if ((err == 0) && (i == 1)) {
            dupCtx = EVP_MAC_CTX_dup(mctx);
            if (dupCtx == NULL) {
                err = 1;
            }
        }
    }
    if (err == 0) {
        err = test_gmac_short_iv_step(dupCtx, &dupStep);
    }

    EVP_MAC_CTX_free(dupCtx);
    EVP_MAC_CTX_free(mctx);
    EVP_MAC_free(emac);
    return err;
}
#endif

int test_gmac_create(void *data)
{
    int ret = 0;
    unsigned char in[] = "I'm gonna break my rusty cage and run";
    int inSz;

    unsigned char key[] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07
    };
    int keySz;
    unsigned char iv[] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x00, 0x01, 0x02, 0x03
    };
    int ivSz;

    (void)data;

    inSz = sizeof(in);
    ivSz = sizeof(iv);

    PRINT_MSG("Testing with 256 bit KEY");
    keySz = 32;
    ret = test_gmac_create_helper(in, inSz, iv, ivSz, key, keySz,
        "AES-256-GCM");

    if (ret == 0) {
        PRINT_MSG("Testing with 128 bit KEY");
        keySz = 16;
        ret = test_gmac_create_helper(in, inSz, iv, ivSz, key, keySz,
            "AES-128-GCM");
    }

    if (ret == 0) {
        PRINT_MSG("Testing with a 192 bit KEY");
        keySz = 24;
        ret = test_gmac_create_helper(in, inSz, iv, ivSz, key, keySz,
            "AES-192-GCM");
    }
#ifdef TEST_GMAC_SHORT_IV
    if (ret == 0) {
        ret = test_gmac_short_iv();
    }
#endif

    return ret;
}

/**
 * Test that one GMAC context can be reset by calling EVP_MAC_init() again,
 * both after EVP_MAC_final() and mid-stream, reusing the cached key.
 */
static int test_gmac_reinit_helper(OSSL_LIB_CTX* libCtx, unsigned char *macA,
    unsigned char *macB)
{
    int err;
    EVP_MAC *emac = NULL;
    EVP_MAC_CTX *ctx = NULL;
    OSSL_PARAM params[4];
    OSSL_PARAM ivParams[2];
    char cipher[] = "AES-256-GCM";
    unsigned char key[] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07
    };
    unsigned char iv[] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x00, 0x01, 0x02, 0x03
    };
    unsigned char msgA[32];
    unsigned char msgB[21];
    unsigned char macC[AES_BLOCK_SIZE];
    unsigned char macD[AES_BLOCK_SIZE];
    size_t macASz = AES_BLOCK_SIZE;
    size_t macBSz = AES_BLOCK_SIZE;
    size_t macCSz = sizeof(macC);
    size_t macDSz = sizeof(macD);

    memset(msgA, 0x41, sizeof(msgA));
    memset(msgB, 0x5a, sizeof(msgB));

    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_CIPHER,
        cipher, 0);
    params[1] = OSSL_PARAM_construct_octet_string(OSSL_MAC_PARAM_KEY,
        (void *)key, sizeof(key));
    params[2] = OSSL_PARAM_construct_octet_string(OSSL_MAC_PARAM_IV,
        (void *)iv, sizeof(iv));
    params[3] = OSSL_PARAM_construct_end();
    /* The IV has to be set again on each init to restart the calculation. */
    ivParams[0] = params[2];
    ivParams[1] = OSSL_PARAM_construct_end();

    err = (emac = EVP_MAC_fetch(libCtx, "GMAC", NULL)) == NULL;
    if (err == 0) {
        err = (ctx = EVP_MAC_CTX_new(emac)) == NULL;
    }

    /* First round with the cipher, key and IV installed by init. */
    if (err == 0) {
        err = EVP_MAC_init(ctx, NULL, 0, params) != 1;
    }
    if (err == 0) {
        err = EVP_MAC_update(ctx, msgA, sizeof(msgA)) != 1;
    }
    if (err == 0) {
        err = EVP_MAC_final(ctx, macA, &macASz, AES_BLOCK_SIZE) != 1;
    }

    /* Reset after final and MAC a different message with the cached key. */
    if (err == 0) {
        err = EVP_MAC_init(ctx, NULL, 0, ivParams) != 1;
    }
    if (err == 0) {
        err = EVP_MAC_update(ctx, msgB, sizeof(msgB)) != 1;
    }
    if (err == 0) {
        err = EVP_MAC_final(ctx, macB, &macBSz, AES_BLOCK_SIZE) != 1;
    }

    /* The first message must produce the first MAC again. */
    if (err == 0) {
        err = EVP_MAC_init(ctx, NULL, 0, ivParams) != 1;
    }
    if (err == 0) {
        err = EVP_MAC_update(ctx, msgA, sizeof(msgA)) != 1;
    }
    if (err == 0) {
        err = EVP_MAC_final(ctx, macC, &macCSz, sizeof(macC)) != 1;
    }
    if ((err == 0) && ((macCSz != macASz) ||
            (memcmp(macC, macA, macASz) != 0))) {
        PRINT_ERR_MSG("GMAC after reset doesn't match the first MAC");
        err = 1;
    }

    /* A reset mid-stream must discard the data buffered so far. */
    if (err == 0) {
        err = EVP_MAC_init(ctx, NULL, 0, ivParams) != 1;
    }
    if (err == 0) {
        err = EVP_MAC_update(ctx, msgA, sizeof(msgA)) != 1;
    }
    if (err == 0) {
        err = EVP_MAC_init(ctx, NULL, 0, ivParams) != 1;
    }
    if (err == 0) {
        err = EVP_MAC_update(ctx, msgB, sizeof(msgB)) != 1;
    }
    if (err == 0) {
        err = EVP_MAC_final(ctx, macD, &macDSz, sizeof(macD)) != 1;
    }
    if ((err == 0) && ((macDSz != macBSz) ||
            (memcmp(macD, macB, macBSz) != 0))) {
        PRINT_ERR_MSG("GMAC after mid-stream reset covers stale data");
        err = 1;
    }

    EVP_MAC_CTX_free(ctx);
    EVP_MAC_free(emac);
    return err;
}

int test_gmac_reinit(void *data)
{
    int err;
    unsigned char osslMacA[AES_BLOCK_SIZE];
    unsigned char osslMacB[AES_BLOCK_SIZE];
    unsigned char wpMacA[AES_BLOCK_SIZE];
    unsigned char wpMacB[AES_BLOCK_SIZE];

    (void)data;

    PRINT_MSG("GMAC context reset with OpenSSL");
    err = test_gmac_reinit_helper(osslLibCtx, osslMacA, osslMacB);
    if (err == 0) {
        PRINT_MSG("GMAC context reset with wolfProvider");
        err = test_gmac_reinit_helper(wpLibCtx, wpMacA, wpMacB);
    }
    if ((err == 0) && (memcmp(osslMacA, wpMacA, AES_BLOCK_SIZE) != 0)) {
        PRINT_ERR_MSG("First GMAC doesn't match OpenSSL");
        err = 1;
    }
    if ((err == 0) && (memcmp(osslMacB, wpMacB, AES_BLOCK_SIZE) != 0)) {
        PRINT_ERR_MSG("GMAC after reset doesn't match OpenSSL");
        err = 1;
    }
    return err;
}

int test_gmac_dup(void *data)
{
    int ret = 0;
    EVP_MAC* emac = NULL;
    EVP_MAC_CTX* src = NULL;
    EVP_MAC_CTX* dup = NULL;
    OSSL_PARAM params[4];
    char cipher[] = "AES-256-GCM";
    unsigned char key[] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07
    };
    unsigned char iv[] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x00, 0x01, 0x02, 0x03
    };
    unsigned char prefix[] = "dup-prefix";
    unsigned char tailA[] = "-tail-a";
    unsigned char tailB[] = "-tail-b";
    unsigned char msgA[sizeof(prefix) + sizeof(tailA)];
    unsigned char msgB[sizeof(prefix) + sizeof(tailB)];
    unsigned char macA[16];
    unsigned char macB[16];
    unsigned char expA[16];
    unsigned char expB[16];
    size_t macASz = sizeof(macA);
    size_t macBSz = sizeof(macB);
    int expASz = sizeof(expA);
    int expBSz = sizeof(expB);

    (void)data;

    /* Build full messages used for one-shot expected MAC calculations. */
    memcpy(msgA, prefix, sizeof(prefix));
    memcpy(msgA + sizeof(prefix), tailA, sizeof(tailA));
    memcpy(msgB, prefix, sizeof(prefix));
    memcpy(msgB + sizeof(prefix), tailB, sizeof(tailB));

    /* Compute expected MACs for each post-duplication branch. */
    ret = test_gmac_gen_mac(wpLibCtx, cipher, iv, (int)sizeof(iv), key,
        (int)sizeof(key), msgA, (int)sizeof(msgA), expA, &expASz);
    if (ret != 0) {
        PRINT_MSG("Generate expected MAC A failed");
    }
    if (ret == 0) {
        ret = test_gmac_gen_mac(wpLibCtx, cipher, iv, (int)sizeof(iv),
            key, (int)sizeof(key), msgB, (int)sizeof(msgB), expB, &expBSz);
        if (ret != 0) {
            PRINT_MSG("Generate expected MAC B failed");
        }
    }

    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_CIPHER,
        cipher, 0);
    params[1] = OSSL_PARAM_construct_octet_string(OSSL_MAC_PARAM_KEY,
        (void*)key, sizeof(key));
    params[2] = OSSL_PARAM_construct_octet_string(OSSL_MAC_PARAM_IV,
        (void*)iv, sizeof(iv));
    params[3] = OSSL_PARAM_construct_end();

    if (ret == 0) {
        ret = (emac = EVP_MAC_fetch(wpLibCtx, "GMAC", NULL)) == NULL;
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
    /* Duplicate after partial update so both contexts start from same state. */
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
    /* Verify each branch matches its independently generated expected MAC. */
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

int test_gmac_large_buffer(void *data)
{
    int ret;
    unsigned char in[] = "I'm gonna break my rusty cage and run";
    unsigned char key[] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07
    };
    unsigned char iv[] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x00, 0x01, 0x02, 0x03
    };
    unsigned char exp[EVP_MAX_MD_SIZE];
    int expLen = sizeof(exp);
    unsigned char mac[EVP_MAX_MD_SIZE];
    int macLen = sizeof(mac);

    (void)data;

    ret = test_gmac_gen_mac(osslLibCtx, "AES-128-GCM", iv, (int)sizeof(iv),
        key, (int)sizeof(key), in, (int)sizeof(in), exp, &expLen);
    if (ret != 0) {
        PRINT_MSG("Generate MAC into large buffer using OpenSSL failed");
    }
    if (ret == 0) {
        memset(mac, 0, sizeof(mac));
        ret = test_gmac_gen_mac(wpLibCtx, "AES-128-GCM", iv, (int)sizeof(iv),
            key, (int)sizeof(key), in, (int)sizeof(in), mac, &macLen);
        if (ret != 0) {
            PRINT_MSG("Generate MAC into large buffer using wolfSSL failed");
        }
    }
    if (ret == 0) {
        if ((macLen != expLen) || (memcmp(mac, exp, expLen) != 0)) {
            PRINT_MSG("Large buffer MAC does not match expected");
            ret = -1;
        }
    }

    return ret;
}

#endif /* WP_HAVE_GMAC */
