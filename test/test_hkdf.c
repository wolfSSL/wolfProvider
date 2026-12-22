/* test_hkdf.c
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

#include "unit.h"

#ifdef WP_HAVE_HKDF

static int test_hkdf_calc(OSSL_LIB_CTX* libCtx, unsigned char *key, int keyLen,
    const EVP_MD *md, int mode)
{
    int err = 0;
    EVP_PKEY_CTX *ctx = NULL;
    unsigned char inKey[32] = { 0, };
    unsigned char salt[32] = { 0, };
    unsigned char info[32] = { 0, };
    size_t len = keyLen;

    if (mode == EVP_PKEY_HKDEF_MODE_EXTRACT_ONLY) {
        len = EVP_MD_get_size(md);
    }

    ctx = EVP_PKEY_CTX_new_from_name(libCtx, "HKDF", NULL);
    if (ctx == NULL) {
        err = 1;
    }
    if (err == 0) {
        if (EVP_PKEY_derive_init(ctx) != 1) {
            err = 1;
        }
    }
    if (err == 0) {
        if (EVP_PKEY_CTX_hkdf_mode(ctx, mode) != 1) {
            err = 1;
        }
    }
    if (err == 0) {
        if (EVP_PKEY_CTX_set_hkdf_md(ctx, md) != 1) {
            err = 1;
        }
    }
    if (err == 0) {
        if (EVP_PKEY_CTX_set1_hkdf_key(ctx, inKey, sizeof(inKey)) != 1) {
            err = 1;
        }
    }
    if ((err == 0) && (mode != EVP_PKEY_HKDEF_MODE_EXPAND_ONLY)) {
        if (EVP_PKEY_CTX_set1_hkdf_salt(ctx, salt, sizeof(salt)) != 1) {
            err = 1;
        }
    }
    if ((err == 0) && (mode != EVP_PKEY_HKDEF_MODE_EXTRACT_ONLY)) {
        if (EVP_PKEY_CTX_add1_hkdf_info(ctx, info, sizeof(info)) != 1) {
            err = 1;
        }
    }
    if (err == 0) {
        if (EVP_PKEY_derive(ctx, key, &len) != 1) {
            err = 1;
        }
    }

    if ((err == 0) && (mode != EVP_PKEY_HKDEF_MODE_EXTRACT_ONLY)) {
        if (len != (size_t)keyLen) {
            err = 1;
        }
    }
    else {
        if (len != (size_t)EVP_MD_size(md)) {
            err = 1;
        }
    }

    EVP_PKEY_CTX_free(ctx);
    return err;
}

static int test_hkdf_double_set_salt(OSSL_LIB_CTX* libCtx, unsigned char *key,
    int keyLen, const EVP_MD *md, int mode, int isOssl)
{
    int err = 0;
    int ret = 0;
    static int osslRet = 0;
    EVP_PKEY_CTX *ctx = NULL;
    unsigned char inKey[32] = { 0, };
    unsigned char salt[32] = { 0, };
    unsigned char info[32] = { 0, };
    size_t len = keyLen;

    if (mode == EVP_PKEY_HKDEF_MODE_EXTRACT_ONLY) {
        len = EVP_MD_get_size(md);
    }

    ctx = EVP_PKEY_CTX_new_from_name(libCtx, "HKDF", NULL);
    if (ctx == NULL) {
        PRINT_MSG("Failed to create HKDF context");
        err = 1;
    }
    if (err == 0) {
        if (EVP_PKEY_derive_init(ctx) != 1) {
            PRINT_MSG("Failed to init HKDF derive");
            err = 1;
        }
    }
    if (err == 0) {
        if (EVP_PKEY_CTX_hkdf_mode(ctx, mode) != 1) {
            PRINT_MSG("Failed to set HKDF mode");
            err = 1;
        }
    }
    if (err == 0) {
        if (EVP_PKEY_CTX_set_hkdf_md(ctx, md) != 1) {
            PRINT_MSG("Failed to set HKDF md");
            err = 1;
        }
    }
    if (err == 0) {
        if (EVP_PKEY_CTX_set1_hkdf_key(ctx, inKey, sizeof(inKey)) != 1) {
            PRINT_MSG("Failed to set HKDF key");
            err = 1;
        }
    }
    if ((err == 0) && (mode != EVP_PKEY_HKDEF_MODE_EXPAND_ONLY)) {
        ret = EVP_PKEY_CTX_set1_hkdf_salt(ctx, NULL, 0);
        if (isOssl) {
            /* Record return value for whatever version of OpenSSL we are
             * running against as expected result for next call */
            osslRet = ret;
        }
        else {
            if (ret != osslRet) {
                PRINT_MSG("Failed to set HKDF salt to NULL");
                err = 1;
            }
        }
    }
    if ((err == 0) && (mode != EVP_PKEY_HKDEF_MODE_EXPAND_ONLY)) {
        if (EVP_PKEY_CTX_set1_hkdf_salt(ctx, salt, sizeof(salt)) != 1) {
            PRINT_MSG("Failed to set HKDF salt");
            err = 1;
        }
    }
    if ((err == 0) && (mode != EVP_PKEY_HKDEF_MODE_EXTRACT_ONLY)) {
        if (EVP_PKEY_CTX_add1_hkdf_info(ctx, info, sizeof(info)) != 1) {
            PRINT_MSG("Failed to set HKDF info");
            err = 1;
        }
    }
    if (err == 0) {
        if (EVP_PKEY_derive(ctx, key, &len) != 1) {
            PRINT_MSG("Failed to derive HKDF key");
            err = 1;
        }
    }

    if ((err == 0) && (mode != EVP_PKEY_HKDEF_MODE_EXTRACT_ONLY)) {
        if (len != (size_t)keyLen) {
            PRINT_MSG("HKDF key length mismatch");
            err = 1;
        }
    }
    else {
        if (len != (size_t)EVP_MD_size(md)) {
            PRINT_MSG("HKDF key length mismatch for extract only");
            err = 1;
        }
    }

    EVP_PKEY_CTX_free(ctx);
    return err;
}

static int test_hkdf_md(const EVP_MD *md, int mode)
{
    int err = 0;
    unsigned char oKey[128];
    unsigned char wKey[128];

    memset(oKey, 0, sizeof(oKey));
    memset(wKey, 0, sizeof(wKey));

    PRINT_MSG("Calc with OpenSSL");
    err = test_hkdf_calc(osslLibCtx, oKey, sizeof(oKey), md, mode);
    if (err == 1) {
        PRINT_MSG("FAILED OpenSSL");
    }

    if (err == 0) {
        PRINT_MSG("Calc with wolfSSL");
        err = test_hkdf_calc(wpLibCtx, wKey, sizeof(wKey), md, mode);
        if (err == 1) {
            PRINT_MSG("FAILED wolfSSL");
        }
    }

    if ((err == 0) && (memcmp(oKey, wKey, sizeof(oKey)) != 0)) {
        PRINT_BUFFER("OpenSSL key", oKey, sizeof(oKey));
        PRINT_BUFFER("wolfSSL key", wKey, sizeof(wKey));
        err = 1;
    }

    memset(oKey, 0, sizeof(oKey));
    memset(wKey, 0, sizeof(wKey));

    if (err == 0) {
        PRINT_MSG("Calc with OpenSSL");
        err = test_hkdf_double_set_salt(osslLibCtx,
            oKey, sizeof(oKey), md, mode, 1);
        if (err == 1) {
            PRINT_MSG("FAILED OpenSSL");
        }
    }

    if (err == 0) {
        PRINT_MSG("Calc with wolfSSL");
        err = test_hkdf_double_set_salt(wpLibCtx,
            wKey, sizeof(wKey), md, mode, 0);
        if (err == 1) {
            PRINT_MSG("FAILED wolfSSL");
        }
    }

    if ((err == 0) && (memcmp(oKey, wKey, sizeof(oKey)) != 0)) {
        PRINT_BUFFER("OpenSSL key", oKey, sizeof(oKey));
        PRINT_BUFFER("wolfSSL key", wKey, sizeof(wKey));
        err = 1;
    }

    return err;
}

static int test_hkdf_str_calc(OSSL_LIB_CTX* libCtx, unsigned char *key,
    int keyLen, const char *md, const char *mode, size_t* outLen)
{
    int err = 0;
    EVP_PKEY_CTX *ctx = NULL;
    const char* inKey = "0123456789abcf";
    const char* salt = "Salt of at least 14 bytes";
    const char* info = "Some info";
    size_t len = keyLen;

    if (strncmp("EXTRACT_ONLY", mode, 12) == 0) {
        len = 32;
    }

    ctx = EVP_PKEY_CTX_new_from_name(libCtx, "HKDF", NULL);
    if (ctx == NULL) {
        err = 1;
    }
    if (err == 0) {
        if (EVP_PKEY_derive_init(ctx) != 1) {
            err = 1;
        }
    }
    if (err == 0) {
        if (EVP_PKEY_CTX_ctrl_str(ctx, "mode", mode) != 1) {
            err = 1;
        }
    }
    if (err == 0) {
        if (EVP_PKEY_CTX_ctrl_str(ctx, "md", md) != 1) {
            err = 1;
        }
    }
    if (err == 0) {
        if (EVP_PKEY_CTX_ctrl_str(ctx, "key", inKey) != 1) {
            err = 1;
        }
    }
    if ((err == 0) && (strncmp(mode, "EXPAND_ONLY", 12) != 0)) {
        if (EVP_PKEY_CTX_ctrl_str(ctx, "salt", salt) != 1) {
            err = 1;
        }
    }
    if ((err == 0) && (strncmp(mode, "EXTRACT_ONLY", 13) != 0)) {
        if (EVP_PKEY_CTX_ctrl_str(ctx, "info", info) != 1) {
            err = 1;
        }
    }
    if (err == 0) {
        if (EVP_PKEY_derive(ctx, key, &len) != 1) {
            err = 1;
        }
    }

    if ((err == 0) && (strncmp(mode, "EXTRACT_ONLY", 13) != 0)) {
        if (len != (size_t)keyLen) {
            err = 1;
        }
    }
    else {
        if (len != (size_t)EVP_MD_size(EVP_get_digestbyname(md))) {
            err = 1;
        }
    }

    *outLen = len;
    EVP_PKEY_CTX_free(ctx);
    return err;
}

static int test_hkdf_hexstr_calc(OSSL_LIB_CTX* libCtx, unsigned char *key,
    int keyLen, const char *md, const char *mode, size_t* outLen)
{
    int err = 0;
    EVP_PKEY_CTX *ctx = NULL;
    const char* inKey = "00000000000000000000000000000000";
    const char* salt = "00000000000000000000000000000000";
    const char* info = "00000000000000000000000000000000";
    size_t len = keyLen;

    if (strncmp("EXTRACT_ONLY", mode, 12) == 0) {
        len = 32;
    }

    ctx = EVP_PKEY_CTX_new_from_name(libCtx, "HKDF", NULL);
    if (ctx == NULL) {
        err = 1;
    }
    if (err == 0) {
        if (EVP_PKEY_derive_init(ctx) != 1) {
            err = 1;
        }
    }
    if (err == 0) {
        if (EVP_PKEY_CTX_ctrl_str(ctx, "mode", mode) != 1) {
            err = 1;
        }
    }
    if (err == 0) {
        if (EVP_PKEY_CTX_ctrl_str(ctx, "md", md) != 1) {
            err = 1;
        }
    }
    if (err == 0) {
        if (EVP_PKEY_CTX_ctrl_str(ctx, "hexkey", inKey) != 1) {
            err = 1;
        }
    }
    /* Set key twice to ensure no memory leak. */
    if (err == 0) {
        if (EVP_PKEY_CTX_ctrl_str(ctx, "hexkey", inKey) != 1) {
            err = 1;
        }
    }
    if ((err == 0) && (strncmp(mode, "EXPAND_ONLY", 12) != 0)) {
        if (EVP_PKEY_CTX_ctrl_str(ctx, "hexsalt", salt) != 1) {
            err = 1;
        }
    }
    /* Set salt twice to ensure no memory leak. */
    if ((err == 0) && (strncmp(mode, "EXPAND_ONLY", 12) != 0)) {
        if (EVP_PKEY_CTX_ctrl_str(ctx, "hexsalt", salt) != 1) {
            err = 1;
        }
    }
    if ((err == 0) && (strncmp(mode, "EXTRACT_ONLY", 13) != 0)) {
        if (EVP_PKEY_CTX_ctrl_str(ctx, "hexinfo", info) != 1) {
            err = 1;
        }
    }
    if (err == 0) {
        if (EVP_PKEY_derive(ctx, key, &len) != 1) {
            err = 1;
        }
    }

    if ((err == 0) && (strncmp(mode, "EXTRACT_ONLY", 13) != 0)) {
        if (len != (size_t)keyLen) {
            err = 1;
        }
    }
    else {
        if (len != (size_t)EVP_MD_size(EVP_get_digestbyname(md))) {
            err = 1;
        }
    }

    *outLen = len;
    EVP_PKEY_CTX_free(ctx);
    return err;
}

static int test_hkdf_str_md(const char *md, const char *mode)
{
    int err = 0;
    unsigned char oKey[128];
    unsigned char wKey[128];
    size_t oKeyLen;
    size_t wKeyLen;

    PRINT_MSG("Calc with strings OpenSSL");
    err = test_hkdf_str_calc(osslLibCtx, oKey, sizeof(oKey), md, mode,
        &oKeyLen);
    if (err == 1) {
        PRINT_MSG("FAILED OpenSSL");
    }

    if (err == 0) {
        PRINT_MSG("Calc with strings wolfSSL");
        err = test_hkdf_str_calc(wpLibCtx, wKey, sizeof(wKey), md, mode,
            &wKeyLen);
        if (err == 1) {
            PRINT_MSG("FAILED wolfSSL");
        }
    }


    if ((err == 0) && ((oKeyLen != wKeyLen) || (memcmp(oKey, wKey,
            oKeyLen) != 0))) {
        PRINT_BUFFER("OpenSSL key", oKey, oKeyLen);
        PRINT_BUFFER("wolfSSL key", wKey, wKeyLen);
        err = 1;
    }

    if (err == 0) {
        PRINT_MSG("Calc with hex strings OpenSSL");
        err = test_hkdf_hexstr_calc(osslLibCtx, oKey, sizeof(oKey), md, mode,
            &oKeyLen);
        if (err == 1) {
            PRINT_MSG("FAILED OpenSSL");
        }
    }

    if (err == 0) {
        PRINT_MSG("Calc with hex strings wolfSSL");
        err = test_hkdf_hexstr_calc(wpLibCtx, wKey, sizeof(wKey), md, mode,
            &wKeyLen);
        if (err == 1) {
            PRINT_MSG("FAILED wolfSSL");
        }
    }


    if ((err == 0) && ((oKeyLen != wKeyLen) || (memcmp(oKey, wKey,
            oKeyLen) != 0))) {
        PRINT_BUFFER("OpenSSL key", oKey, sizeof(oKey));
        PRINT_BUFFER("wolfSSL key", wKey, sizeof(wKey));
        err = 1;
    }
    return err;
}

static int test_hkdf_fail_calc(OSSL_LIB_CTX* libCtx)
{
    int err = 0;
#ifdef WP_HAVE_SHA256
    EVP_PKEY_CTX *ctx = NULL;
    unsigned char key[1] = { 0 };

    if (EVP_PKEY_CTX_ctrl_str(NULL, "md", "sha256") == 1) {
        err = 1;
    }
    if (err == 0) {
        ctx = EVP_PKEY_CTX_new_from_name(libCtx, "HKDF", NULL);
        if (ctx == NULL) {
            err = 1;
        }
    }
    if (err == 0) {
        if (EVP_PKEY_derive_init(ctx) != 1) {
            err = 1;
        }
    }
    if (err == 0) {
        /* Invalid control value. */
        if (EVP_PKEY_CTX_ctrl(ctx, -1, EVP_PKEY_OP_DERIVE,
                              EVP_PKEY_CTRL_TLS_SEED, 0, NULL) == 1) {
            err = 1;
        }
    }
    if ((err == 0) && (libCtx == wpLibCtx)) {
        /* Invalid mode. */
        if (EVP_PKEY_CTX_hkdf_mode(ctx, -1) == 1) {
            err = 1;
        }
    }
    if (err == 0) {
        /* Negative key length. */
        if (EVP_PKEY_CTX_set1_hkdf_key(ctx, key, -1) == 1) {
            err = 1;
        }
    }
    if (err == 0) {
        /* Negative salt length. */
        if (EVP_PKEY_CTX_set1_hkdf_salt(ctx, key, -1) == 1) {
            err = 1;
        }
    }
    if (err == 0) {
        /* Negative info length. */
        if (EVP_PKEY_CTX_add1_hkdf_info(ctx, key, -1) == 1) {
            err = 1;
        }
    }
    if (err == 0) {
        /* Invalid control type string. */
        if (EVP_PKEY_CTX_ctrl_str(ctx, "invalid", "") == 1) {
            err = 1;
        }
    }

    EVP_PKEY_CTX_free(ctx);
#endif
    return err;
}

static int test_hkdf_fail(void)
{
    int err;

    PRINT_MSG("Failure cases with OpenSSL");
    err = test_hkdf_fail_calc(osslLibCtx);
    if (err == 0) {
        PRINT_MSG("Failure cases with wolfSSL");
        err = test_hkdf_fail_calc(wpLibCtx);
    }

    return err;
}

/*
 * Test that HKDF Extract-Only mode rejects output lengths that do not match
 * the hash digest size.
 */
static int test_hkdf_extract_only_bad_len(OSSL_LIB_CTX *libCtx)
{
    int err = 0;
    EVP_PKEY_CTX *ctx = NULL;
    unsigned char inKey[32] = { 0, };
    unsigned char salt[32] = { 0, };
    unsigned char out[64];
    size_t len;
    int mdSize;

    PRINT_MSG("HKDF Extract-Only with wrong output length");

    mdSize = EVP_MD_get_size(EVP_sha256());
    if (mdSize <= 0) {
        PRINT_ERR_MSG("EVP_MD_get_size(EVP_sha256()) failed: %d", mdSize);
        err = 1;
    }
    if (err == 0) {
        ctx = EVP_PKEY_CTX_new_from_name(libCtx, "HKDF", NULL);
        if (ctx == NULL) {
            err = 1;
        }
    }
    if (err == 0) {
        err = EVP_PKEY_derive_init(ctx) != 1;
    }
    if (err == 0) {
        err = EVP_PKEY_CTX_hkdf_mode(ctx, EVP_PKEY_HKDEF_MODE_EXTRACT_ONLY) != 1;
    }
    if (err == 0) {
        err = EVP_PKEY_CTX_set_hkdf_md(ctx, EVP_sha256()) != 1;
    }
    if (err == 0) {
        err = EVP_PKEY_CTX_set1_hkdf_key(ctx, inKey, sizeof(inKey)) != 1;
    }
    if (err == 0) {
        err = EVP_PKEY_CTX_set1_hkdf_salt(ctx, salt, sizeof(salt)) != 1;
    }

    /* Request wrong length (too short) -- must fail */
    if (err == 0) {
        len = (size_t)(mdSize - 1);
        if (EVP_PKEY_derive(ctx, out, &len) == 1) {
            PRINT_ERR_MSG("Extract-Only should reject len %zu (md=%d)",
                          len, mdSize);
            err = 1;
        }
    }

    /* Request wrong length (too long) -- must fail */
    if (err == 0) {
        len = (size_t)(mdSize + 1);
        if (EVP_PKEY_derive(ctx, out, &len) == 1) {
            PRINT_ERR_MSG("Extract-Only should reject len %zu (md=%d)",
                          len, mdSize);
            err = 1;
        }
    }

    /* Request correct length -- must succeed */
    if (err == 0) {
        len = (size_t)mdSize;
        if (EVP_PKEY_derive(ctx, out, &len) != 1) {
            PRINT_ERR_MSG("Extract-Only should accept len %zu", len);
            err = 1;
        }
    }

    EVP_PKEY_CTX_free(ctx);
    return err;
}

#define NUM_MODES     3

#ifdef WP_HAVE_SHA256
/* Configure an HKDF keyexch (saltLen-byte salt), dup it, and confirm both
 * derive the same key so the dup preserved config. saltLen == 0 exercises
 * the empty-salt boundary. */
static int test_hkdf_dup_calc(int saltLen)
{
    int err = 0;
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY_CTX *dupCtx = NULL;
    unsigned char inKey[32];
    unsigned char salt[16];
    unsigned char info[8];
    unsigned char keyA[42];
    unsigned char keyB[42];
    size_t lenA = sizeof(keyA);
    size_t lenB = sizeof(keyB);

    memset(inKey, 0x11, sizeof(inKey));
    memset(salt, 0x22, sizeof(salt));
    memset(info, 0x33, sizeof(info));

    ctx = EVP_PKEY_CTX_new_from_name(wpLibCtx, "HKDF", NULL);
    if (ctx == NULL) {
        err = 1;
    }
    if (err == 0 && EVP_PKEY_derive_init(ctx) != 1) {
        err = 1;
    }
    if (err == 0 && EVP_PKEY_CTX_hkdf_mode(ctx,
            EVP_PKEY_HKDEF_MODE_EXTRACT_AND_EXPAND) != 1) {
        err = 1;
    }
    if (err == 0 && EVP_PKEY_CTX_set_hkdf_md(ctx, EVP_sha256()) != 1) {
        err = 1;
    }
    if (err == 0 && EVP_PKEY_CTX_set1_hkdf_key(ctx, inKey, sizeof(inKey)) != 1) {
        err = 1;
    }
    if (err == 0 && EVP_PKEY_CTX_set1_hkdf_salt(ctx, salt, saltLen) != 1) {
        err = 1;
    }
    if (err == 0 && EVP_PKEY_CTX_add1_hkdf_info(ctx, info, sizeof(info)) != 1) {
        err = 1;
    }

    /* Duplicate after configuring - the path that must deep-copy state. */
    if (err == 0) {
        dupCtx = EVP_PKEY_CTX_dup(ctx);
        if (dupCtx == NULL) {
            PRINT_MSG("Failed to duplicate HKDF context");
            err = 1;
        }
    }

    if (err == 0 && EVP_PKEY_derive(ctx, keyA, &lenA) != 1) {
        err = 1;
    }
    if (err == 0 && EVP_PKEY_derive(dupCtx, keyB, &lenB) != 1) {
        PRINT_MSG("Duplicated HKDF context failed to derive");
        err = 1;
    }
    if (err == 0 && ((lenA != lenB) || (memcmp(keyA, keyB, lenA) != 0))) {
        PRINT_MSG("Duplicated HKDF context derived a different key");
        err = 1;
    }

    EVP_PKEY_CTX_free(dupCtx);
    EVP_PKEY_CTX_free(ctx);
    return err;
}

/* Configure a TLS 1.3 KDF context (extract uses salt, expand uses data), dup
 * it, and confirm both derive the same key - exercises the salt/prefix/label/
 * data copy branches and the TLS13-KDF DUPCTX entry. */
static int test_tls13_kdf_dup_calc(const char* mode, int extract)
{
    int err = 0;
    EVP_KDF *kdf = NULL;
    EVP_KDF_CTX *ctx = NULL;
    EVP_KDF_CTX *dupCtx = NULL;
    unsigned char secret[32];
    unsigned char octet[32];
    unsigned char keyA[32];
    unsigned char keyB[32];
    unsigned char prefix[] = "tls13 ";
    unsigned char label[] = "derived";
    char digest[] = "SHA256";
    OSSL_PARAM params[7];
    OSSL_PARAM *p = params;

    memset(secret, 0x11, sizeof(secret));
    memset(octet, 0x33, sizeof(octet));

    *p++ = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_MODE, (char*)mode, 0);
    *p++ = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest, 0);
    *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, secret,
        sizeof(secret));
    *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PREFIX, prefix,
        sizeof(prefix) - 1);
    *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_LABEL, label,
        sizeof(label) - 1);
    if (extract) {
        *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, octet,
            sizeof(octet));
    }
    else {
        *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_DATA, octet,
            sizeof(octet));
    }
    *p = OSSL_PARAM_construct_end();

    kdf = EVP_KDF_fetch(wpLibCtx, "TLS13-KDF", NULL);
    if (kdf == NULL) {
        err = 1;
    }
    if (err == 0) {
        ctx = EVP_KDF_CTX_new(kdf);
        if (ctx == NULL) {
            err = 1;
        }
    }
    /* Set params before dup so the state is copied, not applied post-dup. */
    if (err == 0 && EVP_KDF_CTX_set_params(ctx, params) != 1) {
        err = 1;
    }
    if (err == 0) {
        dupCtx = EVP_KDF_CTX_dup(ctx);
        if (dupCtx == NULL) {
            PRINT_MSG("Failed to duplicate TLS13-KDF context");
            err = 1;
        }
    }

    if (err == 0 && EVP_KDF_derive(ctx, keyA, sizeof(keyA), NULL) != 1) {
        err = 1;
    }
    if (err == 0 && EVP_KDF_derive(dupCtx, keyB, sizeof(keyB), NULL) != 1) {
        PRINT_MSG("Duplicated TLS13-KDF context failed to derive");
        err = 1;
    }
    if (err == 0 && (memcmp(keyA, keyB, sizeof(keyA)) != 0)) {
        PRINT_MSG("Duplicated TLS13-KDF context derived a different key");
        err = 1;
    }

    EVP_KDF_CTX_free(dupCtx);
    EVP_KDF_CTX_free(ctx);
    EVP_KDF_free(kdf);
    return err;
}
#endif /* WP_HAVE_SHA256 */

int test_hkdf_dup(void *data)
{
    int err = 0;

    (void)data;

    PRINT_MSG("Testing HKDF context dup preserves configuration");
#ifdef WP_HAVE_SHA256
    err = test_hkdf_dup_calc(16);
#ifndef HAVE_FIPS
    /* FIPS enforces a minimum HMAC key length, so an empty salt is not a
     * valid FIPS configuration - only exercise it in non-FIPS builds. */
    if (err == 0) {
        PRINT_MSG("Testing HKDF context dup with empty salt");
        err = test_hkdf_dup_calc(0);
    }
#endif
    if (err == 0) {
        PRINT_MSG("Testing TLS13-KDF dup (expand) preserves prefix/label/data");
        err = test_tls13_kdf_dup_calc("EXPAND_ONLY", 0);
    }
    if (err == 0) {
        PRINT_MSG("Testing TLS13-KDF dup (extract) preserves salt/prefix/label");
        err = test_tls13_kdf_dup_calc("EXTRACT_ONLY", 1);
    }
#endif

    return err;
}

/* FIPS before v6 refuses an expand input key under 112 bits. */
#if defined(WP_HAVE_SHA256) && (!defined(HAVE_FIPS) || FIPS_VERSION_GE(6,0))
#define TEST_HKDF_SHORT_KEY

#if defined(HAVE_FIPS) && FIPS_VERSION_GE(7,0) && \
    defined(WC_HAVE_FIPS_INDICATOR) && !defined(FIPS_NO_WRAPPERS)
#define TEST_HKDF_FIPS_INDICATOR
/* OpenSSL names the parameter from 3.4; the provider always has it. */
#ifdef OSSL_KDF_PARAM_FIPS_APPROVED_INDICATOR
    #define TEST_HKDF_PARAM_FIPS_IND OSSL_KDF_PARAM_FIPS_APPROVED_INDICATOR
#else
    #define TEST_HKDF_PARAM_FIPS_IND "fips-indicator"
#endif
#endif

/* One derive on a reused context, with the result and indicator expected. */
typedef struct HkdfShortKeyStep {
    const char* msg;
    const char* mode;
    size_t keyLen;
    size_t saltLen;
    size_t outLen;
    int ok;
    int indicator;
} HkdfShortKeyStep;

/* Derive as the step says. TLS13-KDF takes a prefix, label and data. */
static int hkdf_short_key_derive(EVP_KDF_CTX* kctx,
    const HkdfShortKeyStep* step, int tls13, unsigned char* out)
{
    static unsigned char secret[32] = {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
        0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
        0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20
    };
    static unsigned char octet[32] = {
        0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8,
        0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf, 0xb0,
        0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8,
        0xb9, 0xba, 0xbb, 0xbc, 0xbd, 0xbe, 0xbf, 0xc0
    };
    static unsigned char prefix[] = "tls13 ";
    static unsigned char label[] = "derived";
    char digest[] = "SHA256";
    OSSL_PARAM params[8];
    OSSL_PARAM* p = params;

    *p++ = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_MODE,
        (char*)step->mode, 0);
    *p++ = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest, 0);
    *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, secret,
        step->keyLen);
    if (step->saltLen > 0) {
        *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, octet,
            step->saltLen);
    }
    if (tls13) {
        *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PREFIX, prefix,
            sizeof(prefix) - 1);
        *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_LABEL, label,
            sizeof(label) - 1);
        *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_DATA, octet,
            sizeof(octet));
    }
    else {
        *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, octet,
            sizeof(octet));
    }
    *p = OSSL_PARAM_construct_end();

    return EVP_KDF_derive(kctx, out, step->outLen, params) > 0;
}

/* Derive with OpenSSL and wolfProvider, then compare result and indicator. */
static int hkdf_short_key_step(EVP_KDF* oKdf, EVP_KDF_CTX* wCtx,
    const HkdfShortKeyStep* step, int tls13)
{
    int err = 0;
    int oOk = 0;
    int wOk;
    unsigned char oKey[32];
    unsigned char wKey[32];
    EVP_KDF_CTX* oCtx;
#ifdef TEST_HKDF_FIPS_INDICATOR
    int indicator = -1;
    OSSL_PARAM getParams[2];

    getParams[0] = OSSL_PARAM_construct_int(TEST_HKDF_PARAM_FIPS_IND,
        &indicator);
    getParams[1] = OSSL_PARAM_construct_end();
#endif

    PRINT_MSG("%s %s", tls13 ? "TLS13-KDF" : "HKDF", step->msg);
    memset(oKey, 0, sizeof(oKey));
    memset(wKey, 0, sizeof(wKey));

    oCtx = EVP_KDF_CTX_new(oKdf);
    if (oCtx == NULL) {
        err = 1;
    }
    if (err == 0) {
        oOk = hkdf_short_key_derive(oCtx, step, tls13, oKey);
        wOk = hkdf_short_key_derive(wCtx, step, tls13, wKey);
        if ((oOk != step->ok) || (wOk != step->ok)) {
            PRINT_MSG("Derive result not as expected: OpenSSL %d, wolfSSL %d",
                oOk, wOk);
            err = 1;
        }
    }
    if ((err == 0) && step->ok &&
            (memcmp(oKey, wKey, step->outLen) != 0)) {
        PRINT_MSG("Derived keys do not match");
        err = 1;
    }
#ifdef TEST_HKDF_FIPS_INDICATOR
    if ((err == 0) && (EVP_KDF_CTX_get_params(wCtx, getParams) != 1)) {
        PRINT_MSG("FIPS indicator not readable");
        err = 1;
    }
    if ((err == 0) && (indicator != step->indicator)) {
        PRINT_MSG("FIPS indicator is %d", indicator);
        err = 1;
    }
#endif

    EVP_KDF_CTX_free(oCtx);
    return err;
}

/* Run the steps of one KDF on a single wolfProvider context. */
static int hkdf_short_key_steps(const char* name, int tls13,
    const HkdfShortKeyStep* steps, size_t cnt)
{
    int err = 0;
    size_t i;
    EVP_KDF* oKdf = NULL;
    EVP_KDF* wKdf = NULL;
    EVP_KDF_CTX* wCtx = NULL;

    oKdf = EVP_KDF_fetch(osslLibCtx, name, NULL);
    wKdf = EVP_KDF_fetch(wpLibCtx, name, NULL);
    if ((oKdf == NULL) || (wKdf == NULL)) {
        err = 1;
    }
    if (err == 0) {
        wCtx = EVP_KDF_CTX_new(wKdf);
        if (wCtx == NULL) {
            err = 1;
        }
    }
    for (i = 0; (err == 0) && (i < cnt); i++) {
        err = hkdf_short_key_step(oKdf, wCtx, &steps[i], tls13);
    }

    EVP_KDF_CTX_free(wCtx);
    EVP_KDF_free(wKdf);
    EVP_KDF_free(oKdf);
    return err;
}

/*
 * An expand with an input key under 112 bits derives the same key as OpenSSL.
 * FIPS v7 flags it as not approved, which is not a failure.
 */
static int test_hkdf_short_key(void)
{
    static const HkdfShortKeyStep hkdfSteps[] = {
        { "expand, 112-bit key reads as approved",
            "EXPAND_ONLY",        14,  0, 32, 1, 1 },
        { "expand, short key reads as not approved",
            "EXPAND_ONLY",        13,  0, 32, 1, 0 },
        { "expand, 112-bit key reads as approved again",
            "EXPAND_ONLY",        14,  0, 32, 1, 1 },
        { "refused derive reads as not approved",
            "EXPAND_ONLY",        14,  0,  0, 0, 0 },
        { "extract and expand, short key reads as approved",
            "EXTRACT_AND_EXPAND", 13, 32, 32, 1, 1 }
    };
    static const HkdfShortKeyStep tls13Steps[] = {
        { "expand, 256-bit key reads as approved",
            "EXPAND_ONLY",  32,  0, 32, 1, 1 },
        { "expand, short key reads as not approved",
            "EXPAND_ONLY",  13,  0, 32, 1, 0 },
        { "extract, 256-bit salt reads as approved",
            "EXTRACT_ONLY", 32, 32, 32, 1, 1 },
    #if OPENSSL_VERSION_NUMBER >= 0x30400000L
        /* Older OpenSSL releases read a short salt as a full digest length. */
        { "extract, short salt reads as not approved",
            "EXTRACT_ONLY", 32, 13, 32, 1, 0 },
    #endif
    };
    int err;

    err = hkdf_short_key_steps("HKDF", 0, hkdfSteps,
        sizeof(hkdfSteps) / sizeof(*hkdfSteps));
    if (err == 0) {
        err = hkdf_short_key_steps("TLS13-KDF", 1, tls13Steps,
            sizeof(tls13Steps) / sizeof(*tls13Steps));
    }

    return err;
}
#endif

int test_hkdf(void *data)
{
    int err = 0;
    int i;
    int mode[] = {
        EVP_PKEY_HKDEF_MODE_EXTRACT_AND_EXPAND,
        EVP_PKEY_HKDEF_MODE_EXTRACT_ONLY,
        EVP_PKEY_HKDEF_MODE_EXPAND_ONLY
    };
    const char *modeStr[NUM_MODES] = {
        "EXTRACT_AND_EXPAND",
        "EXTRACT_ONLY",
        "EXPAND_ONLY"
    };

    (void)data;

    for (i = 0; (err == 0) && (i < NUM_MODES); i++) {
    #ifdef WP_HAVE_SHA256
        err = test_hkdf_md(EVP_sha256(), mode[i]);
    #endif
    #ifdef WP_HAVE_SHA384
        if (err == 0) {
            err = test_hkdf_md(EVP_sha384(), mode[i]);
        }
    #endif
    }
    for (i = 0; (err == 0) && (i < NUM_MODES); i++) {
    #ifdef WP_HAVE_SHA256
        err = test_hkdf_str_md("sha256", modeStr[i]);
    #elif defined(WP_HAVE_SHA384)
        err = test_hkdf_str_md("sha384", modeStr[i]);
    #endif
    }
    if (err == 0) {
        err = test_hkdf_fail();
    }
    if (err == 0) {
        err = test_hkdf_extract_only_bad_len(wpLibCtx);
    }
#ifdef TEST_HKDF_SHORT_KEY
    if (err == 0) {
        err = test_hkdf_short_key();
    }
#endif

    return err;
}

#endif /* WP_HAVE_HKDF */


