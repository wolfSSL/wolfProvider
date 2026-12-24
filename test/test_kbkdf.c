/* test_kbkdf.c
 *
 * Copyright (C) 2006-2024 wolfSSL Inc.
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
 * along with wolfProvider.  If not, see <http://www.gnu.org/licenses/>.
 */

#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/core_names.h>
#include <openssl/param_build.h>
#include <openssl/err.h>

#include <wolfprovider/alg_funcs.h>
#include <wolfprovider/internal.h>

#include "unit.h"

#ifdef WP_HAVE_KBKDF

static int test_kbkdf_feedback_ex(OSSL_LIB_CTX* libctx, const unsigned char* key,
    size_t keyLen, unsigned char* out, size_t outLen)
{
    int err = 0;
    EVP_KDF *kdf = NULL;
    EVP_KDF_CTX *kctx = NULL;
    OSSL_PARAM params[7], *p = params;
    unsigned char label[] = {
        0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18
    };
    unsigned char zeroes[16] = {0};
    char feedback[] = "FEEDBACK";
    char cmac[] = "CMAC";
    char cipher[13];

    /* Set cipher based on key length */
    if (keyLen == 16) {
        XSTRNCPY(cipher, "AES-128-CBC", sizeof(cipher));
    }
    else if (keyLen == 32) {
        XSTRNCPY(cipher, "AES-256-CBC", sizeof(cipher));
    }
    else {
        PRINT_MSG("Invalid key length");
        return 1;
    }

    kdf = EVP_KDF_fetch(libctx, "KBKDF", NULL);
    if (!kdf) {
        PRINT_MSG("Failed to fetch KBKDF");
        err = 1;
        goto done;
    }

    kctx = EVP_KDF_CTX_new(kdf);
    if (!kctx) {
        PRINT_MSG("Failed to create KBKDF context");
        err = 1;
        goto done;
    }

    /* Set up parameters for KBKDF */
    *p++ = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_MODE,
                                           feedback, 0);
    *p++ = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_MAC,
                                           cmac, 0);
    *p++ = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_CIPHER,
                                           cipher, 0);
    *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY,
                                            (void*)key, keyLen);
    *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT,
                                            label, sizeof(label));
    *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SEED,
                                            zeroes, sizeof(zeroes));
    *p = OSSL_PARAM_construct_end();

    if (EVP_KDF_derive(kctx, out, outLen, params) <= 0) {
        PRINT_MSG("KBKDF derive failed");
        err = 1;
        goto done;
    }

done:
    EVP_KDF_free(kdf);
    EVP_KDF_CTX_free(kctx);
    return err;
}

static int test_kbkdf_feedback_compare(OSSL_LIB_CTX* osslCtx, OSSL_LIB_CTX* wpCtx,
    const unsigned char* key, size_t keyLen)
{
    int err = 0;
    unsigned char osslOut[32];
    unsigned char wpOut[32];

    PRINT_MSG("Test KBKDF with feedback mode");

    /* Get key material from OpenSSL */
    err = test_kbkdf_feedback_ex(osslCtx, key, keyLen, osslOut, keyLen);
    if (err == 0) {
        /* Get key material from wolfProvider */
        err = test_kbkdf_feedback_ex(wpCtx, key, keyLen, wpOut, keyLen);
        if (err == 0) {
            /* Compare results */
            if (XMEMCMP(osslOut, wpOut, keyLen) != 0) {
                PRINT_MSG("KBKDF derived keys do not match!");
                err = 1;
            }
        }
    }

    return err;
}

static int test_kbkdf_counter_explicit_ex(OSSL_LIB_CTX* libctx,
    const unsigned char* key, size_t keyLen, unsigned char* out, size_t outLen)
{
    int err = 0;
    EVP_KDF *kdf = NULL;
    EVP_KDF_CTX *kctx = NULL;
    OSSL_PARAM params[7], *p = params;
    unsigned char label[] = {
        0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18
    };
    unsigned char context[] = {
        0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28
    };
    char counter[] = "COUNTER";
    char cmac[] = "CMAC";
    char cipher[13];

    if (keyLen == 16) {
        XSTRNCPY(cipher, "AES-128-CBC", sizeof(cipher));
    }
    else if (keyLen == 32) {
        XSTRNCPY(cipher, "AES-256-CBC", sizeof(cipher));
    }
    else {
        PRINT_MSG("Invalid key length");
        return 1;
    }

    kdf = EVP_KDF_fetch(libctx, "KBKDF", NULL);
    if (!kdf) {
        PRINT_MSG("Failed to fetch KBKDF");
        err = 1;
        goto done;
    }

    kctx = EVP_KDF_CTX_new(kdf);
    if (!kctx) {
        PRINT_MSG("Failed to create KBKDF context");
        err = 1;
        goto done;
    }

    *p++ = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_MODE,
                                           counter, 0);
    *p++ = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_MAC,
                                           cmac, 0);
    *p++ = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_CIPHER,
                                           cipher, 0);
    *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY,
                                            (void*)key, keyLen);
    *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT,
                                            label, sizeof(label));
    *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO,
                                            context, sizeof(context));
    *p = OSSL_PARAM_construct_end();

    if (EVP_KDF_derive(kctx, out, outLen, params) <= 0) {
        PRINT_MSG("KBKDF derive with explicit COUNTER mode failed");
        err = 1;
        goto done;
    }

done:
    EVP_KDF_free(kdf);
    EVP_KDF_CTX_free(kctx);
    return err;
}

static int test_kbkdf_counter_explicit_compare(OSSL_LIB_CTX* osslCtx,
    OSSL_LIB_CTX* wpCtx, const unsigned char* key, size_t keyLen)
{
    int err = 0;
    unsigned char osslOut[32];
    unsigned char wpOut[32];

    PRINT_MSG("Test KBKDF with explicit COUNTER mode string");

    err = test_kbkdf_counter_explicit_ex(osslCtx, key, keyLen, osslOut, keyLen);
    if (err == 0) {
        err = test_kbkdf_counter_explicit_ex(wpCtx, key, keyLen, wpOut, keyLen);
        if (err == 0) {
            if (XMEMCMP(osslOut, wpOut, keyLen) != 0) {
                PRINT_MSG("KBKDF derived keys do not match!");
                err = 1;
            }
        }
    }

    return err;
}

static int test_kbkdf_hmac_derive(EVP_KDF_CTX* kctx, const unsigned char* key,
    size_t keyLen, const char* digest, unsigned char* out, size_t outLen)
{
    int err = 0;
    OSSL_PARAM params[7], *p = params;
    unsigned char label[] = {
        0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18
    };
    unsigned char context[] = {
        0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28
    };
    char hmac[] = "HMAC";

    /* Set up parameters for KBKDF with HMAC */
    *p++ = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST,
                                           (char *)digest, 0);
    *p++ = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_MAC,
                                           hmac, 0);
    *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY,
                                            (void*)key, keyLen);
    *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO,
                                            context, sizeof(context));
    *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT,
                                            label, sizeof(label));
    *p = OSSL_PARAM_construct_end();

    if (EVP_KDF_derive(kctx, out, outLen, params) <= 0) {
        PRINT_MSG("KBKDF derive with HMAC failed");
        err = 1;
    }

    return err;
}

static int test_kbkdf_hmac_ex(OSSL_LIB_CTX* libctx, const unsigned char* key,
    size_t keyLen, const char* digest, unsigned char* out, size_t outLen)
{
    int err = 0;
    EVP_KDF *kdf = NULL;
    EVP_KDF_CTX *kctx = NULL;

    kdf = EVP_KDF_fetch(libctx, "KBKDF", NULL);
    if (!kdf) {
        PRINT_MSG("Failed to fetch KBKDF");
        err = 1;
        goto done;
    }

    kctx = EVP_KDF_CTX_new(kdf);
    if (!kctx) {
        PRINT_MSG("Failed to create KBKDF context");
        err = 1;
        goto done;
    }

    err = test_kbkdf_hmac_derive(kctx, key, keyLen, digest, out, outLen);

done:
    EVP_KDF_free(kdf);
    EVP_KDF_CTX_free(kctx);
    return err;
}

static int test_kbkdf_hmac_compare(OSSL_LIB_CTX* osslCtx, OSSL_LIB_CTX* wpCtx,
    const unsigned char* key, size_t keyLen, const char* digest)
{
    int err = 0;
    unsigned char osslOut[32];
    unsigned char wpOut[32];

    PRINT_MSG("Test KBKDF with HMAC-%s", digest);

    /* Get key material from OpenSSL */
    err = test_kbkdf_hmac_ex(osslCtx, key, keyLen, digest, osslOut, keyLen);
    if (err == 0) {
        /* Get key material from wolfProvider */
        err = test_kbkdf_hmac_ex(wpCtx, key, keyLen, digest, wpOut, keyLen);
        if (err == 0) {
            /* Compare results */
            if (XMEMCMP(osslOut, wpOut, keyLen) != 0) {
                PRINT_MSG("KBKDF derived keys do not match!");
                err = 1;
            }
        }
    }

    return err;
}

static int test_kbkdf_feedback(void)
{
    int err;
    unsigned char key128[] = {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10
    };
    unsigned char key256[] = {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
        0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
        0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20
    };

    /* Test CMAC mode */
    PRINT_MSG("\nTesting KBKDF with CMAC:");
    /* Test with 128-bit key */
    err = test_kbkdf_feedback_compare(osslLibCtx, wpLibCtx, key128, sizeof(key128));
    if (err == 0) {
        /* Test with 256-bit key */
        err = test_kbkdf_feedback_compare(osslLibCtx, wpLibCtx, key256, sizeof(key256));
    }
    if (err == 0) {
        /* Test HMAC mode with SHA256 */
        err = test_kbkdf_hmac_compare(osslLibCtx, wpLibCtx, key128, sizeof(key128), "SHA256");
        if (err == 0) {
            /* Test with 256-bit key */
            err = test_kbkdf_hmac_compare(osslLibCtx, wpLibCtx, key256, sizeof(key256), "SHA256");
        }
    }
    if (err == 0) {
        /* Test HMAC mode with SHA384 */
        err = test_kbkdf_hmac_compare(osslLibCtx, wpLibCtx, key128, sizeof(key128), "SHA384");
        if (err == 0) {
            /* Test with 256-bit key */
            err = test_kbkdf_hmac_compare(osslLibCtx, wpLibCtx, key256, sizeof(key256), "SHA384");
        }
    }
    /* SHA3-224 and SHA3-256 have HMAC block sizes over 128 bytes. */
    if (err == 0) {
        err = test_kbkdf_hmac_compare(osslLibCtx, wpLibCtx, key128, sizeof(key128), "SHA3-224");
        if (err == 0) {
            err = test_kbkdf_hmac_compare(osslLibCtx, wpLibCtx, key256, sizeof(key256), "SHA3-224");
        }
    }
    if (err == 0) {
        err = test_kbkdf_hmac_compare(osslLibCtx, wpLibCtx, key128, sizeof(key128), "SHA3-256");
        if (err == 0) {
            err = test_kbkdf_hmac_compare(osslLibCtx, wpLibCtx, key256, sizeof(key256), "SHA3-256");
        }
    }

    return err;
}

static int test_kbkdf_counter(void)
{
    int err;
    unsigned char key128[] = {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10
    };
    unsigned char key256[] = {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
        0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
        0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20
    };

    PRINT_MSG("\nTesting KBKDF with explicit COUNTER mode:");
    err = test_kbkdf_counter_explicit_compare(osslLibCtx, wpLibCtx, key128,
        sizeof(key128));
    if (err == 0) {
        err = test_kbkdf_counter_explicit_compare(osslLibCtx, wpLibCtx, key256,
            sizeof(key256));
    }

    return err;
}

/* Mode must be a UTF8 string; any other type is rejected without being
 * used. */
static int test_kbkdf_bad_mode_type(void)
{
    int err = 0;
    EVP_KDF* kdf = NULL;
    EVP_KDF_CTX* kctx = NULL;
    OSSL_PARAM params[2];
    int modeInt = 1;
    unsigned char modeOctet[] = { 'C', 'O', 'U', 'N', 'T', 'E', 'R' };

    PRINT_MSG("\nTesting KBKDF with wrong type for mode parameter");

    kdf = EVP_KDF_fetch(wpLibCtx, "KBKDF", NULL);
    if (kdf == NULL) {
        PRINT_MSG("Failed to fetch KBKDF");
        err = 1;
        goto done;
    }

    kctx = EVP_KDF_CTX_new(kdf);
    if (kctx == NULL) {
        PRINT_MSG("Failed to create KBKDF context");
        err = 1;
        goto done;
    }

    params[0] = OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &modeInt);
    params[1] = OSSL_PARAM_construct_end();
    if (EVP_KDF_CTX_set_params(kctx, params) > 0) {
        PRINT_MSG("Integer mode parameter was accepted");
        err = 1;
        goto done;
    }

    params[0] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_MODE,
        modeOctet, sizeof(modeOctet));
    params[1] = OSSL_PARAM_construct_end();
    if (EVP_KDF_CTX_set_params(kctx, params) > 0) {
        PRINT_MSG("Octet string mode parameter was accepted");
        err = 1;
        goto done;
    }

done:
    EVP_KDF_free(kdf);
    EVP_KDF_CTX_free(kctx);
    return err;
}

/* Every parameter the derive calls above rely on must be discoverable
 * through the settable parameter list. */
static int test_kbkdf_settable_params(void)
{
    int err = 0;
    size_t i;
    EVP_KDF* kdf = NULL;
    EVP_KDF_CTX* kctx = NULL;
    const OSSL_PARAM* settable = NULL;
    static const struct {
        const char* name;
        unsigned int dataType;
    } expected[] = {
        { OSSL_KDF_PARAM_MODE,   OSSL_PARAM_UTF8_STRING  },
        { OSSL_KDF_PARAM_DIGEST, OSSL_PARAM_UTF8_STRING  },
        { OSSL_KDF_PARAM_MAC,    OSSL_PARAM_UTF8_STRING  },
        { OSSL_KDF_PARAM_CIPHER, OSSL_PARAM_UTF8_STRING  },
        { OSSL_KDF_PARAM_KEY,    OSSL_PARAM_OCTET_STRING },
        { OSSL_KDF_PARAM_SALT,   OSSL_PARAM_OCTET_STRING },
        { OSSL_KDF_PARAM_LABEL,  OSSL_PARAM_OCTET_STRING },
        { OSSL_KDF_PARAM_SEED,   OSSL_PARAM_OCTET_STRING },
        { OSSL_KDF_PARAM_INFO,   OSSL_PARAM_OCTET_STRING }
    };

    PRINT_MSG("\nTesting KBKDF settable parameter list");

    kdf = EVP_KDF_fetch(wpLibCtx, "KBKDF", NULL);
    if (kdf == NULL) {
        PRINT_MSG("Failed to fetch KBKDF");
        err = 1;
        goto done;
    }

    kctx = EVP_KDF_CTX_new(kdf);
    if (kctx == NULL) {
        PRINT_MSG("Failed to create KBKDF context");
        err = 1;
        goto done;
    }

    settable = EVP_KDF_CTX_settable_params(kctx);
    if (settable == NULL) {
        PRINT_MSG("No settable parameters reported");
        err = 1;
        goto done;
    }

    for (i = 0; i < sizeof(expected) / sizeof(*expected); i++) {
        const OSSL_PARAM* p = OSSL_PARAM_locate_const(settable,
            expected[i].name);
        if (p == NULL) {
            PRINT_MSG("Settable parameter missing: %s", expected[i].name);
            err = 1;
        }
        else if (p->data_type != expected[i].dataType) {
            PRINT_MSG("Settable parameter has wrong type: %s",
                expected[i].name);
            err = 1;
        }
    }

done:
    EVP_KDF_free(kdf);
    EVP_KDF_CTX_free(kctx);
    return err;
}

/* Reset releases the MAC object, so a reused context must still derive
 * the same key. */
static int test_kbkdf_reset_reuse(const char* mac, const char* alg)
{
    int err = 0;
    EVP_KDF* kdf = NULL;
    EVP_KDF_CTX* kctx = NULL;
    OSSL_PARAM params[7], *p;
    unsigned char first[16];
    unsigned char second[16];
    unsigned char key[] = {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10
    };
    unsigned char label[] = {
        0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18
    };
    unsigned char context[] = {
        0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28
    };
    char counter[] = "COUNTER";

    PRINT_MSG("Test KBKDF reset and reuse with %s", mac);

    kdf = EVP_KDF_fetch(wpLibCtx, "KBKDF", NULL);
    if (kdf == NULL) {
        PRINT_MSG("Failed to fetch KBKDF");
        err = 1;
        goto done;
    }

    kctx = EVP_KDF_CTX_new(kdf);
    if (kctx == NULL) {
        PRINT_MSG("Failed to create KBKDF context");
        err = 1;
        goto done;
    }

    p = params;
    *p++ = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_MODE, counter, 0);
    *p++ = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_MAC, (char*)mac, 0);
    if (XSTRCMP(mac, "CMAC") == 0) {
        *p++ = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_CIPHER,
            (char*)alg, 0);
    }
    else {
        *p++ = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST,
            (char*)alg, 0);
    }
    *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, key,
        sizeof(key));
    *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, label,
        sizeof(label));
    *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, context,
        sizeof(context));
    *p = OSSL_PARAM_construct_end();

    if (EVP_KDF_derive(kctx, first, sizeof(first), params) <= 0) {
        PRINT_MSG("First derive failed");
        err = 1;
        goto done;
    }

    EVP_KDF_CTX_reset(kctx);

    if (EVP_KDF_derive(kctx, second, sizeof(second), params) <= 0) {
        PRINT_MSG("Derive after reset failed");
        err = 1;
        goto done;
    }

    if (XMEMCMP(first, second, sizeof(first)) != 0) {
        PRINT_MSG("Derived key changed after reset");
        err = 1;
        goto done;
    }

    /* Reset with nothing to release must also be safe. */
    EVP_KDF_CTX_reset(kctx);
    EVP_KDF_CTX_reset(kctx);

done:
    EVP_KDF_free(kdf);
    EVP_KDF_CTX_free(kctx);
    return err;
}

/* Fill in the parameters for a KBKDF derive with the given MAC. */
static void test_kbkdf_build_params(OSSL_PARAM* params, const char* mac,
    const char* alg, char* mode, unsigned char* key, size_t keyLen,
    unsigned char* label, size_t labelLen, unsigned char* context,
    size_t contextLen)
{
    OSSL_PARAM* p = params;

    *p++ = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_MODE, mode, 0);
    *p++ = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_MAC, (char*)mac, 0);
    if (XSTRCMP(mac, "CMAC") == 0) {
        *p++ = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_CIPHER,
            (char*)alg, 0);
    }
    else {
        *p++ = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST,
            (char*)alg, 0);
    }
    *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, key, keyLen);
    *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, label,
        labelLen);
    *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, context,
        contextLen);
    *p = OSSL_PARAM_construct_end();
}

/* Changing the MAC type on a used context must release the object that was
 * initialised, not the one the parameters now name. */
static int test_kbkdf_mac_switch(void)
{
    int err = 0;
    EVP_KDF* kdf = NULL;
    EVP_KDF_CTX* kctx = NULL;
    OSSL_PARAM params[7];
    unsigned char out[16];
    unsigned char key[] = {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10
    };
    unsigned char label[] = {
        0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18
    };
    unsigned char context[] = {
        0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28
    };
    char counter[] = "COUNTER";
    /* Each derive uses the MAC named here, on the context the previous one
     * left behind, with and without an intervening reset. */
    static const struct {
        const char* mac;
        const char* alg;
        int reset;
    } steps[] = {
        { "HMAC", "SHA256",      0 },
        { "CMAC", "AES-128-CBC", 0 },
        { "HMAC", "SHA256",      1 },
        { "CMAC", "AES-128-CBC", 1 },
        { "CMAC", "AES-128-CBC", 0 },
        { "HMAC", "SHA256",      0 }
    };
    size_t i;

    PRINT_MSG("Test KBKDF MAC type switch on a used context");

    kdf = EVP_KDF_fetch(wpLibCtx, "KBKDF", NULL);
    if (kdf == NULL) {
        PRINT_MSG("Failed to fetch KBKDF");
        err = 1;
        goto done;
    }

    kctx = EVP_KDF_CTX_new(kdf);
    if (kctx == NULL) {
        PRINT_MSG("Failed to create KBKDF context");
        err = 1;
        goto done;
    }

    for (i = 0; i < sizeof(steps) / sizeof(*steps); i++) {
        if (steps[i].reset) {
            EVP_KDF_CTX_reset(kctx);
        }
        test_kbkdf_build_params(params, steps[i].mac, steps[i].alg, counter,
            key, sizeof(key), label, sizeof(label), context, sizeof(context));
        if (EVP_KDF_derive(kctx, out, sizeof(out), params) <= 0) {
            PRINT_MSG("Derive with %s failed at step %d", steps[i].mac,
                (int)i);
            err = 1;
            goto done;
        }
    }

done:
    EVP_KDF_free(kdf);
    EVP_KDF_CTX_free(kctx);
    return err;
}

/* A derive that fails must leave the context reusable, and must not carry a
 * MAC object into the reset or the free. */
static int test_kbkdf_failed_derive_reuse(void)
{
    int err = 0;
    EVP_KDF* kdf = NULL;
    EVP_KDF_CTX* kctx = NULL;
    OSSL_PARAM params[7];
    unsigned char out[16];
    unsigned char key[] = {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10
    };
    unsigned char label[] = {
        0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18
    };
    unsigned char context[] = {
        0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28
    };
    char counter[] = "COUNTER";

    PRINT_MSG("Test KBKDF reuse after a failed derive");

    kdf = EVP_KDF_fetch(wpLibCtx, "KBKDF", NULL);
    if (kdf == NULL) {
        PRINT_MSG("Failed to fetch KBKDF");
        err = 1;
        goto done;
    }

    kctx = EVP_KDF_CTX_new(kdf);
    if (kctx == NULL) {
        PRINT_MSG("Failed to create KBKDF context");
        err = 1;
        goto done;
    }

    /* An unusable digest fails the derive part way through. */
    test_kbkdf_build_params(params, "HMAC", "NOSUCHDIGEST", counter, key,
        sizeof(key), label, sizeof(label), context, sizeof(context));
    if (EVP_KDF_derive(kctx, out, sizeof(out), params) > 0) {
        PRINT_MSG("Derive with an unusable digest unexpectedly succeeded");
        err = 1;
        goto done;
    }

    /* Switching MAC after the failure must still derive and still free the
     * right object. */
    test_kbkdf_build_params(params, "CMAC", "AES-128-CBC", counter, key,
        sizeof(key), label, sizeof(label), context, sizeof(context));
    if (EVP_KDF_derive(kctx, out, sizeof(out), params) <= 0) {
        PRINT_MSG("Derive after a failed derive failed");
        err = 1;
        goto done;
    }

    EVP_KDF_CTX_reset(kctx);

    test_kbkdf_build_params(params, "HMAC", "SHA256", counter, key,
        sizeof(key), label, sizeof(label), context, sizeof(context));
    if (EVP_KDF_derive(kctx, out, sizeof(out), params) <= 0) {
        PRINT_MSG("Derive after reset failed");
        err = 1;
        goto done;
    }

done:
    EVP_KDF_free(kdf);
    EVP_KDF_CTX_free(kctx);
    return err;
}

static int test_kbkdf_hmac_match(const unsigned char* key, size_t keyLen)
{
    int err;
    unsigned char osslOut[32];
    unsigned char wpOut[32];

    err = test_kbkdf_hmac_ex(osslLibCtx, key, keyLen, "SHA256", osslOut,
        sizeof(osslOut));
    if (err == 0) {
        err = test_kbkdf_hmac_ex(wpLibCtx, key, keyLen, "SHA256", wpOut,
            sizeof(wpOut));
    }
    if ((err == 0) && (XMEMCMP(osslOut, wpOut, sizeof(wpOut)) != 0)) {
        PRINT_ERR_MSG("KBKDF derived keys do not match");
        err = 1;
    }

    return err;
}

#ifdef TEST_HMAC_SHORT_KEY_REFUSED
/* The context must still derive after it has refused a key. */
static int test_kbkdf_hmac_refused(const unsigned char* key)
{
    int err;
    EVP_KDF* kdf;
    EVP_KDF_CTX* kctx = NULL;
    unsigned char osslOut[32];
    unsigned char wpOut[32];

    err = (kdf = EVP_KDF_fetch(wpLibCtx, "KBKDF", NULL)) == NULL;
    if (err == 0) {
        err = (kctx = EVP_KDF_CTX_new(kdf)) == NULL;
    }
    if ((err == 0) && (test_kbkdf_hmac_derive(kctx, key, 13, "SHA256", wpOut,
            sizeof(wpOut)) == 0)) {
        PRINT_ERR_MSG("KBKDF accepted a 104-bit HMAC key");
        err = 1;
    }
    ERR_clear_error();
    if (err == 0) {
        err = test_kbkdf_hmac_derive(kctx, key, 14, "SHA256", wpOut,
            sizeof(wpOut));
    }
    if (err == 0) {
        err = test_kbkdf_hmac_ex(osslLibCtx, key, 14, "SHA256", osslOut,
            sizeof(osslOut));
    }
    if ((err == 0) && (XMEMCMP(osslOut, wpOut, sizeof(wpOut)) != 0)) {
        PRINT_ERR_MSG("KBKDF derived keys do not match after a refused key");
        err = 1;
    }

    EVP_KDF_CTX_free(kctx);
    EVP_KDF_free(kdf);
    return err;
}
#endif

/* A FIPS module refuses an HMAC key under 112 bits. */
int test_kbkdf_hmac_key_len(void *data)
{
    int err;
    unsigned char key[200];

    (void)data;

    memset(key, 0x0b, sizeof(key));

    PRINT_MSG("Testing KBKDF HMAC with a 112-bit key");
    err = test_kbkdf_hmac_match(key, 14);
#ifdef TEST_HMAC_SHORT_KEY_REFUSED
    if (err == 0) {
        PRINT_MSG("Testing KBKDF HMAC refuses a 104-bit key");
        err = test_kbkdf_hmac_refused(key);
    }
#else
    if (err == 0) {
        PRINT_MSG("Testing KBKDF HMAC with a 104-bit key");
        err = test_kbkdf_hmac_match(key, 13);
    }
#endif
    if (err == 0) {
        PRINT_MSG("Testing KBKDF HMAC with a key longer than the block size");
        err = test_kbkdf_hmac_match(key, sizeof(key));
    }

    return err;
}

int test_kbkdf(void *data)
{
    int err = 0;
    (void)data;

    err = test_kbkdf_feedback();
    if (err == 0) {
        err = test_kbkdf_counter();
    }
    if (err == 0) {
        err = test_kbkdf_bad_mode_type();
    }
    if (err == 0) {
        err = test_kbkdf_settable_params();
    }
    if (err == 0) {
        PRINT_MSG("\nTesting KBKDF context reset and reuse:");
        err = test_kbkdf_reset_reuse("CMAC", "AES-128-CBC");
    }
    if (err == 0) {
        err = test_kbkdf_reset_reuse("HMAC", "SHA256");
    }
    if (err == 0) {
        err = test_kbkdf_mac_switch();
    }
    if (err == 0) {
        err = test_kbkdf_failed_derive_reuse();
    }

    return err;
}
#endif
