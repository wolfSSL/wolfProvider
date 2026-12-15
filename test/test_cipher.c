/* test_cipher.c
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
#include <openssl/err.h>

#ifdef HAVE_AES_KEYWRAP
int test_aes_wrap_size_query(void *data)
{
    static const unsigned char key[16] = { 0 };
    static const unsigned char input[25] = { 0 };
    static const struct {
        int enc;
        int inLen;
        int outLen;
    } cases[] = {
        { 1, 16, 24 },
        { 0, 24, 16 },
        { 1,  8,  0 },
        { 0,  8,  0 },
        { 1, 17,  0 },
        { 0, 25,  0 },
    };
    EVP_CIPHER *cipher = EVP_CIPHER_fetch(wpLibCtx, "AES-128-WRAP", NULL);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int err = (cipher == NULL) || (ctx == NULL);
    size_t i;

    (void)data;

    for (i = 0; !err && (i < sizeof(cases) / sizeof(cases[0])); i++) {
        int outLen = -1;

        PRINT_MSG("AES wrap size query: enc=%d input=%d",
            cases[i].enc, cases[i].inLen);
        EVP_CIPHER_CTX_set_flags(ctx, EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
        err = EVP_CipherInit_ex(ctx, cipher, NULL, key, NULL, cases[i].enc) != 1;
        if (!err && (cases[i].outLen != 0)) {
            err = (EVP_CipherUpdate(ctx, NULL, &outLen, input,
                cases[i].inLen) != 1) || (outLen != cases[i].outLen);
        }
        else if (!err) {
            err = EVP_CipherUpdate(ctx, NULL, &outLen, input, cases[i].inLen)
                != 0;
            ERR_clear_error();
        }
    }
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
    return err;
}
#endif /* HAVE_AES_KEYWRAP */

#if defined(WP_HAVE_DES3CBC) || defined(WP_HAVE_AESCBC) || \
    defined(WP_HAVE_AESECB) || defined(WP_HAVE_AESCTR) || \
    defined(WP_HAVE_AESCFB) || defined(WP_HAVE_AESOFB) || \
    defined(WP_HAVE_AESCTS)

static int test_cipher_enc(const EVP_CIPHER *cipher,
                           unsigned char *key, unsigned char *iv,
                           unsigned char *msg, int len, unsigned char *enc,
                           int pad)
{
    int err;
    EVP_CIPHER_CTX *ctx;
    int encLen;
    int fLen = 0;

    err = (ctx = EVP_CIPHER_CTX_new()) == NULL;
    if (err == 0) {
       err = EVP_EncryptInit(ctx, cipher, key, iv) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_set_padding(ctx, pad) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptUpdate(ctx, enc, &encLen, msg, len) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptFinal_ex(ctx, enc + encLen, &fLen) != 1;
    }

    if (err == 0) {
        PRINT_BUFFER("Encrypted", enc, encLen + fLen);
    }

    EVP_CIPHER_CTX_free(ctx);

    return err;
}

#endif

#if defined(WP_HAVE_DES3CBC) || defined(WP_HAVE_AESCBC) || \
    defined(WP_HAVE_AESECB)

static int test_cipher_dec(const EVP_CIPHER *cipher,
                           unsigned char *key, unsigned char *iv,
                           unsigned char *msg, int len, unsigned char *enc,
                           int encLen, unsigned char *dec, int pad)
{
    int err;
    EVP_CIPHER_CTX *ctx;
    int decLen;
    int fLen;

    err = (ctx = EVP_CIPHER_CTX_new()) == NULL;
    if (err == 0) {
        err = EVP_DecryptInit(ctx, cipher, key, iv) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_set_padding(ctx, pad) != 1;
    }
    if (err == 0) {
        err = EVP_DecryptUpdate(ctx, dec, &decLen, enc, encLen) != 1;
    }
    if (err == 0) {
        err = EVP_DecryptFinal_ex(ctx, dec + decLen, &fLen) != 1;
    }

    if (err == 0) {
        PRINT_BUFFER("Decrypted", dec, decLen + fLen);

        if (decLen + fLen != (int)len || memcmp(dec, msg, len) != 0) {
            err = 1;
        }
    }

    EVP_CIPHER_CTX_free(ctx);

    return err;
}

static int test_cipher_enc_dec(void *data, const char *cipher, int keyLen,
    int ivLen)
{
    int err = 0;
    unsigned char msg[16] = "Test pattern";
    unsigned char key[32];
    unsigned char iv[16];
    unsigned char enc[sizeof(msg) + 16];
    unsigned char dec[sizeof(msg) + 16];
    EVP_CIPHER *ocipher;
    EVP_CIPHER *wcipher;

    (void)data;

    ocipher = EVP_CIPHER_fetch(osslLibCtx, cipher, "");
    wcipher = EVP_CIPHER_fetch(wpLibCtx, cipher, "");

    if (RAND_bytes(key, keyLen) != 1) {
        err = 1;
    }
    if (err == 0) {
        if (RAND_bytes(iv, ivLen) != 1) {
            err = 1;
        }
    }

    if (err == 0) {
        PRINT_BUFFER("Key", key, keyLen);
        PRINT_BUFFER("IV", iv, ivLen);
        PRINT_BUFFER("Message", msg, sizeof(msg));
    }

    if (err == 0) {
        PRINT_MSG("Encrypt with OpenSSL - padding");
        err = test_cipher_enc(ocipher, key, iv, msg, sizeof(msg), enc, 1);
    }
    if (err == 0) {
        PRINT_MSG("Decrypt with wolfprovider - padding");
        err = test_cipher_dec(wcipher, key, iv, msg, sizeof(msg), enc,
                              sizeof(msg) + ivLen, dec, 1);
    }

    if (err == 0) {
        PRINT_MSG("Encrypt with wolfprovider - padding");
        err = test_cipher_enc(wcipher, key, iv, msg, sizeof(msg), enc, 1);
    }
    if (err == 0) {
        PRINT_MSG("Decrypt with OpenSSL - padding");
        err = test_cipher_dec(ocipher, key, iv, msg, sizeof(msg), enc,
                              sizeof(msg) + ivLen, dec, 1);
    }

    if (err == 0) {
        PRINT_MSG("Encrypt with OpenSSL - no pad");
        err = test_cipher_enc(ocipher, key, iv, msg, sizeof(msg), enc, 0);
    }
    if (err == 0) {
        PRINT_MSG("Decrypt with wolfprovider - no pad");
        err = test_cipher_dec(wcipher, key, iv, msg, sizeof(msg), enc,
                              sizeof(msg), dec, 0);
    }

    if (err == 0) {
        PRINT_MSG("Encrypt with wolfprovider - no pad");
        err = test_cipher_enc(wcipher, key, iv, msg, sizeof(msg), enc, 0);
    }
    if (err == 0) {
        PRINT_MSG("Decrypt with OpenSSL - no pad");
        err = test_cipher_dec(ocipher, key, iv, msg, sizeof(msg), enc,
                              sizeof(msg), dec, 0);
    }

    EVP_CIPHER_free(wcipher);
    EVP_CIPHER_free(ocipher);

    return err;
}

#endif

#if defined(WP_HAVE_DES3CBC) || defined(WP_HAVE_AESCBC) || \
    defined(WP_HAVE_AESECB) || defined(WP_HAVE_AESCTR) || \
    defined(WP_HAVE_AESCFB) || defined(WP_HAVE_AESOFB) || \
    defined(WP_HAVE_AESCTS)


/******************************************************************************/

static int test_stream_enc(const EVP_CIPHER *cipher,
                           unsigned char *key, unsigned char *iv,
                           unsigned char *msg, int len, unsigned char *enc,
                           unsigned char *encExp, int expLen)
{
    int err;
    EVP_CIPHER_CTX *ctx;
    int eLen = 0;
    int encLen;
    int i;
    int j;

    err = (ctx = EVP_CIPHER_CTX_new()) == NULL;
    for (i = 1; (err == 0) && (i <= (int)len); i++) {
        eLen = 0;
        err = EVP_EncryptInit(ctx, cipher, key, iv) != 1;

        for (j = 0; (err == 0) && (j < (int)len); j += i) {
            int l = len - j;
            if (i < l)
                l = i;
            err = EVP_EncryptUpdate(ctx, enc + eLen, &encLen, msg + j, l) != 1;
            if (err == 0) {
                eLen += encLen;
            }
        }

        if (err == 0) {
            err = EVP_EncryptFinal_ex(ctx, enc + eLen, &encLen) != 1;
            if (err == 0) {
                eLen += encLen;
            }
        }
        if (err == 0 && (eLen != expLen || memcmp(enc, encExp, expLen) != 0)) {
            err = 1;
        }
    }
    if (err == 0) {
        PRINT_BUFFER("Encrypted", enc, eLen);
    }

    EVP_CIPHER_CTX_free(ctx);

    return err;
}

static int test_stream_dec(const EVP_CIPHER *cipher,
                           unsigned char *key, unsigned char *iv,
                           unsigned char *msg, int len, unsigned char *enc,
                           int encLen, unsigned char *dec)
{
    int err;
    EVP_CIPHER_CTX *ctx;
    int dLen;
    int decLen = 0;
    int i;
    int j;

    err = (ctx = EVP_CIPHER_CTX_new()) == NULL;
    for (i = 1; (err == 0) && (i <= (int)encLen); i++) {
        dLen = 0;
        err = EVP_DecryptInit(ctx, cipher, key, iv) != 1;

        for (j = 0; (err == 0) && (j < (int)encLen); j += i) {
            int l = encLen - j;
            if (i < l)
                l = i;
            err = EVP_DecryptUpdate(ctx, dec + dLen, &decLen, enc + j, l) != 1;
            if (err == 0) {
                dLen += decLen;
            }
        }

        if (err == 0) {
            err = EVP_DecryptFinal_ex(ctx, dec + dLen, &decLen) != 1;
            if (err == 0) {
                dLen += decLen;
            }
        }
        if ((err == 0) && ((dLen != len) || (memcmp(dec, msg, len) != 0))) {
            PRINT_BUFFER("Decrypted", dec, dLen);
            err = 1;
        }
    }
    if (err == 0) {
        PRINT_BUFFER("Decrypted", dec, len);
    }

    EVP_CIPHER_CTX_free(ctx);

    return err;
}

static int test_stream_enc_dec(void *data, const char *cipher, int keyLen,
    int ivLen, int msgLen, int pad)
{
    int err = 0;
    unsigned char msg[16] = "Test pattern";
    unsigned char key[32];
    unsigned char iv[16];
    unsigned char enc[sizeof(msg) + 16];
    unsigned char encExp[sizeof(msg) + 16];
    unsigned char dec[sizeof(msg) + 16];
    int encLen;
    EVP_CIPHER *ocipher;
    EVP_CIPHER *wcipher;

    ocipher = EVP_CIPHER_fetch(osslLibCtx, cipher, "");
    wcipher = EVP_CIPHER_fetch(wpLibCtx, cipher, "");

    if (pad) {
        encLen = (msgLen + ivLen) & (~(ivLen-1));
    }
    else {
        encLen = msgLen;
    }

    (void)data;

    if (RAND_bytes(key, keyLen) != 1) {
        printf("generate key failed\n");
        err = 1;
    }
    if (err == 0) {
        if (RAND_bytes(iv, ivLen) != 1) {
            printf("generate iv failed\n");
            err = 1;
        }
    }

    if (err == 0) {
        PRINT_BUFFER("Key", key, keyLen);
        PRINT_BUFFER("IV", iv, ivLen);
        PRINT_BUFFER("Message", msg, sizeof(msg));
    }

    if (err == 0) {
        PRINT_MSG("Encrypt with OpenSSL");
        err = test_cipher_enc(ocipher, key, iv, msg, msgLen, encExp, 1);
    }

    if (err == 0) {
        PRINT_MSG("Encrypt Stream with wolfprovider");
        err = test_stream_enc(wcipher, key, iv, msg, msgLen, enc, encExp,
                              encLen);
    }
    if (err == 0) {
        PRINT_MSG("Decrypt Stream with wolfprovider");
        err = test_stream_dec(wcipher, key, iv, msg, msgLen, enc, encLen,
                              dec);
    }

    EVP_CIPHER_free(wcipher);
    EVP_CIPHER_free(ocipher);

    return err;
}

static int test_cipher_null_zero_ex(void *data, const char *cipher, int keyLen,
    int ivLen)
{
    int err = 0;
    unsigned char msg[16] = "Test pattern";
    unsigned char key[32];
    unsigned char iv[16];
    unsigned char enc[sizeof(msg) + 16];
    EVP_CIPHER *ocipher;
    EVP_CIPHER *wcipher;
    EVP_CIPHER_CTX *ctx;

    (void)data;

    ocipher = EVP_CIPHER_fetch(osslLibCtx, cipher, "");
    wcipher = EVP_CIPHER_fetch(wpLibCtx, cipher, "");

    if (RAND_bytes(key, keyLen) != 1) {
        err = 1;
    }
    if (err == 0) {
        if (RAND_bytes(iv, ivLen) != 1) {
            err = 1;
        }
    }

    /* Test that a final call with NULL/NULL/0 yields the correct return
     * value, flow mimics that of libssh2 */
    err = (ctx = EVP_CIPHER_CTX_new()) == NULL;
    if (err == 0) {
       err = EVP_CipherInit(ctx, ocipher, key, iv, 1) != 1;
    }
    if (err == 0) {
        err = EVP_Cipher(ctx, enc, msg, sizeof(msg)) <= 0;
    }
    /* Return is 0, not negative value for NULL/NULL/0 input */
    if (err == 0) {
        err = EVP_Cipher(ctx, NULL, NULL, 0) != 0;
    }
    EVP_CIPHER_CTX_free(ctx);

    err = (ctx = EVP_CIPHER_CTX_new()) == NULL;
    if (err == 0) {
       err = EVP_CipherInit(ctx, wcipher, key, iv, 1) != 1;
    }
    if (err == 0) {
        err = EVP_Cipher(ctx, enc, msg, sizeof(msg)) <= 0;
    }
    /* Return is 0, not negative value for NULL/NULL/0 input */
    if (err == 0) {
        err = EVP_Cipher(ctx, NULL, NULL, 0) != 0;
    }
    EVP_CIPHER_CTX_free(ctx);

    EVP_CIPHER_free(wcipher);
    EVP_CIPHER_free(ocipher);

    return err;
}

int test_cipher_null_zero(void *data)
{
    int err = 0;

#ifdef WP_HAVE_AESECB
    err = test_cipher_null_zero_ex(data, "AES-256-ECB", 32, 16);
#endif
#ifdef WP_HAVE_AESCBC
    if (err == 0) {
        err = test_cipher_null_zero_ex(data, "AES-256-CBC", 32, 16);
    }
#endif
#ifdef WP_HAVE_AESCTR
    if (err == 0) {
        err = test_cipher_null_zero_ex(data, "AES-256-CTR", 32, 16);
    }
#endif
#ifdef WP_HAVE_AESCFB
    if (err == 0) {
        err = test_cipher_null_zero_ex(data, "AES-256-CFB", 32, 16);
    }
#endif

    return err;
}

#endif /* WP_HAVE_DES3CBC || WP_HAVE_AESCBC */

/******************************************************************************/

#ifdef WP_HAVE_DES3CBC


int test_des3_cbc(void *data)
{
    return test_cipher_enc_dec(data, "DES-EDE3-CBC", 24, 8);
}

/******************************************************************************/

int test_des3_cbc_reinit(void *data)
{
    unsigned char key[24];
    unsigned char iv[8];
    unsigned char iv2[8];
    unsigned char zeroIv[8] = { 0 };
    unsigned char msg[16];
    unsigned char expected[sizeof(msg)];
    unsigned char expected2[sizeof(msg)];
    unsigned char expectedZero[sizeof(msg)];
    unsigned char encrypted[sizeof(msg)];
    unsigned char decrypted[sizeof(msg)];
    EVP_CIPHER *ocipher = NULL;
    EVP_CIPHER *wcipher = NULL;
    EVP_CIPHER_CTX *ctx = NULL;
    int outLen = 0;
    int finalLen = 0;
    int err = 0;
    size_t i;

    (void)data;

    for (i = 0; i < sizeof(key); i++) {
        key[i] = (unsigned char)(i + 1);
    }
    for (i = 0; i < sizeof(iv); i++) {
        iv[i] = (unsigned char)(i + 9);
        iv2[i] = (unsigned char)(i + 33);
    }
    for (i = 0; i < sizeof(msg); i++) {
        msg[i] = (unsigned char)(i + 17);
    }

    ocipher = EVP_CIPHER_fetch(osslLibCtx, "DES-EDE3-CBC", "");
    wcipher = EVP_CIPHER_fetch(wpLibCtx, "DES-EDE3-CBC", "");
    err = (ocipher == NULL) || (wcipher == NULL);
    if (err == 0) {
        err = test_cipher_enc(ocipher, key, iv, msg, sizeof(msg), expected,
            0);
    }
    if (err == 0) {
        err = test_cipher_enc(ocipher, key, iv2, msg, sizeof(msg), expected2,
            0);
    }
    if (err == 0) {
        err = test_cipher_enc(ocipher, key, zeroIv, msg, sizeof(msg),
            expectedZero, 0);
    }
    if (err == 0) {
        ctx = EVP_CIPHER_CTX_new();
        err = ctx == NULL;
    }
    if (err == 0) {
        err = EVP_EncryptInit_ex(ctx, wcipher, NULL, NULL, iv) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_set_padding(ctx, 0) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptInit_ex(ctx, NULL, NULL, key, NULL) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptUpdate(ctx, encrypted, &outLen, msg,
            sizeof(msg)) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptFinal_ex(ctx, encrypted + outLen, &finalLen) != 1;
    }
    if ((err == 0) && ((outLen + finalLen != (int)sizeof(expected)) ||
            (memcmp(encrypted, expected, sizeof(expected)) != 0))) {
        PRINT_ERR_MSG("DES3-CBC split encrypt mismatch");
        err = 1;
    }
    outLen = 0;
    finalLen = 0;
    if (err == 0) {
        err = EVP_EncryptInit_ex(ctx, NULL, NULL, key, NULL) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptUpdate(ctx, encrypted, &outLen, msg,
            sizeof(msg)) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptFinal_ex(ctx, encrypted + outLen, &finalLen) != 1;
    }
    if ((err == 0) && ((outLen + finalLen != (int)sizeof(expected)) ||
            (memcmp(encrypted, expected, sizeof(expected)) != 0))) {
        PRINT_ERR_MSG("DES3-CBC reinit encrypt mismatch");
        err = 1;
    }
    outLen = 0;
    finalLen = 0;
    if (err == 0) {
        err = EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv2) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptUpdate(ctx, encrypted, &outLen, msg,
            sizeof(msg)) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptFinal_ex(ctx, encrypted + outLen, &finalLen) != 1;
    }
    if ((err == 0) && ((outLen + finalLen != (int)sizeof(expected2)) ||
            (memcmp(encrypted, expected2, sizeof(expected2)) != 0))) {
        PRINT_ERR_MSG("DES3-CBC new IV mismatch");
        err = 1;
    }

    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;
    outLen = 0;
    finalLen = 0;

    if (err == 0) {
        ctx = EVP_CIPHER_CTX_new();
        err = ctx == NULL;
    }
    if (err == 0) {
        err = EVP_DecryptInit_ex(ctx, wcipher, NULL, NULL, iv) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_set_padding(ctx, 0) != 1;
    }
    if (err == 0) {
        err = EVP_DecryptInit_ex(ctx, NULL, NULL, key, NULL) != 1;
    }
    if (err == 0) {
        err = EVP_DecryptUpdate(ctx, decrypted, &outLen, expected,
            sizeof(expected)) != 1;
    }
    if (err == 0) {
        err = EVP_DecryptFinal_ex(ctx, decrypted + outLen, &finalLen) != 1;
    }
    if ((err == 0) && ((outLen + finalLen != (int)sizeof(msg)) ||
            (memcmp(decrypted, msg, sizeof(msg)) != 0))) {
        PRINT_ERR_MSG("DES3-CBC split decrypt mismatch");
        err = 1;
    }
    outLen = 0;
    finalLen = 0;
    if (err == 0) {
        err = EVP_DecryptInit_ex(ctx, NULL, NULL, key, NULL) != 1;
    }
    if (err == 0) {
        err = EVP_DecryptUpdate(ctx, decrypted, &outLen, expected,
            sizeof(expected)) != 1;
    }
    if (err == 0) {
        err = EVP_DecryptFinal_ex(ctx, decrypted + outLen, &finalLen) != 1;
    }
    if ((err == 0) && ((outLen + finalLen != (int)sizeof(msg)) ||
            (memcmp(decrypted, msg, sizeof(msg)) != 0))) {
        PRINT_ERR_MSG("DES3-CBC reinit decrypt mismatch");
        err = 1;
    }

    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;
    outLen = 0;
    finalLen = 0;

    if (err == 0) {
        ctx = EVP_CIPHER_CTX_new();
        err = ctx == NULL;
    }
    if (err == 0) {
        err = EVP_EncryptInit_ex(ctx, wcipher, NULL, key, NULL) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_set_padding(ctx, 0) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptUpdate(ctx, encrypted, &outLen, msg,
            sizeof(msg)) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptFinal_ex(ctx, encrypted + outLen, &finalLen) != 1;
    }
    if ((err == 0) && ((outLen + finalLen != (int)sizeof(expectedZero)) ||
            (memcmp(encrypted, expectedZero, sizeof(expectedZero)) != 0))) {
        PRINT_ERR_MSG("DES3-CBC zero IV mismatch");
        err = 1;
    }
    outLen = 0;
    finalLen = 0;
    if (err == 0) {
        err = EVP_EncryptInit_ex(ctx, NULL, NULL, key, NULL) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptUpdate(ctx, encrypted, &outLen, msg,
            sizeof(msg)) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptFinal_ex(ctx, encrypted + outLen, &finalLen) != 1;
    }
    if ((err == 0) && ((outLen + finalLen != (int)sizeof(expectedZero)) ||
            (memcmp(encrypted, expectedZero, sizeof(expectedZero)) != 0))) {
        PRINT_ERR_MSG("DES3-CBC zero IV reinit mismatch");
        err = 1;
    }

    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(wcipher);
    EVP_CIPHER_free(ocipher);
    return err;
}

/******************************************************************************/

int test_des3_cbc_stream(void *data)
{
    int err;

    err = test_stream_enc_dec(data, "DES-EDE3-CBC", 24, 8, 16, 1);
    if (err == 0)
        err = test_stream_enc_dec(data, "DES-EDE3-CBC", 24, 8, 1, 1);
    if (err == 0)
        err = test_stream_enc_dec(data, "DES-EDE3-CBC", 24, 8, 7, 1);

    return err;
}

/*
 * Negative PKCS#7 padding test for DES3-CBC.
 * Encrypt block-aligned plaintext (produces a full padding block), corrupt a
 * ciphertext byte so the padding block is garbled, verify DecryptFinal rejects.
 */
int test_des3_cbc_bad_pad(void *data)
{
    int err = 0;
    EVP_CIPHER *cipher = NULL;
    EVP_CIPHER_CTX *ctx = NULL;
    unsigned char key[24];
    unsigned char iv[8];
    unsigned char pt[8]; /* block-aligned: PKCS#7 adds full 8-byte pad block */
    unsigned char ct[24]; /* 8 pt + 8 pad = 16, but EncryptFinal may need room */
    unsigned char dec[24];
    int outLen = 0, fLen = 0;

    (void)data;

    PRINT_MSG("DES3-CBC negative PKCS#7 padding");

    memset(key, 0xAA, sizeof(key));
    memset(iv, 0xBB, sizeof(iv));
    memset(pt, 0x42, sizeof(pt));

    cipher = EVP_CIPHER_fetch(wpLibCtx, "DES-EDE3-CBC", "");
    if (cipher == NULL) {
        err = 1;
    }

    /* Encrypt with padding. */
    if (err == 0) {
        ctx = EVP_CIPHER_CTX_new();
        if (ctx == NULL)
            err = 1;
    }
    if (err == 0) {
        err = EVP_EncryptInit_ex(ctx, cipher, NULL, key, iv) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptUpdate(ctx, ct, &outLen, pt, (int)sizeof(pt)) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptFinal_ex(ctx, ct + outLen, &fLen) != 1;
        outLen += fLen;
    }
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;

    /* Corrupt first ciphertext block -- CBC garbles the padding block. */
    if (err == 0) {
        ct[0] ^= 0x01;
    }

    /* Decrypt -- DecryptFinal should fail due to garbled padding. */
    if (err == 0) {
        ctx = EVP_CIPHER_CTX_new();
        if (ctx == NULL)
            err = 1;
    }
    if (err == 0) {
        err = EVP_DecryptInit_ex(ctx, cipher, NULL, key, iv) != 1;
    }
    if (err == 0) {
        fLen = 0;
        err = EVP_DecryptUpdate(ctx, dec, &fLen, ct, outLen) != 1;
    }
    if (err == 0) {
        int ret = EVP_DecryptFinal_ex(ctx, dec + fLen, &fLen);
        if (ret == 1) {
            PRINT_ERR_MSG("DES3-CBC bad-pad: DecryptFinal should have failed");
            err = 1;
        }
    }

    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
    return err;
}

#endif /* WP_HAVE_DES3CBC */

/******************************************************************************/

#ifdef WP_HAVE_AESECB

int test_aes128_ecb(void *data)
{
    return test_cipher_enc_dec(data, "AES-128-ECB", 16, 16);
}

/******************************************************************************/

int test_aes192_ecb(void *data)
{
    return test_cipher_enc_dec(data, "AES-192-ECB", 24, 16);
}

/******************************************************************************/

int test_aes256_ecb(void *data)
{
    return test_cipher_enc_dec(data, "AES-256-ECB", 32, 16);
}

/******************************************************************************/

int test_aes128_ecb_stream(void *data)
{
    int err;

    err = test_stream_enc_dec(data, "AES-128-ECB", 16, 16, 16, 1);
    if (err == 0)
        err = test_stream_enc_dec(data, "AES-128-ECB", 16, 16, 1, 1);

    return err;
}

/******************************************************************************/

int test_aes192_ecb_stream(void *data)
{
    int err;

    err = test_stream_enc_dec(data, "AES-192-ECB", 24, 16, 15, 1);
    if (err == 0)
        err = test_stream_enc_dec(data, "AES-192-ECB", 24, 16, 2, 1);

    return err;
}

/******************************************************************************/

int test_aes256_ecb_stream(void *data)
{
    int err;

    err = test_stream_enc_dec(data, "AES-256-ECB", 32, 16, 14, 1);
    if (err == 0)
        err = test_stream_enc_dec(data, "AES-256-ECB", 32, 16, 3, 1);

    return err;
}

#endif /* WP_HAVE_AESECB */

/******************************************************************************/

#ifdef WP_HAVE_AESCBC

int test_aes128_cbc(void *data)
{
    return test_cipher_enc_dec(data, "AES-128-CBC", 16, 16);
}

/******************************************************************************/

int test_aes192_cbc(void *data)
{
    return test_cipher_enc_dec(data, "AES-192-CBC", 24, 16);
}

/******************************************************************************/

int test_aes256_cbc(void *data)
{
    return test_cipher_enc_dec(data, "AES-256-CBC", 32, 16);
}

/******************************************************************************/

int test_aes128_cbc_stream(void *data)
{
    int err;

    err = test_stream_enc_dec(data, "AES-128-CBC", 16, 16, 16, 1);
    if (err == 0)
        err = test_stream_enc_dec(data, "AES-128-CBC", 16, 16, 1, 1);

    return err;
}

/******************************************************************************/

int test_aes192_cbc_stream(void *data)
{
    int err;

    err = test_stream_enc_dec(data, "AES-192-CBC", 24, 16, 15, 1);
    if (err == 0)
        err = test_stream_enc_dec(data, "AES-192-CBC", 24, 16, 2, 1);

    return err;
}

/******************************************************************************/

int test_aes256_cbc_stream(void *data)
{
    int err;

    err = test_stream_enc_dec(data, "AES-256-CBC", 32, 16, 14, 1);
    if (err == 0)
        err = test_stream_enc_dec(data, "AES-256-CBC", 32, 16, 3, 1);

    return err;
}

#endif /* WP_HAVE_AESCBC */

/******************************************************************************/

#ifdef WP_HAVE_AESCTR

int test_aes128_ctr_stream(void *data)
{
    int err;

    err = test_stream_enc_dec(data, "AES-128-CTR", 16, 16, 16, 0);
    if (err == 0)
        err = test_stream_enc_dec(data, "AES-128-CTR", 16, 16, 1, 0);

    return err;
}

/******************************************************************************/

int test_aes192_ctr_stream(void *data)
{
    int err;

    err = test_stream_enc_dec(data, "AES-192-CTR", 24, 16, 15, 0);
    if (err == 0)
        err = test_stream_enc_dec(data, "AES-192-CTR", 24, 16, 2, 0);

    return err;
}

/******************************************************************************/

int test_aes256_ctr_stream(void *data)
{
    int err;

    err = test_stream_enc_dec(data, "AES-256-CTR", 32, 16, 14, 0);
    if (err == 0)
        err = test_stream_enc_dec(data, "AES-256-CTR", 32, 16, 3, 0);

    return err;
}

#endif /* WP_HAVE_AESCTR */

#ifdef WP_HAVE_AESCFB

int test_aes128_cfb_stream(void *data)
{
    int err;

    err = test_stream_enc_dec(data, "AES-128-CFB", 16, 16, 16, 0);
    if (err == 0)
        err = test_stream_enc_dec(data, "AES-128-CFB", 16, 16, 1, 0);

    return err;
}

/******************************************************************************/

int test_aes192_cfb_stream(void *data)
{
    int err;

    err = test_stream_enc_dec(data, "AES-192-CFB", 24, 16, 15, 0);
    if (err == 0)
        err = test_stream_enc_dec(data, "AES-192-CFB", 24, 16, 2, 0);

    return err;
}

/******************************************************************************/

int test_aes256_cfb_stream(void *data)
{
    int err;

    err = test_stream_enc_dec(data, "AES-256-CFB", 32, 16, 14, 0);
    if (err == 0)
        err = test_stream_enc_dec(data, "AES-256-CFB", 32, 16, 3, 0);

    return err;
}

/******************************************************************************/

/* Reinitializing with a NULL IV must restore the original IV, so the second
 * run produces the same output as the first and as OpenSSL. */
int test_aes128_cfb_reinit(void *data)
{
    int err;
    int enc;
    unsigned char key[16];
    unsigned char iv[16];
    unsigned char msg[32];
    unsigned char oout[sizeof(msg)];
    unsigned char out1[sizeof(msg)];
    unsigned char out2[sizeof(msg)];
    int outlen;
    EVP_CIPHER *ocipher = NULL;
    EVP_CIPHER *wcipher = NULL;
    EVP_CIPHER_CTX *ctx = NULL;

    (void)data;

    memset(key, 0x0b, sizeof(key));
    memset(iv, 0x0c, sizeof(iv));
    memset(msg, 0x0d, sizeof(msg));

    ocipher = EVP_CIPHER_fetch(osslLibCtx, "AES-128-CFB", "");
    wcipher = EVP_CIPHER_fetch(wpLibCtx, "AES-128-CFB", "");
    err = (ocipher == NULL) || (wcipher == NULL);

    for (enc = 1; (err == 0) && (enc >= 0); enc--) {
        err = (ctx = EVP_CIPHER_CTX_new()) == NULL;
        if (err == 0) {
            err = EVP_CipherInit_ex(ctx, ocipher, NULL, key, iv, enc) != 1
               || EVP_CipherUpdate(ctx, oout, &outlen, msg, sizeof(msg)) != 1;
        }
        EVP_CIPHER_CTX_free(ctx);
        ctx = NULL;

        if (err == 0) {
            err = (ctx = EVP_CIPHER_CTX_new()) == NULL;
        }
        if (err == 0) {
            err = EVP_CipherInit_ex(ctx, wcipher, NULL, key, iv, enc) != 1
               || EVP_CipherUpdate(ctx, out1, &outlen, msg, sizeof(msg)) != 1
               || EVP_CipherInit_ex(ctx, NULL, NULL, NULL, NULL, enc) != 1
               || EVP_CipherUpdate(ctx, out2, &outlen, msg, sizeof(msg)) != 1;
        }
        if (err == 0 && memcmp(out1, oout, sizeof(msg)) != 0) {
            PRINT_MSG("CFB output differs from OpenSSL");
            err = 1;
        }
        if (err == 0 && memcmp(out2, oout, sizeof(msg)) != 0) {
            PRINT_MSG("CFB reinit with NULL IV did not restore the IV");
            err = 1;
        }

        EVP_CIPHER_CTX_free(ctx);
        ctx = NULL;
    }

    EVP_CIPHER_free(wcipher);
    EVP_CIPHER_free(ocipher);

    return err;
}

#endif /* WP_HAVE_AESCFB */

#ifdef WP_HAVE_AESOFB

int test_aes128_ofb_stream(void *data)
{
    int err;

    err = test_stream_enc_dec(data, "AES-128-OFB", 16, 16, 16, 0);
    if (err == 0)
        err = test_stream_enc_dec(data, "AES-128-OFB", 16, 16, 1, 0);

    return err;
}

/******************************************************************************/

int test_aes192_ofb_stream(void *data)
{
    int err;

    err = test_stream_enc_dec(data, "AES-192-OFB", 24, 16, 15, 0);
    if (err == 0)
        err = test_stream_enc_dec(data, "AES-192-OFB", 24, 16, 2, 0);

    return err;
}

/******************************************************************************/

int test_aes256_ofb_stream(void *data)
{
    int err;

    err = test_stream_enc_dec(data, "AES-256-OFB", 32, 16, 14, 0);
    if (err == 0)
        err = test_stream_enc_dec(data, "AES-256-OFB", 32, 16, 3, 0);

    return err;
}

/******************************************************************************/

/* NIST CAVP AESAVS multi-block message test vectors for OFB, from aesmmt.zip
 * (OFBMMT128.rsp, OFBMMT192.rsp, OFBMMT256.rsp), COUNT = 2 of each
 * [ENCRYPT] and [DECRYPT] section. */
static const struct {
    const char *cipher;
    int keyLen;
    unsigned char key[32];
    unsigned char iv[16];
    unsigned char pt[48];
    unsigned char ct[48];
} ofbKat[] = {
    /* OFBMMT128.rsp [ENCRYPT] COUNT = 2 */
    { "AES-128-OFB", 16,
      {
        0x7a, 0x70, 0xcc, 0x6b, 0x26, 0x1e, 0xec, 0xcb, 0x05, 0xc5, 0x71, 0x17,
        0xd5, 0x76, 0x31, 0x97
      },
      {
        0xbb, 0x7b, 0x96, 0x67, 0xfb, 0xd7, 0x6d, 0x5e, 0xe2, 0x04, 0x82, 0x87,
        0x69, 0xa3, 0x41, 0xb1
      },
      {
        0x82, 0x3c, 0xba, 0xae, 0x37, 0x60, 0xc8, 0x55, 0x12, 0xa3, 0xc8, 0x3f,
        0xd6, 0x0b, 0xb5, 0x4b, 0x7c, 0xfc, 0x73, 0x9b, 0x29, 0x5b, 0x63, 0xe0,
        0x5e, 0xf4, 0x35, 0xd8, 0x6e, 0x19, 0xfd, 0x15, 0x36, 0x8c, 0x89, 0xff,
        0x08, 0xa0, 0xf2, 0x1c, 0xe8, 0x9a, 0x72, 0x8f, 0xfb, 0x5d, 0x75, 0xdf
      },
      {
        0xf5, 0xc4, 0x9a, 0xae, 0x8a, 0x02, 0x6b, 0xf0, 0x5e, 0x52, 0x5a, 0x12,
        0xab, 0x7e, 0x19, 0x5e, 0xea, 0x8a, 0x1b, 0x71, 0xa8, 0xd3, 0x2a, 0x51,
        0x13, 0xaa, 0x89, 0x74, 0x85, 0x8f, 0x2c, 0xfc, 0x03, 0x39, 0x80, 0x50,
        0x03, 0xa0, 0xcb, 0x1a, 0x7b, 0xe1, 0x9f, 0x37, 0x6d, 0x46, 0x04, 0xeb
      } },
    /* OFBMMT128.rsp [DECRYPT] COUNT = 2 */
    { "AES-128-OFB", 16,
      {
        0x6a, 0x8f, 0x64, 0x87, 0xe7, 0x60, 0x58, 0xbc, 0x5a, 0x12, 0x62, 0x76,
        0xe4, 0x8f, 0xdd, 0x77
      },
      {
        0x6e, 0x75, 0xd8, 0xb8, 0xac, 0x09, 0x76, 0x14, 0x3e, 0xa1, 0x03, 0xa7,
        0x10, 0xca, 0xec, 0x02
      },
      {
        0x42, 0x4d, 0xdc, 0x34, 0x30, 0x67, 0x61, 0x2f, 0xdb, 0x42, 0x69, 0x20,
        0xf4, 0x0a, 0xb4, 0xd8, 0x2e, 0x3d, 0x4f, 0x94, 0x85, 0xb0, 0x7f, 0xef,
        0x91, 0x61, 0x75, 0x56, 0xd3, 0x09, 0x38, 0x74, 0x84, 0x0e, 0x81, 0x10,
        0xff, 0x37, 0x5b, 0x7a, 0x68, 0xf9, 0x8c, 0x47, 0x1c, 0xa1, 0x0a, 0xcc
      },
      {
        0x29, 0xc3, 0x60, 0xfa, 0xc9, 0xb3, 0x61, 0xc4, 0x49, 0xe1, 0x12, 0x41,
        0x5e, 0x3a, 0x7a, 0xef, 0xe1, 0x49, 0xca, 0xcb, 0x2d, 0x08, 0xe2, 0xc2,
        0xc9, 0xf6, 0x17, 0x68, 0x47, 0x69, 0x34, 0xec, 0x6b, 0x26, 0xbe, 0x4c,
        0x90, 0x2f, 0x7d, 0xc5, 0x48, 0xdc, 0x37, 0x8e, 0x43, 0x2d, 0xbf, 0xc5
      } },
    /* OFBMMT192.rsp [ENCRYPT] COUNT = 2 */
    { "AES-192-OFB", 24,
      {
        0x15, 0x5f, 0x12, 0x74, 0x4f, 0x6c, 0xf7, 0xe1, 0xf1, 0x08, 0xdf, 0x34,
        0x1c, 0x5e, 0x9c, 0x02, 0xdd, 0xd4, 0x48, 0x12, 0xb2, 0x85, 0xe4, 0x6f
      },
      {
        0x85, 0x5a, 0x58, 0x99, 0x18, 0x04, 0x72, 0x42, 0x7a, 0x10, 0x02, 0xc0,
        0xba, 0x5a, 0x3d, 0xff
      },
      {
        0xe7, 0xef, 0xcd, 0x84, 0xd5, 0x2e, 0x30, 0x37, 0x6d, 0x96, 0xac, 0xe9,
        0x21, 0x60, 0xe2, 0xce, 0x24, 0x7e, 0x4b, 0x82, 0x74, 0x8c, 0x67, 0x9d,
        0x18, 0x04, 0x18, 0x87, 0xa6, 0xb1, 0x48, 0x8e, 0x09, 0x66, 0xd2, 0x35,
        0x81, 0xef, 0xa0, 0xcf, 0xeb, 0x48, 0x11, 0x4d, 0x43, 0x0d, 0x9d, 0x55
      },
      {
        0xd6, 0x07, 0x9c, 0x22, 0xd7, 0x40, 0x63, 0x7b, 0x24, 0xfd, 0x80, 0x1e,
        0xb0, 0x2a, 0xb2, 0x4e, 0x6d, 0x0f, 0x32, 0xa9, 0xae, 0x7c, 0x0e, 0xaf,
        0xb1, 0x3b, 0x5f, 0xcf, 0xdf, 0x05, 0xe1, 0x81, 0x1c, 0x2e, 0xd7, 0xf3,
        0x37, 0xe1, 0xb9, 0x64, 0xed, 0x0d, 0xa1, 0x09, 0x90, 0xb5, 0x0d, 0xe6
      } },
    /* OFBMMT192.rsp [DECRYPT] COUNT = 2 */
    { "AES-192-OFB", 24,
      {
        0x67, 0x06, 0x98, 0x82, 0x10, 0xf6, 0x4a, 0x2a, 0x22, 0xe3, 0x59, 0xbc,
        0x73, 0x1a, 0x6c, 0x90, 0x0b, 0x5a, 0xdf, 0xe8, 0x32, 0x90, 0x71, 0xd3
      },
      {
        0x74, 0x01, 0x4d, 0x44, 0xbd, 0x6a, 0x85, 0x7b, 0xb5, 0xe1, 0x3e, 0x35,
        0x19, 0x45, 0xab, 0x68
      },
      {
        0x1d, 0x5c, 0xff, 0xc8, 0x09, 0x87, 0xda, 0xe1, 0xc5, 0x4a, 0xc1, 0x24,
        0x8b, 0x0b, 0xd6, 0x2c, 0x3e, 0x11, 0x61, 0x63, 0x68, 0xd5, 0xb3, 0x65,
        0xfc, 0xc8, 0xba, 0x3c, 0x22, 0x28, 0xce, 0x4c, 0xbc, 0x6f, 0x0b, 0x22,
        0xd7, 0xd9, 0x0b, 0x7c, 0x9f, 0xd2, 0x04, 0xca, 0x69, 0xa5, 0xa8, 0x3f
      },
      {
        0x2d, 0xde, 0x0b, 0xb7, 0x4a, 0x3e, 0x0f, 0x81, 0xa8, 0x2f, 0x54, 0xaa,
        0x86, 0xcb, 0x1c, 0xbb, 0x58, 0x84, 0xa4, 0x4e, 0x60, 0x66, 0x55, 0x74,
        0x7e, 0x9c, 0x3e, 0x55, 0x49, 0x36, 0xc2, 0x16, 0x5e, 0x29, 0x8e, 0x00,
        0xf9, 0x97, 0xcf, 0xde, 0xc2, 0x51, 0xa1, 0xa6, 0xe9, 0x9b, 0xca, 0x5c
      } },
    /* OFBMMT256.rsp [ENCRYPT] COUNT = 2 */
    { "AES-256-OFB", 32,
      {
        0xc4, 0xc7, 0xfa, 0xd6, 0x53, 0x5c, 0xb8, 0x71, 0x4a, 0x5c, 0x40, 0x77,
        0x9a, 0x8b, 0xa1, 0xd2, 0x53, 0x3e, 0x23, 0xb4, 0xb2, 0x58, 0x73, 0x2a,
        0x5b, 0x78, 0x01, 0xf4, 0xe3, 0x71, 0xa7, 0x94
      },
      {
        0x5e, 0xb9, 0x33, 0x13, 0xb8, 0x71, 0xff, 0x16, 0xb9, 0x8a, 0x9b, 0xcb,
        0x43, 0x33, 0x0d, 0x6f
      },
      {
        0x6d, 0x0b, 0xb0, 0x79, 0x63, 0x84, 0x71, 0xe9, 0x39, 0xd4, 0x53, 0x14,
        0x86, 0xc1, 0x4c, 0x25, 0x9a, 0xee, 0xc6, 0xf3, 0xc0, 0x0d, 0xfd, 0xd6,
        0xc0, 0x50, 0xa8, 0xba, 0xa8, 0x20, 0xdb, 0x71, 0xcc, 0x12, 0x2c, 0x4e,
        0x0c, 0x17, 0x15, 0xef, 0x55, 0xf3, 0x99, 0x5a, 0x6b, 0xf0, 0x2a, 0x4c
      },
      {
        0x0f, 0x54, 0x61, 0x71, 0x59, 0xd0, 0x3f, 0xfc, 0x1b, 0xfa, 0xfb, 0x60,
        0x29, 0x30, 0xd7, 0x00, 0xf4, 0xa4, 0xa8, 0xe6, 0xdd, 0x93, 0x94, 0x46,
        0x64, 0xd2, 0x19, 0xc4, 0xc5, 0x4d, 0xde, 0x1b, 0x04, 0x53, 0xe1, 0x73,
        0xf5, 0x18, 0x74, 0xae, 0xfd, 0x64, 0xa2, 0xe1, 0xe2, 0x76, 0x13, 0xb0
      } },
    /* OFBMMT256.rsp [DECRYPT] COUNT = 2 */
    { "AES-256-OFB", 32,
      {
        0x61, 0x65, 0xcf, 0x1d, 0xc4, 0x8c, 0xad, 0xcc, 0x1b, 0xa0, 0x68, 0xf5,
        0xcf, 0x35, 0xd6, 0x69, 0x7e, 0x42, 0xa0, 0x77, 0x4e, 0x25, 0x3d, 0x0d,
        0x81, 0xe7, 0x21, 0x21, 0x4a, 0xc2, 0x31, 0x4f
      },
      {
        0x0c, 0x47, 0xe4, 0x90, 0xb3, 0xc8, 0x3d, 0x32, 0x03, 0x6e, 0xc2, 0x7b,
        0xe7, 0xcc, 0xcf, 0x22
      },
      {
        0xc3, 0xce, 0x73, 0x8b, 0x5a, 0xab, 0xab, 0x83, 0x0c, 0xcd, 0xd8, 0x2e,
        0x3c, 0x58, 0x8e, 0x0a, 0xbd, 0xd0, 0xc7, 0x9c, 0x22, 0x6a, 0x92, 0xdd,
        0xb7, 0x4f, 0x16, 0x36, 0x9c, 0x70, 0x59, 0x3c, 0x93, 0x39, 0xb7, 0xba,
        0x77, 0x0f, 0x60, 0x7a, 0x44, 0xc2, 0x3f, 0xaf, 0xa9, 0xd9, 0x19, 0x23
      },
      {
        0x33, 0x96, 0xe3, 0x0d, 0x12, 0x6a, 0x59, 0x1a, 0xdf, 0x64, 0x89, 0x71,
        0x65, 0x74, 0xb3, 0x23, 0xfd, 0xe0, 0x16, 0x43, 0x01, 0xe7, 0x06, 0xa5,
        0x83, 0xa5, 0x3f, 0xe6, 0x3f, 0x36, 0x79, 0xac, 0xcf, 0x1e, 0x3c, 0x2f,
        0x1e, 0xe8, 0xf6, 0xf9, 0x1f, 0x0e, 0x4b, 0xea, 0xbf, 0x19, 0xac, 0x7e
      } },
};

/* Encrypt or decrypt in with wolfProvider: two updates split at an odd
 * offset, then re-initialize with a NULL key and IV and do it again in one
 * update. Both results must equal exp. */
static int test_aes_ofb_kat_dir(EVP_CIPHER *cipher, const unsigned char *key,
    const unsigned char *iv, const unsigned char *in,
    const unsigned char *exp, int len, int enc)
{
    int err;
    int outLen;
    int fLen;
    unsigned char out[48];
    EVP_CIPHER_CTX *ctx;

    err = (ctx = EVP_CIPHER_CTX_new()) == NULL;
    if (err == 0) {
        err = EVP_CipherInit_ex(ctx, cipher, NULL, key, iv, enc) != 1
           || EVP_CipherUpdate(ctx, out, &outLen, in, 17) != 1
           || EVP_CipherUpdate(ctx, out + outLen, &fLen, in + 17,
                  len - 17) != 1
           || EVP_CipherFinal_ex(ctx, out + outLen + fLen, &fLen) != 1;
    }
    if (err == 0 && memcmp(out, exp, len) != 0) {
        PRINT_BUFFER("Expected", exp, len);
        PRINT_BUFFER("Got", out, len);
        err = 1;
    }
    if (err == 0) {
        err = EVP_CipherInit_ex(ctx, NULL, NULL, NULL, NULL, enc) != 1
           || EVP_CipherUpdate(ctx, out, &outLen, in, len) != 1
           || outLen != len;
    }
    if (err == 0 && memcmp(out, exp, len) != 0) {
        PRINT_MSG("OFB reinit with NULL IV did not restore the IV");
        err = 1;
    }

    EVP_CIPHER_CTX_free(ctx);
    return err;
}

int test_aes_ofb_kat(void *data)
{
    int err = 0;
    size_t i;
    EVP_CIPHER *cipher;

    (void)data;

    for (i = 0; (err == 0) && (i < sizeof(ofbKat) / sizeof(*ofbKat)); i++) {
        PRINT_MSG("%s", ofbKat[i].cipher);
        cipher = EVP_CIPHER_fetch(wpLibCtx, ofbKat[i].cipher, "");
        if (cipher == NULL) {
            PRINT_ERR_MSG("Failed to fetch cipher from wolfProvider");
            err = 1;
        }
        if (err == 0) {
            err = EVP_CIPHER_get_key_length(cipher) != ofbKat[i].keyLen;
        }
        if (err == 0) {
            err = test_aes_ofb_kat_dir(cipher, ofbKat[i].key, ofbKat[i].iv,
                ofbKat[i].pt, ofbKat[i].ct, sizeof(ofbKat[i].pt), 1);
        }
        if (err == 0) {
            err = test_aes_ofb_kat_dir(cipher, ofbKat[i].key, ofbKat[i].iv,
                ofbKat[i].ct, ofbKat[i].pt, sizeof(ofbKat[i].ct), 0);
        }
        EVP_CIPHER_free(cipher);
    }

    return err;
}

#endif /* WP_HAVE_AESOFB */

#ifdef WP_HAVE_AESCTS

static int test_cipher_cts_enc_err_cases(const EVP_CIPHER *cipher,
                           unsigned char *key, unsigned char *iv,
                           unsigned char *msg, int len, unsigned char *enc)
{
    int err;
    EVP_CIPHER_CTX *ctx;
    int encLen;
    int ret;

    (void)len; /* Length from caller not used in error cases */

    /* Test case 1: Input less than block length - should fail */
    err = (ctx = EVP_CIPHER_CTX_new()) == NULL;
    if (err == 0) {
       err = EVP_EncryptInit(ctx, cipher, key, iv) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_set_padding(ctx, 0) != 1;
    }
    if (err == 0) {
        /* Try to encrypt 5 bytes - should fail */
        ret = EVP_EncryptUpdate(ctx, enc, &encLen, msg, 5);
        if (ret == 1) {
            PRINT_MSG("ERROR: Encryption succeeded with short message when it should fail");
            err = 1;
        }
        else {
            PRINT_MSG("SUCCESS: Encryption correctly failed with short message");
        }
    }
    EVP_CIPHER_CTX_free(ctx);

    /* Test case 2: Double update not allowed */
    if (err == 0) {
        err = (ctx = EVP_CIPHER_CTX_new()) == NULL;
    }
    if (err == 0) {
       err = EVP_EncryptInit(ctx, cipher, key, iv) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_set_padding(ctx, 0) != 1;
    }
    /* First update should succeed */
    if (err == 0) {
        err = EVP_EncryptUpdate(ctx, enc, &encLen, msg, 17) != 1;
        PRINT_MSG("First update of 17 bytes succeeded as expected");
    }
    /* Second update should fail */
    if (err == 0) {
        ret = EVP_EncryptUpdate(ctx, enc + encLen, &encLen, msg + 17, 17);
        if (ret == 1) {
            PRINT_MSG("ERROR: Second update succeeded when it should fail");
            err = 1;
        }
        else {
            PRINT_MSG("SUCCESS: Second update correctly failed");
        }
    }
    EVP_CIPHER_CTX_free(ctx);

    return err;
}

static int test_cipher_cts_krb_enc(const EVP_CIPHER *cipher,
                           unsigned char *key, unsigned char *iv,
                           unsigned char *msg, int len, unsigned char *enc)
{
    int err;
    EVP_CIPHER_CTX *ctx;
    int outlen, total_len = 0;
    unsigned char iv_cts[16];
    OSSL_PARAM params[2];

    memset(iv_cts, 0, sizeof(iv_cts));
    if (iv != NULL) {
        memcpy(iv_cts, iv, sizeof(iv_cts));
    }

    /* First encryption run */
    err = (ctx = EVP_CIPHER_CTX_new()) == NULL;
    if (err == 0) {
        /* Set up parameters for CS3 mode */
        params[0] = OSSL_PARAM_construct_utf8_string(OSSL_CIPHER_PARAM_CTS_MODE,
                                                    (char *)"CS3", 0);
        params[1] = OSSL_PARAM_construct_end();

        /* Initialize with cipher and key only first */
        err = EVP_CipherInit_ex2(ctx, cipher, key, NULL, 1, params) != 1;
    }
    if (err == 0) {
        /* Set IV and get updated IV */
        err = EVP_CipherUpdate(ctx, enc, &outlen, msg, len) != 1;
        total_len = outlen;
    }
    if (err == 0) {
        err = EVP_CipherFinal_ex(ctx, enc + total_len, &outlen) != 1;
        total_len += outlen;
    }
    if (err == 0) {
        /* Get the updated IV */
        err = EVP_CIPHER_CTX_get_updated_iv(ctx, iv_cts, sizeof(iv_cts)) != 1;
    }

    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;

    if (err == 0) {
        PRINT_BUFFER("KRB CTS Encrypted", enc, total_len);
        if (iv != NULL) {
            PRINT_BUFFER("Updated IV", iv_cts, sizeof(iv_cts));
        }
    }

    return err;
}

static int test_cipher_cts_krb_dec(const EVP_CIPHER *cipher,
                           unsigned char *key, unsigned char *iv,
                           unsigned char *msg, int len, unsigned char *enc,
                           int encLen, unsigned char *dec)
{
    int err;
    EVP_CIPHER_CTX *ctx;
    int outlen, total_len = 0;
    unsigned char iv_cts[16];
    OSSL_PARAM params[2];

    memset(iv_cts, 0, sizeof(iv_cts));
    if (iv != NULL) {
        memcpy(iv_cts, iv, sizeof(iv_cts));
    }

    err = (ctx = EVP_CIPHER_CTX_new()) == NULL;
    if (err == 0) {
        /* Set up parameters for CS3 mode */
        params[0] = OSSL_PARAM_construct_utf8_string(OSSL_CIPHER_PARAM_CTS_MODE,
                                                    (char *)"CS3", 0);
        params[1] = OSSL_PARAM_construct_end();

        /* Initialize with cipher and key only first */
        err = EVP_CipherInit_ex2(ctx, cipher, key, NULL, 0, params) != 1;
    }
    if (err == 0) {
        /* Set IV and decrypt */
        err = EVP_CipherUpdate(ctx, dec, &outlen, enc, encLen) != 1;
        total_len = outlen;
    }
    if (err == 0) {
        err = EVP_CipherFinal_ex(ctx, dec + total_len, &outlen) != 1;
        total_len += outlen;
    }
    if (err == 0) {
        /* Get the updated IV if needed */
        err = EVP_CIPHER_CTX_get_updated_iv(ctx, iv_cts, sizeof(iv_cts)) != 1;
    }

    if (err == 0) {
        PRINT_BUFFER("KRB CTS Decrypted", dec, total_len);
        if (iv != NULL) {
            PRINT_BUFFER("Updated IV", iv_cts, sizeof(iv_cts));
        }

        if (total_len != len || memcmp(dec, msg, len) != 0) {
            PRINT_MSG("KRB CTS Decryption mismatch");
            err = 1;
        }
    }

    EVP_CIPHER_CTX_free(ctx);

    return err;
}

static int test_cipher_cts_kat(const EVP_CIPHER* cipher, unsigned char* key)
{
    int err = 0;
    /* Test vectors taken from RFC3962 Appendix B */
    const struct {
        const char* input;
        const char* output;
        size_t inLen;
        size_t outLen;
    } vects[] = {
        {
            "\x49\x20\x77\x6f\x75\x6c\x64\x20\x6c\x69\x6b\x65\x20\x74\x68\x65"
            "\x20",
            "\xc6\x35\x35\x68\xf2\xbf\x8c\xb4\xd8\xa5\x80\x36\x2d\xa7\xff\x7f"
            "\x97",
            17, 17
        },
        {
            "\x49\x20\x77\x6f\x75\x6c\x64\x20\x6c\x69\x6b\x65\x20\x74\x68\x65"
            "\x20\x47\x65\x6e\x65\x72\x61\x6c\x20\x47\x61\x75\x27\x73\x20",
            "\xfc\x00\x78\x3e\x0e\xfd\xb2\xc1\xd4\x45\xd4\xc8\xef\xf7\xed\x22"
            "\x97\x68\x72\x68\xd6\xec\xcc\xc0\xc0\x7b\x25\xe2\x5e\xcf\xe5",
            31, 31
        },
        {
            "\x49\x20\x77\x6f\x75\x6c\x64\x20\x6c\x69\x6b\x65\x20\x74\x68\x65"
            "\x20\x47\x65\x6e\x65\x72\x61\x6c\x20\x47\x61\x75\x27\x73\x20\x43",
            "\x39\x31\x25\x23\xa7\x86\x62\xd5\xbe\x7f\xcb\xcc\x98\xeb\xf5\xa8"
            "\x97\x68\x72\x68\xd6\xec\xcc\xc0\xc0\x7b\x25\xe2\x5e\xcf\xe5\x84",
            32, 32
        },
        {
            "\x49\x20\x77\x6f\x75\x6c\x64\x20\x6c\x69\x6b\x65\x20\x74\x68\x65"
            "\x20\x47\x65\x6e\x65\x72\x61\x6c\x20\x47\x61\x75\x27\x73\x20\x43"
            "\x68\x69\x63\x6b\x65\x6e\x2c\x20\x70\x6c\x65\x61\x73\x65\x2c",
            "\x97\x68\x72\x68\xd6\xec\xcc\xc0\xc0\x7b\x25\xe2\x5e\xcf\xe5\x84"
            "\xb3\xff\xfd\x94\x0c\x16\xa1\x8c\x1b\x55\x49\xd2\xf8\x38\x02\x9e"
            "\x39\x31\x25\x23\xa7\x86\x62\xd5\xbe\x7f\xcb\xcc\x98\xeb\xf5",
            47, 47
        },
        {
            "\x49\x20\x77\x6f\x75\x6c\x64\x20\x6c\x69\x6b\x65\x20\x74\x68\x65"
            "\x20\x47\x65\x6e\x65\x72\x61\x6c\x20\x47\x61\x75\x27\x73\x20\x43"
            "\x68\x69\x63\x6b\x65\x6e\x2c\x20\x70\x6c\x65\x61\x73\x65\x2c\x20",
            "\x97\x68\x72\x68\xd6\xec\xcc\xc0\xc0\x7b\x25\xe2\x5e\xcf\xe5\x84"
            "\x9d\xad\x8b\xbb\x96\xc4\xcd\xc0\x3b\xc1\x03\xe1\xa1\x94\xbb\xd8"
            "\x39\x31\x25\x23\xa7\x86\x62\xd5\xbe\x7f\xcb\xcc\x98\xeb\xf5\xa8",
            48, 48
        },
        {
            "\x49\x20\x77\x6f\x75\x6c\x64\x20\x6c\x69\x6b\x65\x20\x74\x68\x65"
            "\x20\x47\x65\x6e\x65\x72\x61\x6c\x20\x47\x61\x75\x27\x73\x20\x43"
            "\x68\x69\x63\x6b\x65\x6e\x2c\x20\x70\x6c\x65\x61\x73\x65\x2c\x20"
            "\x61\x6e\x64\x20\x77\x6f\x6e\x74\x6f\x6e\x20\x73\x6f\x75\x70\x2e",
            "\x97\x68\x72\x68\xd6\xec\xcc\xc0\xc0\x7b\x25\xe2\x5e\xcf\xe5\x84"
            "\x39\x31\x25\x23\xa7\x86\x62\xd5\xbe\x7f\xcb\xcc\x98\xeb\xf5\xa8"
            "\x48\x07\xef\xe8\x36\xee\x89\xa5\x26\x73\x0d\xbc\x2f\x7b\xc8\x40"
            "\x9d\xad\x8b\xbb\x96\xc4\xcd\xc0\x3b\xc1\x03\xe1\xa1\x94\xbb\xd8",
            64, 64
        }
    };
    unsigned char iv[16] = {0};
    unsigned char iv2[16] = {0};
    unsigned char enc[64];  /* Large enough for biggest test vector */
    unsigned char dec[64];  /* Large enough for biggest test vector */
    int outlen, total_len = 0;
    EVP_CIPHER_CTX *ctx;
    OSSL_PARAM params[2];
    unsigned char iv_cts[16] = {0};
    size_t i;

    PRINT_MSG("Running CTS Known Answer Tests");

    /* Run through all test vectors */
    for (i = 0; i < sizeof(vects)/sizeof(vects[0]); i++) {
        PRINT_MSG("\nTest Vector %zu", i + 1);
        PRINT_BUFFER("Input", (unsigned char*)vects[i].input, vects[i].inLen);

        /* Reset IVs for each test */
        memset(iv, 0, sizeof(iv));
        memset(iv2, 0, sizeof(iv2));
        memset(iv_cts, 0, sizeof(iv_cts));

        err = (ctx = EVP_CIPHER_CTX_new()) == NULL;
        if (err == 0) {
            /* Set up parameters for CS3 mode */
            params[0] = OSSL_PARAM_construct_utf8_string(OSSL_CIPHER_PARAM_CTS_MODE,
                                                        (char *)"CS3", 0);
            params[1] = OSSL_PARAM_construct_end();

            /* Initialize with cipher and key only first */
            err = EVP_CipherInit_ex2(ctx, cipher, key, iv, 1, params) != 1;
        }
        if (err == 0) {
            /* Set IV and encrypt */
            err = EVP_CipherUpdate(ctx, enc, &outlen,
                                 (unsigned char*)vects[i].input,
                                 (int)vects[i].inLen) != 1;
            total_len = outlen;
        }
        if (err == 0) {
            err = EVP_CipherFinal_ex(ctx, enc + total_len, &outlen) != 1;
            total_len += outlen;
        }

        if (err == 0) {
            PRINT_BUFFER("Output", enc, total_len);
            PRINT_BUFFER("Expected", (unsigned char*)vects[i].output, vects[i].outLen);

            /* Compare results */
            if (total_len != (int)vects[i].outLen ||
                memcmp(enc, vects[i].output, vects[i].outLen) != 0) {
                PRINT_MSG("KAT Encryption output mismatch for vector %zu", i + 1);
                err = 1;
                break;
            }
        }

        EVP_CIPHER_CTX_free(ctx);
        ctx = NULL;

        /* Now test decryption */
        if (err == 0) {
            err = (ctx = EVP_CIPHER_CTX_new()) == NULL;
        }
        if (err == 0) {
            params[0] = OSSL_PARAM_construct_utf8_string(OSSL_CIPHER_PARAM_CTS_MODE,
                                                        (char *)"CS3", 0);
            params[1] = OSSL_PARAM_construct_end();
            err = EVP_CipherInit_ex2(ctx, cipher, key, iv2, 0, params) != 1;
        }
        if (err == 0) {
            err = EVP_CipherUpdate(ctx, dec, &outlen,
                                 (unsigned char*)vects[i].output,
                                 (int)vects[i].outLen) != 1;
            total_len = outlen;
        }
        if (err == 0) {
            err = EVP_CipherFinal_ex(ctx, dec + total_len, &outlen) != 1;
            total_len += outlen;
        }

        if (err == 0) {
            PRINT_BUFFER("Decrypted", dec, total_len);

            /* Compare decryption results */
            if (total_len != (int)vects[i].inLen ||
                memcmp(dec, vects[i].input, vects[i].inLen) != 0) {
                PRINT_MSG("KAT Decryption mismatch for vector %zu", i + 1);
                err = 1;
                break;
            }
        }

        EVP_CIPHER_CTX_free(ctx);
        ctx = NULL;

        if (err != 0) break;
    }

    return err;
}

static int test_cipher_cts(void *data, const char *cipher, int keyLen)
{
    int err = 0;
    /* Test messages of different sizes:
     * 1. Known Answer Test
     * 2. One block plus one byte (17 bytes)
     * 3. More than two blocks with partial last block (37 bytes)
     * 4. Exactly four blocks (64 bytes)
     * 5. Error cases
     */
    unsigned char msg1[17];  /* One block plus one byte */
    unsigned char msg2[37];  /* More than two blocks with partial last block */
    unsigned char msg3[64];  /* Exactly four blocks */
    unsigned char key[32];
    unsigned char iv[16];
    /* Buffer large enough for largest message */
    unsigned char enc[sizeof(msg3)];
    unsigned char dec[sizeof(msg3)];
    EVP_CIPHER* ocipher;
    EVP_CIPHER* wcipher;

    (void)data;

    ocipher = EVP_CIPHER_fetch(osslLibCtx, cipher, "");
    wcipher = EVP_CIPHER_fetch(wpLibCtx, cipher, "");

    /* Set up KAT key */
    unsigned char kat_key[] = {
        0x63, 0x68, 0x69, 0x63, 0x6b, 0x65, 0x6e, 0x20,
        0x74, 0x65, 0x72, 0x69, 0x79, 0x61, 0x6b, 0x69
    };

    /* Generate random key, IV and messages */
    if (RAND_bytes(key, keyLen) != 1) {
        err = 1;
    }
    if (err == 0) {
        if (RAND_bytes(iv, sizeof(iv)) != 1) {
            err = 1;
        }
    }
    if (err == 0) {
        if (RAND_bytes(msg1, sizeof(msg1)) != 1) {
            err = 1;
        }
    }
    if (err == 0) {
        if (RAND_bytes(msg2, sizeof(msg2)) != 1) {
            err = 1;
        }
    }
    if (err == 0) {
        if (RAND_bytes(msg3, sizeof(msg3)) != 1) {
            err = 1;
        }
    }

    if (err == 0) {
        PRINT_BUFFER("Key", key, keyLen);
        PRINT_BUFFER("IV", iv, sizeof(iv));
        PRINT_BUFFER("Message 1", msg1, sizeof(msg1));
        PRINT_BUFFER("Message 2", msg2, sizeof(msg2));
        PRINT_BUFFER("Message 3", msg3, sizeof(msg3));
    }

    /* Run Known Answer Test first */
    if (keyLen == 16) {
        if (err == 0) {
            PRINT_MSG("Running Known Answer Test with OpenSSL");
            err = test_cipher_cts_kat(ocipher, kat_key);
        }
        if (err == 0) {
            PRINT_MSG("Running Known Answer Test with wolfProvider");
            err = test_cipher_cts_kat(wcipher, kat_key);
        }
    }

    /* Interop cipher testing with different lengths */
    if (err == 0) {
        PRINT_MSG("CTS Encrypt with OpenSSL (KRB-style)");
        err = test_cipher_cts_krb_enc(ocipher, key, iv, msg1, sizeof(msg1), enc);
    }
    if (err == 0) {
        PRINT_MSG("CTS Decrypt with wolfProvider (KRB-style)");
        err = test_cipher_cts_krb_dec(wcipher, key, iv, msg1, sizeof(msg1), enc,
                              sizeof(msg1), dec);
    }
    if (err == 0) {
        PRINT_MSG("CTS Encrypt with wolfProvider (KRB-style)");
        err = test_cipher_cts_krb_enc(wcipher, key, iv, msg1, sizeof(msg1), enc);
    }
    if (err == 0) {
        PRINT_MSG("CTS Decrypt with OpenSSL (KRB-style)");
        err = test_cipher_cts_krb_dec(ocipher, key, iv, msg1, sizeof(msg1), enc,
                              sizeof(msg1), dec);
    }

    if (err == 0) {
        PRINT_MSG("CTS Encrypt with OpenSSL (KRB-style)");
        err = test_cipher_cts_krb_enc(ocipher, key, iv, msg2, sizeof(msg2), enc);
    }
    if (err == 0) {
        PRINT_MSG("CTS Decrypt with wolfProvider (KRB-style)");
        err = test_cipher_cts_krb_dec(wcipher, key, iv, msg2, sizeof(msg2), enc,
                              sizeof(msg2), dec);
    }
    if (err == 0) {
        PRINT_MSG("CTS Encrypt with wolfProvider (KRB-style)");
        err = test_cipher_cts_krb_enc(wcipher, key, iv, msg2, sizeof(msg2), enc);
    }
    if (err == 0) {
        PRINT_MSG("CTS Decrypt with OpenSSL (KRB-style)");
        err = test_cipher_cts_krb_dec(ocipher, key, iv, msg2, sizeof(msg2), enc,
                              sizeof(msg2), dec);
    }

    if (err == 0) {
        PRINT_MSG("CTS Encrypt with OpenSSL (KRB-style)");
        err = test_cipher_cts_krb_enc(ocipher, key, iv, msg3, sizeof(msg3), enc);
    }
    if (err == 0) {
        PRINT_MSG("CTS Decrypt with wolfProvider (KRB-style)");
        err = test_cipher_cts_krb_dec(wcipher, key, iv, msg3, sizeof(msg3), enc,
                              sizeof(msg3), dec);
    }
    if (err == 0) {
        PRINT_MSG("CTS Encrypt with wolfProvider (KRB-style)");
        err = test_cipher_cts_krb_enc(wcipher, key, iv, msg3, sizeof(msg3), enc);
    }
    if (err == 0) {
        PRINT_MSG("CTS Decrypt with OpenSSL (KRB-style)");
        err = test_cipher_cts_krb_dec(ocipher, key, iv, msg3, sizeof(msg3), enc,
                              sizeof(msg3), dec);
    }

    /* Error cases */
    if (err == 0) {
        PRINT_MSG("CTS Error cases with OpenSSL");
        err = test_cipher_cts_enc_err_cases(ocipher, key, iv, msg2, sizeof(msg2), enc);
    }
    if (err == 0) {
        PRINT_MSG("CTS Error cases with wolfProvider");
        err = test_cipher_cts_enc_err_cases(wcipher, key, iv, msg2, sizeof(msg2), enc);
    }

    EVP_CIPHER_free(wcipher);
    EVP_CIPHER_free(ocipher);

    return err;
}

int test_aes128_cts(void *data)
{
    return test_cipher_cts(data, "AES-128-CBC-CTS", 16);
}

int test_aes256_cts(void *data)
{
    return test_cipher_cts(data, "AES-256-CBC-CTS", 32);
}

/* CTS of an input of exactly one block must match OpenSSL and must not write
 * past the input length. */
int test_aes128_cts_one_block(void *data)
{
    int err;
    unsigned char key[16];
    unsigned char iv[16];
    unsigned char msg[16];
    unsigned char oenc[16];
    unsigned char wenc[16];
    unsigned char dec[32];
    size_t i;
    EVP_CIPHER *ocipher = NULL;
    EVP_CIPHER *wcipher = NULL;

    (void)data;

    memset(key, 0x0b, sizeof(key));
    memset(iv, 0x0c, sizeof(iv));
    memset(msg, 0x0d, sizeof(msg));
    memset(dec, 0xa5, sizeof(dec));

    ocipher = EVP_CIPHER_fetch(osslLibCtx, "AES-128-CBC-CTS", "");
    wcipher = EVP_CIPHER_fetch(wpLibCtx, "AES-128-CBC-CTS", "");
    err = (ocipher == NULL) || (wcipher == NULL);

    if (err == 0) {
        err = test_cipher_cts_krb_enc(ocipher, key, iv, msg, sizeof(msg), oenc);
    }
    if (err == 0) {
        err = test_cipher_cts_krb_dec(wcipher, key, iv, msg, sizeof(msg), oenc,
            sizeof(oenc), dec);
    }
    for (i = sizeof(msg); i < sizeof(dec); i++) {
        if (dec[i] != 0xa5) {
            PRINT_MSG("One block CTS decrypt wrote past the input length");
            err = 1;
            break;
        }
    }
    if (err == 0) {
        err = test_cipher_cts_krb_enc(wcipher, key, iv, msg, sizeof(msg), wenc);
    }
    if (err == 0 && memcmp(oenc, wenc, sizeof(oenc)) != 0) {
        PRINT_MSG("One block CTS ciphertext differs from OpenSSL");
        err = 1;
    }

    EVP_CIPHER_free(wcipher);
    EVP_CIPHER_free(ocipher);

    return err;
}

/* CTS must use the cached IV when the key and IV are set by separate init
 * calls, in either order. */
int test_aes128_cts_split_init(void *data)
{
    int err;
    int keyFirst;
    unsigned char key[16];
    unsigned char iv[16];
    unsigned char msg[17];
    unsigned char ref[sizeof(msg) + 16];
    unsigned char enc[sizeof(msg) + 16];
    unsigned char dec[sizeof(msg) + 16];
    int outlen;
    int finallen;
    EVP_CIPHER *cipher = NULL;
    EVP_CIPHER *ocipher = NULL;
    EVP_CIPHER_CTX *ctx = NULL;

    (void)data;

    memset(key, 0x0b, sizeof(key));
    memset(iv, 0x0c, sizeof(iv));
    memset(msg, 0x0d, sizeof(msg));

    cipher = EVP_CIPHER_fetch(wpLibCtx, "AES-128-CBC-CTS", "");
    ocipher = EVP_CIPHER_fetch(osslLibCtx, "AES-128-CBC-CTS", "");
    err = (cipher == NULL) || (ocipher == NULL);

    if (err == 0) {
        err = (ctx = EVP_CIPHER_CTX_new()) == NULL;
    }
    if (err == 0) {
        /* No variant requested, so both providers use their default. */
        err = EVP_CipherInit_ex2(ctx, ocipher, key, iv, 1, NULL) != 1
           || EVP_CipherUpdate(ctx, ref, &outlen, msg, sizeof(msg)) != 1
           || EVP_CipherFinal_ex(ctx, ref + outlen, &finallen) != 1;
    }
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;

    for (keyFirst = 0; err == 0 && keyFirst < 2; keyFirst++) {
        unsigned char *k1 = keyFirst ? key : NULL;
        unsigned char *v1 = keyFirst ? NULL : iv;
        unsigned char *k2 = keyFirst ? NULL : key;
        unsigned char *v2 = keyFirst ? iv : NULL;

        err = (ctx = EVP_CIPHER_CTX_new()) == NULL;
        if (err == 0) {
            err = EVP_EncryptInit_ex(ctx, cipher, NULL, k1, v1) != 1
               || EVP_EncryptInit_ex(ctx, NULL, NULL, k2, v2) != 1
               || EVP_EncryptUpdate(ctx, enc, &outlen, msg, sizeof(msg)) != 1
               || EVP_EncryptFinal_ex(ctx, enc + outlen, &finallen) != 1;
        }
        if (err == 0 && (outlen + finallen != (int)sizeof(msg))) {
            PRINT_MSG("Split init CTS encrypt length mismatch");
            err = 1;
        }
        if (err == 0 && memcmp(enc, ref, sizeof(msg)) != 0) {
            PRINT_MSG("Split init CTS ciphertext differs from OpenSSL");
            err = 1;
        }
        EVP_CIPHER_CTX_free(ctx);
        ctx = NULL;

        if (err == 0) {
            err = (ctx = EVP_CIPHER_CTX_new()) == NULL;
        }
        if (err == 0) {
            err = EVP_DecryptInit_ex(ctx, cipher, NULL, k1, v1) != 1
               || EVP_DecryptInit_ex(ctx, NULL, NULL, k2, v2) != 1
               || EVP_DecryptUpdate(ctx, dec, &outlen, enc, sizeof(msg)) != 1
               || EVP_DecryptFinal_ex(ctx, dec + outlen, &finallen) != 1;
        }
        if (err == 0 && (outlen + finallen != (int)sizeof(msg))) {
            PRINT_MSG("Split init CTS decrypt length mismatch");
            err = 1;
        }
        if (err == 0 && memcmp(dec, msg, sizeof(msg)) != 0) {
            PRINT_MSG("Split init CTS round trip failed");
            err = 1;
        }

        EVP_CIPHER_CTX_free(ctx);
        ctx = NULL;
    }

    EVP_CIPHER_free(ocipher);
    EVP_CIPHER_free(cipher);

    return err;
}

/* CTS of an input of exactly one block must use the cached IV when the key and
 * IV are set by separate init calls, in either order. */
int test_aes128_cts_one_block_split_init(void *data)
{
    int err;
    int keyFirst;
    unsigned char key[16];
    unsigned char iv[16];
    unsigned char msg[16];
    unsigned char ref[sizeof(msg) + 16];
    unsigned char enc[sizeof(msg) + 16];
    unsigned char dec[sizeof(msg) + 16];
    int outlen;
    int finallen;
    size_t i;
    EVP_CIPHER *cipher = NULL;
    EVP_CIPHER *ocipher = NULL;
    EVP_CIPHER_CTX *ctx = NULL;

    (void)data;

    memset(key, 0x0b, sizeof(key));
    memset(iv, 0x0c, sizeof(iv));
    memset(msg, 0x0d, sizeof(msg));

    cipher = EVP_CIPHER_fetch(wpLibCtx, "AES-128-CBC-CTS", "");
    ocipher = EVP_CIPHER_fetch(osslLibCtx, "AES-128-CBC-CTS", "");
    err = (cipher == NULL) || (ocipher == NULL);

    if (err == 0) {
        err = (ctx = EVP_CIPHER_CTX_new()) == NULL;
    }
    if (err == 0) {
        OSSL_PARAM params[2];

        params[0] = OSSL_PARAM_construct_utf8_string(OSSL_CIPHER_PARAM_CTS_MODE,
            (char *)"CS3", 0);
        params[1] = OSSL_PARAM_construct_end();

        err = EVP_CipherInit_ex2(ctx, ocipher, key, iv, 1, params) != 1
           || EVP_CipherUpdate(ctx, ref, &outlen, msg, sizeof(msg)) != 1
           || EVP_CipherFinal_ex(ctx, ref + outlen, &finallen) != 1;
    }
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;

    for (keyFirst = 0; err == 0 && keyFirst < 2; keyFirst++) {
        unsigned char *k1 = keyFirst ? key : NULL;
        unsigned char *v1 = keyFirst ? NULL : iv;
        unsigned char *k2 = keyFirst ? NULL : key;
        unsigned char *v2 = keyFirst ? iv : NULL;

        memset(dec, 0xa5, sizeof(dec));

        err = (ctx = EVP_CIPHER_CTX_new()) == NULL;
        if (err == 0) {
            err = EVP_EncryptInit_ex(ctx, cipher, NULL, k1, v1) != 1
               || EVP_EncryptInit_ex(ctx, NULL, NULL, k2, v2) != 1
               || EVP_EncryptUpdate(ctx, enc, &outlen, msg, sizeof(msg)) != 1
               || EVP_EncryptFinal_ex(ctx, enc + outlen, &finallen) != 1;
        }
        if (err == 0 && (outlen + finallen != (int)sizeof(msg))) {
            PRINT_MSG("One block split init CTS encrypt length mismatch");
            err = 1;
        }
        if (err == 0 && memcmp(enc, ref, sizeof(msg)) != 0) {
            PRINT_MSG("One block split init CTS ciphertext differs from "
                "OpenSSL");
            err = 1;
        }
        EVP_CIPHER_CTX_free(ctx);
        ctx = NULL;

        if (err == 0) {
            err = (ctx = EVP_CIPHER_CTX_new()) == NULL;
        }
        if (err == 0) {
            err = EVP_DecryptInit_ex(ctx, cipher, NULL, k1, v1) != 1
               || EVP_DecryptInit_ex(ctx, NULL, NULL, k2, v2) != 1
               || EVP_DecryptUpdate(ctx, dec, &outlen, enc, sizeof(msg)) != 1
               || EVP_DecryptFinal_ex(ctx, dec + outlen, &finallen) != 1;
        }
        if (err == 0 && (outlen + finallen != (int)sizeof(msg))) {
            PRINT_MSG("One block split init CTS decrypt length mismatch");
            err = 1;
        }
        if (err == 0 && memcmp(dec, msg, sizeof(msg)) != 0) {
            PRINT_MSG("One block split init CTS round trip failed");
            err = 1;
        }
        for (i = sizeof(msg); (err == 0) && (i < sizeof(dec)); i++) {
            if (dec[i] != 0xa5) {
                PRINT_MSG("One block split init CTS decrypt wrote past the "
                    "input length");
                err = 1;
            }
        }

        EVP_CIPHER_CTX_free(ctx);
        ctx = NULL;
    }

    EVP_CIPHER_free(ocipher);
    EVP_CIPHER_free(cipher);

    return err;
}

/**
 * Encrypt with the given provider and ciphertext stealing variant.
 *
 * @param [in]  cipher   Cipher fetched from the provider under test.
 * @param [in]  ctsMode  Variant name, CS1, CS2 or CS3.
 * @param [in]  key      Key data.
 * @param [in]  iv       IV data.
 * @param [in]  msg      Plaintext.
 * @param [in]  len      Length of plaintext in bytes.
 * @param [out] enc      Buffer for the ciphertext.
 * @param [out] encLen   Length of ciphertext in bytes.
 * @return  0 on success, non-zero on failure.
 */
static int test_cipher_cts_mode_enc(const EVP_CIPHER *cipher,
    const char *ctsMode, unsigned char *key, unsigned char *iv,
    unsigned char *msg, int len, unsigned char *enc, int *encLen)
{
    int err;
    EVP_CIPHER_CTX *ctx = NULL;
    OSSL_PARAM params[2];
    int outLen = 0;
    int total = 0;

    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_CIPHER_PARAM_CTS_MODE,
        (char *)ctsMode, 0);
    params[1] = OSSL_PARAM_construct_end();

    err = (ctx = EVP_CIPHER_CTX_new()) == NULL;
    if (err == 0) {
        err = EVP_CipherInit_ex2(ctx, cipher, key, iv, 1, params) != 1;
    }
    if (err == 0) {
        err = EVP_CipherUpdate(ctx, enc, &outLen, msg, len) != 1;
        total = outLen;
    }
    if (err == 0) {
        err = EVP_CipherFinal_ex(ctx, enc + total, &outLen) != 1;
        total += outLen;
    }
    if (err == 0) {
        *encLen = total;
    }

    EVP_CIPHER_CTX_free(ctx);
    return err;
}

/**
 * Decrypt with the given provider and ciphertext stealing variant.
 */
static int test_cipher_cts_mode_dec(const EVP_CIPHER *cipher,
    const char *ctsMode, unsigned char *key, unsigned char *iv,
    unsigned char *enc, int encLen, unsigned char *dec, int *decLen)
{
    int err;
    EVP_CIPHER_CTX *ctx = NULL;
    OSSL_PARAM params[2];
    int outLen = 0;
    int total = 0;

    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_CIPHER_PARAM_CTS_MODE,
        (char *)ctsMode, 0);
    params[1] = OSSL_PARAM_construct_end();

    err = (ctx = EVP_CIPHER_CTX_new()) == NULL;
    if (err == 0) {
        err = EVP_CipherInit_ex2(ctx, cipher, key, iv, 0, params) != 1;
    }
    if (err == 0) {
        err = EVP_CipherUpdate(ctx, dec, &outLen, enc, encLen) != 1;
        total = outLen;
    }
    if (err == 0) {
        err = EVP_CipherFinal_ex(ctx, dec + total, &outLen) != 1;
        total += outLen;
    }
    if (err == 0) {
        *decLen = total;
    }

    EVP_CIPHER_CTX_free(ctx);
    return err;
}

/**
 * Compare AES-CTS against the OpenSSL default provider for one variant.
 *
 * The variants differ only in the order of the final two ciphertext blocks,
 * so a mismatch means data written by one provider cannot be read by the
 * other. Lengths cover a short final block and an exact block multiple.
 */
static int test_cipher_cts_mode_helper(const char *cipherName,
    const char *ctsMode, int keyLen)
{
    static const int lengths[] = { 17, 31, 33, 64 };
    int err = 0;
    size_t i;
    EVP_CIPHER *wcipher = NULL;
    EVP_CIPHER *ocipher = NULL;
    unsigned char key[32];
    unsigned char iv[16];
    unsigned char msg[64];
    unsigned char wEnc[128];
    unsigned char oEnc[128];
    unsigned char dec[128];
    int wLen = 0;
    int oLen = 0;
    int decLen = 0;

    memset(key, 0xA5, (size_t)keyLen);
    memset(iv, 0x5A, sizeof(iv));
    for (i = 0; i < sizeof(msg); i++) {
        msg[i] = (unsigned char)i;
    }

    wcipher = EVP_CIPHER_fetch(wpLibCtx, cipherName, "");
    ocipher = EVP_CIPHER_fetch(osslLibCtx, cipherName, "");
    err = (wcipher == NULL) || (ocipher == NULL);

    for (i = 0; (err == 0) && (i < sizeof(lengths) / sizeof(lengths[0]));
         i++) {
        int len = lengths[i];

        PRINT_MSG("%s %s length %d", cipherName, ctsMode, len);

        err = test_cipher_cts_mode_enc(wcipher, ctsMode, key, iv, msg, len,
            wEnc, &wLen);
        if (err == 0) {
            err = test_cipher_cts_mode_enc(ocipher, ctsMode, key, iv, msg,
                len, oEnc, &oLen);
        }
        if (err == 0) {
            err = (wLen != oLen) || (memcmp(wEnc, oEnc, (size_t)wLen) != 0);
            if (err) {
                PRINT_ERR_MSG("%s %s length %d: ciphertext differs",
                    cipherName, ctsMode, len);
            }
        }
        /* Each provider must read what the other wrote. */
        if (err == 0) {
            err = test_cipher_cts_mode_dec(ocipher, ctsMode, key, iv, wEnc,
                wLen, dec, &decLen);
        }
        if (err == 0) {
            err = (decLen != len) || (memcmp(dec, msg, (size_t)len) != 0);
            if (err) {
                PRINT_ERR_MSG("%s %s length %d: OpenSSL decrypt mismatch",
                    cipherName, ctsMode, len);
            }
        }
        if (err == 0) {
            err = test_cipher_cts_mode_dec(wcipher, ctsMode, key, iv, oEnc,
                oLen, dec, &decLen);
        }
        if (err == 0) {
            err = (decLen != len) || (memcmp(dec, msg, (size_t)len) != 0);
            if (err) {
                PRINT_ERR_MSG("%s %s length %d: wolfProvider decrypt mismatch",
                    cipherName, ctsMode, len);
            }
        }
    }

    EVP_CIPHER_free(wcipher);
    EVP_CIPHER_free(ocipher);
    return err;
}

/**
 * Test every ciphertext stealing variant against the OpenSSL default
 * provider, including the CS1 default used when no variant is requested.
 */
int test_aes_cts_modes(void *data)
{
    static const char *modes[] = { "CS1", "CS2", "CS3" };
    int err = 0;
    size_t i;

    (void)data;

    for (i = 0; (err == 0) && (i < sizeof(modes) / sizeof(modes[0])); i++) {
        err = test_cipher_cts_mode_helper("AES-128-CBC-CTS", modes[i], 16);
        if (err == 0) {
            err = test_cipher_cts_mode_helper("AES-256-CBC-CTS", modes[i],
                32);
        }
    }

    return err;
}

#endif /* WP_HAVE_AESCTS */

#ifdef WP_HAVE_AESXTS

typedef struct aes_xts_vec {
    const char *name;
    const char *oid;
    int keyLen;
    int len;
    const unsigned char *key;
    const unsigned char *iv;
    const unsigned char *pt;
    const unsigned char *ct;
} aes_xts_vec;

/* CAVS XTSGenAES128,101 and XTSGenAES256,101. */
static const aes_xts_vec aes_xts_vecs[] = {
    {
        "AES-128-XTS", "1.3.111.2.1619.0.1.1", 32, 32,
        (const unsigned char *)
        "\xb7\xb9\x3f\x51\x6a\xef\x29\x5e\xff\x3a\x29\xd8\x37\xcf\x1f\x13"
        "\x53\x47\xe8\xa2\x1d\xae\x61\x6f\xf5\x06\x2b\x2e\x8d\x78\xce\x5e",
        (const unsigned char *)
        "\x87\x3e\xde\xa6\x53\xb6\x43\xbd\x8b\xcf\x51\x40\x31\x97\xed\x14",
        (const unsigned char *)
        "\x23\x6f\x8a\x5b\x58\xdd\x55\xf6\x19\x4e\xd7\x0c\x4a\xc1\xa1\x7f"
        "\x1f\xe6\x0e\xc9\xa6\xc4\x54\xd0\x87\xcc\xb7\x7d\x6b\x63\x8c\x47",
        (const unsigned char *)
        "\x22\xe6\xa3\xc6\x37\x9d\xcf\x75\x99\xb0\x52\xb5\xa7\x49\xc7\xf7"
        "\x8a\xd8\xa1\x1b\x9f\x1a\xa9\x43\x0c\xf3\xae\xf4\x45\x68\x2e\x19"
    },
    {
        "AES-256-XTS", "1.3.111.2.1619.0.1.2", 64, 48,
        (const unsigned char *)
        "\x26\x6c\x33\x6b\x3b\x01\x48\x9f\x32\x67\xf5\x28\x35\xfd\x92\xf6"
        "\x74\x37\x4b\x88\xb4\xe1\xeb\xd2\xd3\x6a\x5f\x45\x75\x81\xd9\xd0"
        "\x42\xc3\xee\xf7\xb0\xb7\xe5\x13\x7b\x08\x64\x96\xb4\xd9\xe6\xac"
        "\x65\x8d\x71\x96\xa2\x3f\x23\xf0\x36\x17\x2f\xdb\x8f\xae\xe5\x27",
        (const unsigned char *)
        "\x06\xb2\x09\xa7\xa2\x2f\x48\x6e\xcb\xfa\xdb\x0f\x31\x37\xba\x42",
        (const unsigned char *)
        "\xca\x7d\x65\xef\x8d\x3d\xfa\xd3\x45\xb6\x1c\xcd\xdc\xa1\xad\x81"
        "\xde\x83\x0b\x9e\x86\xc7\xb4\x26\xd7\x6c\xb7\xdb\x76\x68\x52\xd9"
        "\x81\xc6\xb2\x14\x09\x39\x9d\x78\xf4\x2c\xc0\xb3\x3a\x7b\xbb\x06",
        (const unsigned char *)
        "\xc7\x32\x56\x87\x0c\xc2\xf4\xdd\x57\xac\xc7\x4b\x54\x56\xdb\xd7"
        "\x76\x91\x2a\x12\x8b\xc1\xf7\x7d\x72\xcd\xeb\xbf\x27\x00\x44\xb7"
        "\xa4\x3c\xee\xd2\x90\x25\xe1\xe8\xbe\x21\x1f\xa3\xc3\xed\x00\x2d"
    },
};
#define AES_XTS_VEC_CNT ((int)(sizeof(aes_xts_vecs) / sizeof(*aes_xts_vecs)))

#define AES_XTS_LIB_NAME(libCtx) \
    (((libCtx) == wpLibCtx) ? "wolfProvider" : "OpenSSL")

/* One data unit with a fresh key+IV init, via Update/Final or EVP_Cipher(). */
static int test_aes_xts_crypt(const EVP_CIPHER *cipher, int enc, int oneShot,
    const unsigned char *key, const unsigned char *iv,
    const unsigned char *in, int len, unsigned char *out)
{
    int err;
    EVP_CIPHER_CTX *ctx;
    int outLen = 0;
    int fLen = 0;

    err = (ctx = EVP_CIPHER_CTX_new()) == NULL;
    if (err == 0) {
        err = EVP_CipherInit_ex(ctx, cipher, NULL, key, iv, enc) != 1;
    }
    if ((err == 0) && oneShot) {
        err = EVP_Cipher(ctx, out, in, len) != len;
    }
    else if (err == 0) {
        err = (EVP_CipherUpdate(ctx, out, &outLen, in, len) != 1) ||
              (EVP_CipherFinal_ex(ctx, out + outLen, &fLen) != 1) ||
              (outLen != len) || (fLen != 0);
    }

    EVP_CIPHER_CTX_free(ctx);
    return err;
}

int test_aes_xts(void *data)
{
    int err = 0;
    /* Block-aligned, ciphertext-stealing and sector lengths. */
    static const int lens[] = { 16, 17, 31, 32, 33, 512, 513, 4096 };
    const aes_xts_vec *v;
    EVP_CIPHER *ocipher;
    EVP_CIPHER *wcipher;
    EVP_CIPHER *oidCipher;
    unsigned char key[64];
    unsigned char iv[16];
    unsigned char pt[4096];
    unsigned char oEnc[4096];
    unsigned char wEnc[4096];
    unsigned char dec[4096];
    int i;
    int j;

    (void)data;

    for (i = 0; (err == 0) && (i < AES_XTS_VEC_CNT); i++) {
        v = &aes_xts_vecs[i];
        ocipher = EVP_CIPHER_fetch(osslLibCtx, v->name, "");
        wcipher = EVP_CIPHER_fetch(wpLibCtx, v->name, "");
        oidCipher = EVP_CIPHER_fetch(wpLibCtx, v->oid, "");
        err = (ocipher == NULL) || (wcipher == NULL) || (oidCipher == NULL) ||
              !EVP_CIPHER_is_a(oidCipher, v->name);

        PRINT_MSG("%s known answer, fetched by name and by OID", v->name);
        /* Bit 0: decrypt, bit 1: EVP_Cipher(), bit 2: fetched by OID. */
        for (j = 0; (err == 0) && (j < 8); j++) {
            int enc = (j & 1) == 0;

            err = test_aes_xts_crypt((j & 4) ? oidCipher : wcipher, enc,
                      (j & 2) != 0, v->key, v->iv, enc ? v->pt : v->ct,
                      v->len, dec) ||
                  (memcmp(dec, enc ? v->ct : v->pt, v->len) != 0);
        }

        /* wolfProvider alternates Update and EVP_Cipher() by length. */
        for (j = 0; (err == 0) && (j < (int)(sizeof(lens) / sizeof(*lens)));
                j++) {
            PRINT_MSG("%s vs OpenSSL, %d bytes", v->name, lens[j]);
            err = (RAND_bytes(key, v->keyLen) != 1) ||
                  (RAND_bytes(iv, sizeof(iv)) != 1) ||
                  (RAND_bytes(pt, lens[j]) != 1) ||
                  test_aes_xts_crypt(ocipher, 1, 0, key, iv, pt, lens[j],
                      oEnc) ||
                  test_aes_xts_crypt(wcipher, 1, j & 1, key, iv, pt, lens[j],
                      wEnc) ||
                  (memcmp(oEnc, wEnc, lens[j]) != 0) ||
                  test_aes_xts_crypt(wcipher, 0, j & 1, key, iv, oEnc, lens[j],
                      dec) ||
                  (memcmp(dec, pt, lens[j]) != 0) ||
                  test_aes_xts_crypt(ocipher, 0, 0, key, iv, wEnc, lens[j],
                      dec) ||
                  (memcmp(dec, pt, lens[j]) != 0);
        }

        EVP_CIPHER_free(oidCipher);
        EVP_CIPHER_free(wcipher);
        EVP_CIPHER_free(ocipher);
    }

    return err;
}

#define AES_XTS_REINIT_SZ   (2 + 16)

/* wolfCrypt rejects equal key halves on decrypt; OpenSSL accepts them. */
#if (defined(HAVE_FIPS) && LIBWOLFSSL_VERSION_HEX >= 0x05007000) || \
    (LIBWOLFSSL_VERSION_HEX >= 0x05009002 && \
     !defined(WC_AES_XTS_ALLOW_DUPLICATE_KEYS))
    #define AES_XTS_DEC_DUP_REJECTED
#endif

/* Key ctx for enc, then re-init without a cipher (EVP keeps the ctx). res gets
 * the re-init's and a 16-byte Update's returns and the output. */
static int test_aes_xts_reinit(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *cipher,
    const aes_xts_vec *v, int enc, const unsigned char *key, int reEnc,
    unsigned char *res)
{
    int err;
    int outLen;

    memset(res, 0, AES_XTS_REINIT_SZ);
    err = EVP_CipherInit_ex(ctx, cipher, NULL, v->key, v->iv, enc) != 1;
    if (err == 0) {
        res[0] = (unsigned char)EVP_CipherInit_ex(ctx, NULL, NULL, key, v->iv,
            reEnc);
        res[1] = (unsigned char)EVP_CipherUpdate(ctx, res + 2, &outLen, v->pt,
            16);
    }

    return err;
}

/* res: re-init and IVLEN results, checked against OpenSSL's by the caller. */
static int test_aes_xts_limits_ex(OSSL_LIB_CTX *libCtx, const aes_xts_vec *v,
    const unsigned char *in, unsigned char *out,
    unsigned char res[][AES_XTS_REINIT_SZ])
{
    static const struct {
        int len;
        int ok;
    } lens[] = {
        { 0, 0 }, { 15, 0 }, { 16, 1 }, { 1 << 24, 1 }, { (1 << 24) + 16, 0 }
    };
    int err;
    EVP_CIPHER *cipher;
    EVP_CIPHER_CTX *ctx = NULL;
    unsigned char dupKey[64];
    unsigned char key2[64];
    OSSL_PARAM params[2];
    size_t ivLen = 8;
    int outLen;
    int enc;
    int i;
    int j;

    PRINT_MSG("%s limits, %s", v->name, AES_XTS_LIB_NAME(libCtx));
    err = (cipher = EVP_CIPHER_fetch(libCtx, v->name, "")) == NULL;
    /* Bit 0: encrypt, bit 1: EVP_Cipher(). */
    for (i = 0; (err == 0) && (i < (int)(sizeof(lens) / sizeof(*lens))); i++) {
        for (j = 0; (err == 0) && (j < 4); j++) {
            err = test_aes_xts_crypt(cipher, j & 1, j >> 1, v->key, v->iv, in,
                      lens[i].len, out) != !lens[i].ok;
        }
    }

    /* Equal key halves: encrypt init fails, leaving a fresh ctx keyless. */
    if (err == 0) {
        memcpy(dupKey, v->key, v->keyLen / 2);
        memcpy(dupKey + v->keyLen / 2, v->key, v->keyLen / 2);
        err = ((ctx = EVP_CIPHER_CTX_new()) == NULL) ||
              (EVP_EncryptInit_ex(ctx, cipher, NULL, dupKey, v->iv) != 0) ||
              (EVP_EncryptUpdate(ctx, out, &outLen, in, 16) != 0);
    }
    /* Refused re-key of a keyed ctx. */
    if (err == 0) {
        err = test_aes_xts_reinit(ctx, cipher, v, 1, dupKey, 1, res[0]) ||
              (res[0][0] != 0);
    }
    /* Equal halves on decrypt re-key (row 6). */
    if (err == 0) {
        err = test_aes_xts_reinit(ctx, cipher, v, 0, dupKey, 0, res[6]);
    }
#ifdef AES_XTS_DEC_DUP_REJECTED
    if ((err == 0) && (libCtx == wpLibCtx)) {
        err = EVP_DecryptInit_ex(ctx, cipher, NULL, dupKey, v->iv) != 0;
    }
#endif
    /* Re-key a live ctx with a valid key, same and other direction. */
    if (err == 0) {
        memcpy(key2, v->key, v->keyLen);
        key2[0] ^= 1;
        err = test_aes_xts_reinit(ctx, cipher, v, 1, key2, 1, res[4]) ||
              test_aes_xts_reinit(ctx, cipher, v, 1, key2, 0, res[5]);
    }
    /* Key-less init in the other direction. */
    for (enc = 0; (err == 0) && (enc <= 1); enc++) {
        err = test_aes_xts_reinit(ctx, cipher, v, enc, NULL, !enc,
                  res[1 + enc]);
    }
    if (err == 0) {
        dupKey[v->keyLen - 1] ^= 1;
        err = (EVP_EncryptInit_ex(ctx, cipher, NULL, dupKey, v->iv) != 1) ||
              (EVP_EncryptUpdate(ctx, out, &outLen, in, 16) != 1);
    }

    /* Wrong key length. A wrong IVLEN param only reaches init on newer
     * OpenSSL (3.0 drops it), so its result is compared with OpenSSL's. */
    if (err == 0) {
        params[0] = OSSL_PARAM_construct_size_t(OSSL_CIPHER_PARAM_IVLEN,
            &ivLen);
        params[1] = OSSL_PARAM_construct_end();
        memset(res[3], 0, AES_XTS_REINIT_SZ);
        err = EVP_CIPHER_CTX_set_key_length(ctx, v->keyLen / 2) != 0;
        res[3][0] = (unsigned char)EVP_EncryptInit_ex2(ctx, cipher, v->key,
            v->iv, params);
    }

    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
    return err;
}

int test_aes_xts_limits(void *data)
{
    int err;
    unsigned char *in;
    unsigned char *out;
    unsigned char oRes[7][AES_XTS_REINIT_SZ];
    unsigned char wRes[7][AES_XTS_REINIT_SZ];
    int i;

    (void)data;

    in = (unsigned char *)OPENSSL_zalloc((1 << 24) + 16);
    out = (unsigned char *)OPENSSL_malloc((1 << 24) + 16);
    err = (in == NULL) || (out == NULL);
    for (i = 0; (err == 0) && (i < AES_XTS_VEC_CNT); i++) {
        err = test_aes_xts_limits_ex(osslLibCtx, &aes_xts_vecs[i], in, out,
                  oRes) ||
              test_aes_xts_limits_ex(wpLibCtx, &aes_xts_vecs[i], in, out,
                  wRes);
        if ((err == 0) &&
                (memcmp(oRes, wRes, 6 * AES_XTS_REINIT_SZ) != 0)) {
            PRINT_ERR_MSG("%s differs from OpenSSL",
                aes_xts_vecs[i].name);
            err = 1;
        }
        /* Row 6: rejected leaving no key, or accepted exactly as OpenSSL. */
        if (err == 0) {
            int rejected = (wRes[6][0] == 0) && (wRes[6][1] == 0);
#ifdef AES_XTS_DEC_DUP_REJECTED
            err = !rejected;
#else
            err = !rejected &&
                  (memcmp(oRes[6], wRes[6], AES_XTS_REINIT_SZ) != 0);
#endif
            if (err) {
                PRINT_ERR_MSG("%s equal-halves decrypt unexpected",
                    aes_xts_vecs[i].name);
            }
        }
    }

    OPENSSL_free(out);
    OPENSSL_free(in);
    return err;
}

static int test_aes_xts_ctx_ex(OSSL_LIB_CTX *libCtx, const aes_xts_vec *v)
{
#ifdef WC_AESFREE_IS_MANDATORY
    /* wolfProvider won't copy an Aes that owns fds/handles/heap. */
    int canCopy = (libCtx != wpLibCtx);
#else
    int canCopy = 1;
#endif
    int err;
    EVP_CIPHER *cipher;
    EVP_CIPHER_CTX *ctx = NULL;
    EVP_CIPHER_CTX *copy = NULL;
    unsigned char iv[16];
    unsigned char buf[512];
    unsigned char ref[512];
    int outLen;
    int fLen;
    int enc;
    int i;

    PRINT_MSG("%s ctx, %s", v->name, AES_XTS_LIB_NAME(libCtx));
    err = ((cipher = EVP_CIPHER_fetch(libCtx, v->name, "")) == NULL) ||
          ((ctx = EVP_CIPHER_CTX_new()) == NULL) ||
          ((copy = EVP_CIPHER_CTX_new()) == NULL);

    /* Update needs both key and IV; passing the cipher resets the ctx. */
    if (err == 0) {
        err = (EVP_EncryptInit_ex(ctx, cipher, NULL, v->key, NULL) != 1) ||
              (EVP_EncryptUpdate(ctx, buf, &outLen, v->pt, 16) != 0) ||
              (EVP_EncryptInit_ex(ctx, cipher, NULL, NULL, v->iv) != 1) ||
              (EVP_EncryptUpdate(ctx, buf, &outLen, v->pt, 16) != 0);
    }

    /* cryptsetup: key once, then per data unit an IV-only init, an in-place
     * update and an empty final, each matching a fresh key+IV init. */
    for (enc = 0; (err == 0) && (enc <= 1); enc++) {
        err = (EVP_CipherInit_ex(ctx, cipher, NULL, v->key, NULL, enc) != 1) ||
              (EVP_CIPHER_CTX_set_padding(ctx, 0) != 1);
        memcpy(iv, v->iv, sizeof(iv));
        for (i = 0; (err == 0) && (i < 4); i++) {
            iv[0] = (unsigned char)i;
            memset(buf, 0x40 + i, sizeof(buf));
            err = test_aes_xts_crypt(cipher, enc, 0, v->key, iv, buf,
                      sizeof(buf), ref) ||
                  (EVP_CipherInit_ex(ctx, NULL, NULL, NULL, iv, enc) != 1) ||
                  (EVP_CipherUpdate(ctx, buf, &outLen, buf,
                      sizeof(buf)) != 1) ||
                  (outLen != (int)sizeof(buf));
            if ((err == 0) && (libCtx == wpLibCtx)) {
                int extraLen;

                /* A second data call must fail until the next IV-only init. */
                err = (EVP_CipherUpdate(ctx, buf, &extraLen, buf,
                           sizeof(buf)) != 0) ||
                      (EVP_Cipher(ctx, buf, buf, sizeof(buf)) != -1);
            }
            if (err == 0) {
                err = (EVP_CipherFinal_ex(ctx, buf + outLen, &fLen) != 1) ||
                      (fLen != 0) || (memcmp(buf, ref, sizeof(buf)) != 0);
            }
        }
    }

    /* A copy outlives its source. */
    if (err == 0) {
        err = (EVP_EncryptInit_ex(ctx, cipher, NULL, v->key, v->iv) != 1) ||
              (EVP_CIPHER_CTX_copy(copy, ctx) != canCopy);
        EVP_CIPHER_CTX_free(ctx);
        ctx = NULL;
    }
    if ((err == 0) && canCopy) {
        err = (EVP_EncryptUpdate(copy, buf, &outLen, v->pt, v->len) != 1) ||
              (memcmp(buf, v->ct, v->len) != 0);
    }

    EVP_CIPHER_CTX_free(copy);
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
    return err;
}

int test_aes_xts_ctx(void *data)
{
    int err = 0;
    int i;

    (void)data;

    for (i = 0; (err == 0) && (i < AES_XTS_VEC_CNT); i++) {
        err = test_aes_xts_ctx_ex(osslLibCtx, &aes_xts_vecs[i]) ||
              test_aes_xts_ctx_ex(wpLibCtx, &aes_xts_vecs[i]);
    }

    return err;
}

/* PADDING, NUM, key and IV length of a ctx; IV and UPDATED_IV must be iv. */
static int test_aes_xts_ctx_vals(EVP_CIPHER_CTX *ctx, const unsigned char *iv,
    unsigned long *vals)
{
    int err;
    unsigned int pad = 0;
    unsigned char got[2][16];
    OSSL_PARAM params[2];

    params[0] = OSSL_PARAM_construct_uint(OSSL_CIPHER_PARAM_PADDING, &pad);
    params[1] = OSSL_PARAM_construct_end();
    err = (EVP_CIPHER_CTX_get_params(ctx, params) != 1) ||
          (EVP_CIPHER_CTX_get_original_iv(ctx, got[0], sizeof(got[0])) != 1) ||
          (EVP_CIPHER_CTX_get_updated_iv(ctx, got[1], sizeof(got[1])) != 1) ||
          (memcmp(got[0], iv, sizeof(got[0])) != 0) ||
          (memcmp(got[1], iv, sizeof(got[1])) != 0);
    vals[0] = pad;
    vals[1] = EVP_CIPHER_CTX_get_num(ctx);
    vals[2] = EVP_CIPHER_CTX_get_key_length(ctx);
    vals[3] = EVP_CIPHER_CTX_get_iv_length(ctx);

    return err;
}

static int test_aes_xts_params_ex(OSSL_LIB_CTX *libCtx, const aes_xts_vec *v,
    unsigned long *vals)
{
    int err;
    EVP_CIPHER *cipher;
    EVP_CIPHER_CTX *ctx = NULL;
    unsigned char buf[64];
    int outLen;

    err = ((cipher = EVP_CIPHER_fetch(libCtx, v->name, "")) == NULL) ||
          ((ctx = EVP_CIPHER_CTX_new()) == NULL) ||
          (EVP_EncryptInit_ex(ctx, cipher, NULL, v->key, v->iv) != 1);
    if (err == 0) {
        vals[0] = EVP_CIPHER_get_mode(cipher);
        vals[1] = EVP_CIPHER_get_key_length(cipher);
        vals[2] = EVP_CIPHER_get_iv_length(cipher);
        vals[3] = EVP_CIPHER_get_block_size(cipher);
        vals[4] = EVP_CIPHER_get_flags(cipher);
        err = test_aes_xts_ctx_vals(ctx, v->iv, vals + 5);
    }
    /* NUM and PADDING are reported, not stored; the tweak never advances. */
    if (err == 0) {
        err = (EVP_CIPHER_CTX_set_padding(ctx, 0) != 1) ||
              (EVP_CIPHER_CTX_set_num(ctx, 5) != 1) ||
              (EVP_EncryptUpdate(ctx, buf, &outLen, v->pt, v->len) != 1) ||
              test_aes_xts_ctx_vals(ctx, v->iv, vals + 9);
    }

    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
    return err;
}

int test_aes_xts_params(void *data)
{
    int err = 0;
    unsigned long oVals[13];
    unsigned long wVals[13];
    int i;
    int j;

    (void)data;

    for (i = 0; (err == 0) && (i < AES_XTS_VEC_CNT); i++) {
        PRINT_MSG("%s params, wolfProvider vs OpenSSL", aes_xts_vecs[i].name);
        err = test_aes_xts_params_ex(osslLibCtx, &aes_xts_vecs[i], oVals) ||
              test_aes_xts_params_ex(wpLibCtx, &aes_xts_vecs[i], wVals);
        for (j = 0; (err == 0) && (j < (int)(sizeof(oVals) / sizeof(*oVals)));
                j++) {
            if (oVals[j] != wVals[j]) {
                PRINT_ERR_MSG("%s value %d: OpenSSL %lu, wolfProvider %lu",
                    aes_xts_vecs[i].name, j, oVals[j], wVals[j]);
                err = 1;
            }
        }
    }

    return err;
}

#endif /* WP_HAVE_AESXTS */

#ifdef WP_HAVE_AESCBC

int test_aes256_cbc_multiple(void *data)
{
    /* Test vector from libmemcached/libhashkit */
    static const unsigned char key_data[] = {
        0x5f, 0x5f, 0x5f, 0x5f, 0x43, 0x5f, 0x41, 0x5f,
        0x54, 0x5f, 0x43, 0x5f, 0x48, 0x5f, 0x5f, 0x5f,
        0x5f, 0x54, 0x5f, 0x45, 0x5f, 0x53, 0x5f, 0x54,
        0x5f, 0x5f, 0x5f, 0x5f, 0x30, 0x00, 0x00, 0x00
    };

    static const unsigned char plain_text[] = {
        0x72, 0x65, 0x70, 0x6c, 0x61, 0x63, 0x65, 0x64,
        0x20, 0x76, 0x61, 0x6c, 0x75, 0x65, 0x2c, 0x20,
        0x74, 0x68, 0x69, 0x63, 0x68, 0x20, 0x69, 0x73,
        0x20, 0x6c, 0x6f, 0x6e, 0x67, 0x65, 0x72, 0x20,
        0x74, 0x68, 0x61, 0x6e, 0x20, 0x41, 0x45, 0x53,
        0x5f, 0x42, 0x4c, 0x4f, 0x43, 0x4b, 0x5f, 0x53,
        0x49, 0x5a, 0x45
    };
    static const int plain_text_len = sizeof(plain_text);

    static const unsigned char aes_iv[] = {
        0x44, 0x63, 0xff, 0xd3, 0x79, 0xcf, 0x04, 0x74,
        0x9e, 0x75, 0xa2, 0x71, 0xa4, 0x2c, 0xc7, 0x0a
    };

    static const unsigned char ciphertext_exp[] = {
        0x75, 0xdd, 0x24, 0xf5, 0xc1, 0x5c, 0x34, 0x65,
        0xaf, 0xd3, 0xa9, 0x82, 0x74, 0xe2, 0xf3, 0xa1,
        0x35, 0x95, 0x5a, 0x89, 0x6f, 0x59, 0xb9, 0xa2,
        0x84, 0xec, 0xa8, 0x54, 0x9f, 0xcc, 0x6d, 0xe3,
        0x99, 0xfc, 0xf0, 0xa3, 0xc4, 0x03, 0xc3, 0x56,
        0xec, 0x6d, 0x1c, 0xcd, 0xe1, 0xc2, 0x17, 0xa0,
        0x51, 0x0b, 0x00, 0x87, 0xde, 0x43, 0x8a, 0xf6,
        0x1b, 0x03, 0x2c, 0x7f, 0x68, 0x67, 0x11, 0x72
    };

    (void)data;
    int err = 0;

    EVP_CIPHER_CTX *ctx_enc = NULL;
    EVP_CIPHER_CTX *ctx_dec = NULL;

    if (err == 0) {
        ctx_enc = EVP_CIPHER_CTX_new();
        ctx_dec = EVP_CIPHER_CTX_new();
        if (ctx_dec == NULL || ctx_enc == NULL) {
            PRINT_MSG("EVP_CIPHER_CTX_new failed");
            err = 1;
        }
        else {
            PRINT_MSG("CTXs created");
        }
    }

    if (err == 0) {
        if (EVP_EncryptInit_ex(ctx_enc, EVP_aes_256_cbc(), NULL, key_data, aes_iv) != 1
            || EVP_DecryptInit_ex(ctx_dec, EVP_aes_256_cbc(), NULL, key_data, aes_iv) != 1) {
            PRINT_MSG("EVP_EncryptInit_ex or EVP_DecryptInit_ex failed");
            err = 1;
        }
        else {
            PRINT_MSG("EVP_EncryptInit_ex and EVP_DecryptInit_ex succeeded");
        }
    }

    /* Test that we can encrypt and decrypt multiple times without creating 
     * a new context. We should get the same result each time: same ciphertext
     * when encrypting and same plaintext when decrypting. */
    for (int i = 0; i < 8; i++) {
        int cipher_text_len = plain_text_len + EVP_CIPHER_CTX_block_size(ctx_enc);
        int decrypted_text_len = 0;
        int final_len = 0;
        unsigned char* cipher_text = malloc(cipher_text_len);
        unsigned char* decrypted_text = malloc(plain_text_len);

        PRINT_MSG("Test iteration: %d", i);

        if (cipher_text == NULL || decrypted_text == NULL) {
            PRINT_MSG("Memory allocation failed");
            err = 1;
        }

        if (err == 0) {
            if (EVP_EncryptInit_ex(ctx_enc, NULL, NULL, NULL, NULL) != 1
                || EVP_EncryptUpdate(ctx_enc, cipher_text, &cipher_text_len, plain_text, plain_text_len) != 1
                || EVP_EncryptFinal_ex(ctx_enc, cipher_text + cipher_text_len, &final_len) != 1) {
                PRINT_MSG("Encrypt failed");
                err = 1;
            }
            else {
                cipher_text_len += final_len;
                PRINT_BUFFER("Plain text    ", plain_text, plain_text_len);
                PRINT_BUFFER("Cipher text   ", cipher_text, cipher_text_len);
            }
        }

        if (err == 0) {
            if (cipher_text_len != sizeof(ciphertext_exp)) {
                PRINT_MSG("Cipher text length does not match expected value");
                err = 1;
            }
        }

        if (err == 0) {
            if (memcmp(cipher_text, ciphertext_exp, sizeof(ciphertext_exp)) != 0) {
                PRINT_MSG("Cipher text does not match expected value");
                err = 1;
            } else {
                PRINT_MSG("Cipher text matches expected value");
            }
        }

        if (err == 0) {
            if (EVP_DecryptInit_ex(ctx_dec, NULL, NULL, NULL, NULL) != 1
                || EVP_DecryptUpdate(ctx_dec, decrypted_text, &decrypted_text_len, cipher_text, cipher_text_len) != 1
                || EVP_DecryptFinal_ex(ctx_dec, decrypted_text + decrypted_text_len, &final_len) != 1) {
                PRINT_MSG("Decrypt failed");
                err = 1;
            }
            else {
                decrypted_text_len += final_len;
                PRINT_BUFFER("Decrypted text", decrypted_text, decrypted_text_len);
            }
        }

        if (err == 0) {
            if (plain_text_len != decrypted_text_len) {
                PRINT_MSG("Decrypted text length does not match original");
                err = 1;
            }
        }

        if (err == 0) {
            int res = memcmp(plain_text, decrypted_text, plain_text_len);
            if (res != 0) {
                PRINT_MSG("Decrypted text does not match original");
                err = 1;
            } else {
                PRINT_MSG("Cipher test passed successfully");
            }
        }

        free(cipher_text);
        free(decrypted_text);
    }

    EVP_CIPHER_CTX_free(ctx_enc);
    EVP_CIPHER_CTX_free(ctx_dec);

    return err;
}

/*
 * Negative PKCS#7 padding test for AES-256-CBC.
 * Encrypt block-aligned plaintext (produces a full padding block), corrupt a
 * ciphertext byte so the padding block is garbled, verify DecryptFinal rejects.
 */
int test_aes256_cbc_bad_pad(void *data)
{
    int err = 0;
    EVP_CIPHER *cipher = NULL;
    EVP_CIPHER_CTX *ctx = NULL;
    unsigned char key[32];
    unsigned char iv[16];
    unsigned char pt[16]; /* block-aligned: PKCS#7 adds full 16-byte pad block */
    unsigned char ct[48];
    unsigned char dec[48];
    int outLen = 0, fLen = 0;

    (void)data;

    PRINT_MSG("AES-256-CBC negative PKCS#7 padding");

    memset(key, 0xAA, sizeof(key));
    memset(iv, 0xBB, sizeof(iv));
    memset(pt, 0x42, sizeof(pt));

    cipher = EVP_CIPHER_fetch(wpLibCtx, "AES-256-CBC", "");
    if (cipher == NULL) {
        err = 1;
    }

    /* Encrypt with padding. */
    if (err == 0) {
        ctx = EVP_CIPHER_CTX_new();
        if (ctx == NULL)
            err = 1;
    }
    if (err == 0) {
        err = EVP_EncryptInit_ex(ctx, cipher, NULL, key, iv) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptUpdate(ctx, ct, &outLen, pt, (int)sizeof(pt)) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptFinal_ex(ctx, ct + outLen, &fLen) != 1;
        outLen += fLen;
    }
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;

    /* Corrupt first ciphertext block -- CBC garbles the padding block. */
    if (err == 0) {
        ct[0] ^= 0x01;
    }

    /* Decrypt -- DecryptFinal should fail due to garbled padding. */
    if (err == 0) {
        ctx = EVP_CIPHER_CTX_new();
        if (ctx == NULL)
            err = 1;
    }
    if (err == 0) {
        err = EVP_DecryptInit_ex(ctx, cipher, NULL, key, iv) != 1;
    }
    if (err == 0) {
        fLen = 0;
        err = EVP_DecryptUpdate(ctx, dec, &fLen, ct, outLen) != 1;
    }
    if (err == 0) {
        int ret = EVP_DecryptFinal_ex(ctx, dec + fLen, &fLen);
        if (ret == 1) {
            PRINT_ERR_MSG("AES-256-CBC bad-pad: DecryptFinal should have "
                          "failed");
            err = 1;
        }
    }

    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
    return err;
}

/******************************************************************************/

#endif /* WP_HAVE_AESCBC */

#if defined(WP_HAVE_AESCBC) || defined(WP_HAVE_AESCTR) || \
    defined(WP_HAVE_AESCFB) || defined(WP_HAVE_DES3CBC)
/**
 * Test cipher encrypt/decrypt roundtrip with a large buffer processed in
 * multiple update calls. Validates the chunked loop path used by
 * wp_aes_block_doit, wp_aes_stream_doit, and wp_des3_block_doit
 * (F-1641, F-1642, F-1643).
 */
static int test_cipher_large_update_helper(OSSL_LIB_CTX *libCtx,
    const char *cipherName, int keyLen, int ivLen)
{
    int err;
    EVP_CIPHER_CTX *ctx = NULL;
    EVP_CIPHER *cipher = NULL;
    unsigned char key[32];
    unsigned char iv[16];
    unsigned char plain[8192];
    unsigned char enc[8192 + 16];
    unsigned char dec[8192 + 16];
    int outLen;
    int fLen;
    int totalEnc = 0;
    int totalDec = 0;
    size_t i;

    RAND_bytes(key, keyLen);
    if (ivLen > 0) {
        RAND_bytes(iv, ivLen);
    }
    RAND_bytes(plain, sizeof(plain));

    err = (cipher = EVP_CIPHER_fetch(libCtx, cipherName, "")) == NULL;

    /* Encrypt in 1024-byte chunks */
    if (err == 0) {
        err = (ctx = EVP_CIPHER_CTX_new()) == NULL;
    }
    if (err == 0) {
        err = EVP_EncryptInit(ctx, cipher, key, iv) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_set_padding(ctx, 0) != 1;
    }
    for (i = 0; err == 0 && i < sizeof(plain); i += 1024) {
        err = EVP_EncryptUpdate(ctx, enc + totalEnc, &outLen,
            plain + i, 1024) != 1;
        if (err == 0) {
            totalEnc += outLen;
        }
    }
    if (err == 0) {
        err = EVP_EncryptFinal_ex(ctx, enc + totalEnc, &fLen) != 1;
        totalEnc += fLen;
    }
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;

    /* Decrypt in 1024-byte chunks */
    if (err == 0) {
        err = (ctx = EVP_CIPHER_CTX_new()) == NULL;
    }
    if (err == 0) {
        err = EVP_DecryptInit(ctx, cipher, key, iv) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_set_padding(ctx, 0) != 1;
    }
    for (i = 0; err == 0 && (int)i < totalEnc; i += 1024) {
        int chunk = (totalEnc - (int)i < 1024) ? totalEnc - (int)i : 1024;
        err = EVP_DecryptUpdate(ctx, dec + totalDec, &outLen,
            enc + i, chunk) != 1;
        if (err == 0) {
            totalDec += outLen;
        }
    }
    if (err == 0) {
        err = EVP_DecryptFinal_ex(ctx, dec + totalDec, &fLen) != 1;
        totalDec += fLen;
    }
    if (err == 0) {
        if (totalDec != (int)sizeof(plain) ||
            memcmp(dec, plain, sizeof(plain)) != 0) {
            PRINT_ERR_MSG("AES-CBC large update decrypt mismatch");
            err = 1;
        }
    }

    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
    return err;
}
#endif /* any large-update-testable cipher */

#ifdef WP_HAVE_AESCBC
int test_aes_cbc_large_update(void *data)
{
    int err;

    (void)data;

    PRINT_MSG("AES-CBC large update with OpenSSL");
    err = test_cipher_large_update_helper(osslLibCtx, "AES-256-CBC", 32, 16);
    if (err == 0) {
        PRINT_MSG("AES-CBC large update with wolfProvider");
        err = test_cipher_large_update_helper(wpLibCtx, "AES-256-CBC", 32, 16);
    }
    return err;
}
#endif /* WP_HAVE_AESCBC */

#ifdef WP_HAVE_AESCTR
int test_aes_ctr_large_update(void *data)
{
    int err;

    (void)data;

    PRINT_MSG("AES-CTR large update with OpenSSL");
    err = test_cipher_large_update_helper(osslLibCtx, "AES-256-CTR", 32, 16);
    if (err == 0) {
        PRINT_MSG("AES-CTR large update with wolfProvider");
        err = test_cipher_large_update_helper(wpLibCtx, "AES-256-CTR", 32, 16);
    }
    return err;
}
#endif /* WP_HAVE_AESCTR */

#ifdef WP_HAVE_AESCFB
int test_aes_cfb_large_update(void *data)
{
    int err;

    (void)data;

    PRINT_MSG("AES-CFB large update with OpenSSL");
    err = test_cipher_large_update_helper(osslLibCtx, "AES-256-CFB", 32, 16);
    if (err == 0) {
        PRINT_MSG("AES-CFB large update with wolfProvider");
        err = test_cipher_large_update_helper(wpLibCtx, "AES-256-CFB", 32, 16);
    }
    return err;
}
#endif /* WP_HAVE_AESCFB */

#ifdef WP_HAVE_DES3CBC
int test_des3_cbc_large_update(void *data)
{
    int err;

    (void)data;

    PRINT_MSG("DES3-CBC large update with OpenSSL");
    err = test_cipher_large_update_helper(osslLibCtx, "DES-EDE3-CBC", 24, 8);
    if (err == 0) {
        PRINT_MSG("DES3-CBC large update with wolfProvider");
        err = test_cipher_large_update_helper(wpLibCtx, "DES-EDE3-CBC", 24, 8);
    }
    return err;
}
#endif /* WP_HAVE_DES3CBC */
