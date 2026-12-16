/* test_aestag.c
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
#include <wolfprovider/wp_wolfprov.h>

#ifndef EVP_CCM_TLS_FIXED_IV_LEN
#define EVP_CCM_TLS_FIXED_IV_LEN        EVP_GCM_TLS_FIXED_IV_LEN
#endif
#ifndef EVP_CCM_TLS_TAG_LEN
#define EVP_CCM_TLS_TAG_LEN             EVP_GCM_TLS_TAG_LEN
#endif

#if defined(WP_HAVE_AESGCM) || defined(WP_HAVE_AESCCM)

static int test_aes_tag_enc(const EVP_CIPHER *cipher,
                            unsigned char *key, unsigned char *iv, int ivLen,
                            unsigned char *aad, unsigned char *msg, int len,
                            unsigned char *enc, unsigned char *tag, int ccm,
                            int ccmL)
{
    int err;
    EVP_CIPHER_CTX *ctx;
    int encLen;
    unsigned int tagLen = 16;

    err = (ctx = EVP_CIPHER_CTX_new()) == NULL;
    if (err == 0) {
        err = EVP_EncryptInit(ctx, cipher, NULL, NULL) != 1;
    }
    if (err == 0 && ccm && ccmL != 0) {
        /* Applications can set CCM length field (L), default is 8 if unset. */
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_CCM_SET_L, ccmL, NULL) != 1;
    }
    if (err == 0) {
        if (ccm && ccmL != 0) {
            /* adjust IV based on L, should be 15-L */
            ivLen = 15-ccmL;
        }
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, ivLen,
                                  NULL) != 1;
    }
    if (err == 0 && ccm) {
        /* Only CCM needs tag length set before encryption. */
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, tagLen,
                                  NULL) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptInit(ctx, NULL, key, iv) != 1;
    }
    if ((err == 0) && ccm) {
        /* OpenSSL's CCM needs the length of plaintext set. */
        err = EVP_EncryptUpdate(ctx, NULL, &encLen, NULL, len) != 1;
        if (encLen != len) {
            /* Should return length */
            err = 1;
        }
    }
    if ((err == 0) && ccm) {
        /* No AAD streaming available in OpenSSL CCM mode. */
        err = EVP_EncryptUpdate(ctx, NULL, &encLen, aad,
                                (int)strlen((char *)aad)) != 1;
        if (encLen != (int)strlen((char *)aad)) {
            /* Should return length of AAD data added */
            err = 1;
        }
    }
    if ((err == 0) && !ccm) {
        /* AAD streaming available in OpenSSL GCM mode - part 1. */
        err = EVP_EncryptUpdate(ctx, NULL, &encLen, aad, 1) != 1;
        if (err == 0 && (encLen != 1)) {
            PRINT_MSG("EVP_EncryptUpdate did not return correct size of AAD");
            err = 1;
        }
    }
    if ((err == 0) && !ccm) {
        /* AAD streaming available in OpenSSL GCM mode - part 2. */
        err = EVP_EncryptUpdate(ctx, NULL, &encLen, aad + 1,
                                (int)strlen((char *)aad) - 1) != 1;
        if (err == 0 && (encLen != (int)strlen((char *)aad) - 1)) {
            PRINT_MSG("EVP_EncryptUpdate did not return correct size of AAD");
            err = 1;
        }
    }
    if (err == 0 && len > 0) {
        /* Update with msg, if len > 0 (not GMAC) */
        err = EVP_EncryptUpdate(ctx, enc, &encLen, msg, len) != 1;
        if (encLen != len) {
            err = 1;
        }
    }
    if (err == 0) {
        err = EVP_EncryptFinal_ex(ctx, enc + encLen, &encLen) != 1;
        if (encLen != 0) {
            /* should be no more data left */
            err = 1;
        }
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, tagLen, tag) != 1;
    }

    if (err == 0) {
        PRINT_BUFFER("Encrypted", enc, len);
        PRINT_BUFFER("Tag", tag, 16);
    }

    EVP_CIPHER_CTX_free(ctx);

    return err;
}

static int test_aes_tag_dec(const EVP_CIPHER *cipher,
                            unsigned char *key, unsigned char *iv, int ivLen,
                            unsigned char *aad, unsigned char *msg, int len,
                            unsigned char *enc, unsigned char *tag,
                            unsigned char *dec, int ccm, int ccmL)
{
    int err;
    EVP_CIPHER_CTX *ctx;
    int decLen;
    unsigned int tagLen = 16;

    err = (ctx = EVP_CIPHER_CTX_new()) == NULL;
    if (err == 0) {
        err = EVP_DecryptInit(ctx, cipher, NULL, NULL) != 1;
    }
    if (err == 0 && ccm && ccmL != 0) {
        /* Applications can set CCM length field (L), default is 8 if unset. */
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_CCM_SET_L, ccmL, NULL) != 1;
    }
    if (err == 0) {
        if (ccm && ccmL != 0) {
            /* adjust IV based on L, should be 15-L */
            ivLen = 15-ccmL;
        }
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, ivLen,
                                  NULL) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, tagLen,
                                  (void *)tag) != 1;
    }
    if (err == 0) {
        err = EVP_DecryptInit(ctx, NULL, key, iv) != 1;
    }
    if ((err == 0) && ccm) {
        /* OpenSSL's CCM needs the length of plaintext set. */
        err = EVP_DecryptUpdate(ctx, NULL, &decLen, NULL, len) != 1;
    }
    if (err == 0) {
        err = EVP_DecryptUpdate(ctx, NULL, &decLen, aad,
                                (int)strlen((char *)aad)) != 1;
        if (err == 0 && (decLen != (int)strlen((char *)aad))) {
            PRINT_MSG("EVP_DecryptUpdate did not return correct size of AAD");
            err = 1;
        }
    }
    if (err == 0 && len > 0) {
        /* Not used in GMAC test (len == 0) */
        err = EVP_DecryptUpdate(ctx, dec, &decLen, enc, len) != 1;
    } else {
        /* Reset decLen, represented AAD length above */
        decLen = 0;
    }
    if (err == 0) {
        err = EVP_DecryptFinal_ex(ctx, dec + decLen, &decLen) != 1;
    }

    if (err == 0 && dec != NULL && msg != NULL) {
        PRINT_BUFFER("Decrypted", dec, len);

        if (memcmp(dec, msg, len) != 0) {
            err = 1;
        }
    }

    EVP_CIPHER_CTX_free(ctx);

    return err;
}

static int test_aes_tag_dec_multi(const EVP_CIPHER *cipher,
                            unsigned char *key, unsigned char *iv, int ivLen,
                            unsigned char *aad, unsigned char *msg, int len,
                            unsigned char *enc, unsigned char *tag,
                            unsigned char *dec)
{
    int err;
    EVP_CIPHER_CTX *ctx;
    int decLen;
    unsigned int tagLen = 16;

    err = (ctx = EVP_CIPHER_CTX_new()) == NULL;
    if (err == 0) {
        err = EVP_DecryptInit(ctx, cipher, NULL, NULL) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, ivLen,
                                  NULL) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, tagLen,
                                  (void *)tag) != 1;
    }
    if (err == 0) {
        err = EVP_DecryptInit(ctx, NULL, key, iv) != 1;
    }
    if (err == 0) {
        err = EVP_DecryptUpdate(ctx, NULL, &decLen, aad,
                                (int)strlen((char *)aad)) != 1;
        if (err == 0 && (decLen != (int)strlen((char *)aad))) {
            PRINT_MSG("EVP_DecryptUpdate did not return correct size of AAD");
            err = 1;
        }
    }
    if (err == 0) {
        err = EVP_DecryptUpdate(ctx, dec, &decLen, enc, 1) != 1;
    }
    if (err == 0) {
        err = EVP_DecryptUpdate(ctx, dec + 1, &decLen, enc + 1, len - 1) != 1;
    }
    if (err == 0) {
        err = EVP_DecryptFinal_ex(ctx, dec + 1 + decLen, &decLen) != 1;
    }

    if (err == 0 && dec != NULL && msg != NULL) {
        PRINT_BUFFER("Decrypted", dec, len);

        if (memcmp(dec, msg, len) != 0) {
            err = 1;
        }
    }

    EVP_CIPHER_CTX_free(ctx);

    return err;
}

static int test_aes_tag(void *data, const char *cipher,
                        int keyLen, int ivLen, int ccm, int ccmL)
{
    int err = 0;
    unsigned char msg[] = "Test pattern";
    unsigned char key[32];
    unsigned char iv[AES_BLOCK_SIZE];
    unsigned char aad[] = "AAD";
    unsigned char enc[sizeof(msg)];
    unsigned char tag[AES_BLOCK_SIZE];
    unsigned char dec[sizeof(msg)];
    EVP_CIPHER* ocipher;
    EVP_CIPHER* wcipher;

    (void)data;

    ocipher = EVP_CIPHER_fetch(osslLibCtx, cipher, "");
    wcipher = EVP_CIPHER_fetch(wpLibCtx, cipher, "");

    memset(key, 0, keyLen);
    memset(iv, 0, ivLen);

    if (err == 0) {
        PRINT_BUFFER("Key", key, keyLen);
        PRINT_BUFFER("IV", iv, ivLen);
        PRINT_BUFFER("Message", msg, sizeof(msg));
    }

    if (err == 0) {
        PRINT_MSG("Encrypt with OpenSSL");
        err = test_aes_tag_enc(ocipher, key, iv, ivLen, aad, msg,
                               sizeof(msg), enc, tag, ccm, ccmL);
    }
    if (err == 0) {
        PRINT_MSG("Decrypt with wolfprovider");
        err = test_aes_tag_dec(wcipher, key, iv, ivLen, aad, msg, sizeof(msg),
                               enc, tag, dec, ccm, ccmL);
    }
    if (err == 0) {
        PRINT_MSG("Encrypt with wolfprovider");
        err = test_aes_tag_enc(wcipher, key, iv, ivLen, aad, msg, sizeof(msg),
                               enc, tag, ccm, ccmL);
    }
    if (err == 0) {
        PRINT_MSG("Decrypt with OpenSSL");
        err = test_aes_tag_dec(ocipher, key, iv, ivLen, aad, msg,
                               sizeof(msg), enc, tag, dec, ccm, ccmL);
    }

    EVP_CIPHER_free(wcipher);
    EVP_CIPHER_free(ocipher);

    return err;
}

#ifdef WP_HAVE_AESGCM

/* AES-GCM GMAC test, empty plaintext, operation only outputs tag value */
static int test_aes_gcm_gmac(void* data, const char* cipher,
                             int keyLen, int ivLen)
{
    int err = 0;
    unsigned char key[32];
    unsigned char iv[AES_BLOCK_SIZE];
    unsigned char aad[] = "AAD";
    unsigned char tag[AES_BLOCK_SIZE];
    EVP_CIPHER* ocipher;
    EVP_CIPHER* wcipher;

    (void)data;

    ocipher = EVP_CIPHER_fetch(osslLibCtx, cipher, "");
    wcipher = EVP_CIPHER_fetch(wpLibCtx, cipher, "");

    memset(key, 0, keyLen);
    memset(iv, 0, ivLen);

    PRINT_BUFFER("Key", key, keyLen);
    PRINT_BUFFER("IV", iv, ivLen);

    if (err == 0) {
        PRINT_MSG("Encrypt with OpenSSL");
        err = test_aes_tag_enc(ocipher, key, iv, ivLen, aad, NULL,
                               0, NULL, tag, 0, 0);
    }
    if (err == 0) {
        PRINT_MSG("Decrypt with wolfprovider");
        err = test_aes_tag_dec(wcipher, key, iv, ivLen, aad, NULL, 0,
                               NULL, tag, NULL, 0, 0);
    }
    if (err == 0) {
        PRINT_MSG("Encrypt with wolfprovider");
        err = test_aes_tag_enc(wcipher, key, iv, ivLen, aad, NULL, 0,
                               NULL, tag, 0, 0);
    }
    if (err == 0) {
        PRINT_MSG("Decrypt with OpenSSL");
        err = test_aes_tag_dec(ocipher, key, iv, ivLen, aad, NULL,
                               0, NULL, tag, NULL, 0, 0);
    }

    EVP_CIPHER_free(wcipher);
    EVP_CIPHER_free(ocipher);

    return err;
}

#endif

/******************************************************************************/

#ifdef WP_HAVE_AESGCM

static int test_aes_tag_fixed_enc(const EVP_CIPHER *cipher,
    unsigned char *key, unsigned char *iv, int ivFixedLen, int ivLen,
    unsigned char *aad, unsigned char *msg, int len, unsigned char *enc,
    unsigned char *tag)
{
    int err;
    EVP_CIPHER_CTX *ctx;
    int encLen = len;
    unsigned int tagLen = 16;

    err = (ctx = EVP_CIPHER_CTX_new()) == NULL;
    if (err == 0) {
       err = EVP_EncryptInit(ctx, cipher, key, NULL) != 1;
    }
    if (err == 0) {
       err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IV_FIXED, ivFixedLen,
                                 iv) != 1;
    }
    if (err == 0) {
       memcpy(iv, EVP_CIPHER_CTX_iv(ctx), ivLen);
       err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_IV_GEN, ivLen, iv) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptUpdate(ctx, NULL, &encLen, aad,
                                (int)strlen((char *)aad)) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptUpdate(ctx, enc, &encLen, msg, len) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptFinal_ex(ctx, enc + encLen, &encLen) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, tagLen, tag) != 1;
    }
    if (err == 0) {
    }

    if (err == 0) {
        PRINT_BUFFER("Encrypted", enc, len);
        PRINT_BUFFER("Tag", tag, 16);
    }

    EVP_CIPHER_CTX_free(ctx);

    return err;
}

static int test_aes_tag_fixed_enc_multi(const EVP_CIPHER *cipher,
    unsigned char *key, unsigned char *iv, int ivFixedLen, int ivLen,
    unsigned char *aad, unsigned char *msg, int len, unsigned char *enc,
    unsigned char *tag)
{
    int err;
    EVP_CIPHER_CTX *ctx;
    int encLen = len;
    unsigned int tagLen = 16;

    err = (ctx = EVP_CIPHER_CTX_new()) == NULL;
    if (err == 0) {
       err = EVP_EncryptInit(ctx, cipher, key, NULL) != 1;
    }
    if (err == 0) {
       err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IV_FIXED, ivFixedLen,
                                 iv) != 1;
    }
    if (err == 0) {
       memcpy(iv, EVP_CIPHER_CTX_iv(ctx), ivLen);
       err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_IV_GEN, ivLen, iv) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptUpdate(ctx, NULL, &encLen, aad,
                                (int)strlen((char *)aad)) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptUpdate(ctx, enc, &encLen, msg, 1) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptUpdate(ctx, enc + 1, &encLen, msg + 1, len - 1) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptFinal_ex(ctx, enc + 1 + encLen, &encLen) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, tagLen, tag) != 1;
    }
    if (err == 0) {
    }

    if (err == 0) {
        PRINT_BUFFER("Encrypted", enc, len);
        PRINT_BUFFER("Tag", tag, 16);
    }

    EVP_CIPHER_CTX_free(ctx);

    return err;
}

static int test_aes_tag_enc_ossh(const EVP_CIPHER *cipher,
    unsigned char *key, unsigned char *iv,
    unsigned char *aad, unsigned char *msg, int len, unsigned char *enc,
    unsigned char *tag)
{
    int err;
    EVP_CIPHER_CTX *encCtx;
    unsigned int tagLen = 16;
    char lastiv[1];

    /* Test encryption flow used by openSSH */
    err = (encCtx = EVP_CIPHER_CTX_new()) == NULL;
    if (err == 0) {
       err = EVP_CipherInit(encCtx, cipher, NULL, iv, 1) != 1;
    }
    if (err == 0) {
       err = EVP_CIPHER_CTX_ctrl(encCtx, EVP_CTRL_GCM_SET_IV_FIXED, -1,
                                 iv) != 1;
    }
    if (err == 0) {
       err = EVP_CipherInit(encCtx, NULL, key, NULL, -1) != 1;
    }
    if (err == 0) {
       err = EVP_CIPHER_CTX_ctrl(encCtx, EVP_CTRL_GCM_IV_GEN, 1,
                                 lastiv) != 1;
    }
    if (err == 0) {
       err = EVP_Cipher(encCtx, NULL, aad, (int)strlen((char *)aad)) <= 0;
    }
    if (err == 0) {
       err = EVP_Cipher(encCtx, enc, msg, len) <= 0;
    }
    if (err == 0) {
       err = EVP_Cipher(encCtx, NULL, NULL, 0) < 0;
    }
    if (err == 0) {
       err = EVP_CIPHER_CTX_ctrl(encCtx, EVP_CTRL_GCM_GET_TAG, tagLen,
                                 tag) != 1;
    }
    if (err == 0) {
        PRINT_BUFFER("Encrypted", enc, len);
        PRINT_BUFFER("Tag", tag, 16);
    }

    EVP_CIPHER_CTX_free(encCtx);
    return err;
}

static int test_aes_tag_enc_ossh_multi(const EVP_CIPHER *cipher,
    unsigned char *key, unsigned char *iv,
    unsigned char *aad, unsigned char *msg, int len, unsigned char *enc,
    unsigned char *tag)
{
    int err;
    EVP_CIPHER_CTX *encCtx;
    unsigned int tagLen = 16;
    char lastiv[1];

    /* Test encryption flow used by openSSH */
    err = (encCtx = EVP_CIPHER_CTX_new()) == NULL;
    if (err == 0) {
       err = EVP_CipherInit(encCtx, cipher, NULL, iv, 1) != 1;
    }
    if (err == 0) {
       err = EVP_CIPHER_CTX_ctrl(encCtx, EVP_CTRL_GCM_SET_IV_FIXED, -1,
                                 iv) != 1;
    }
    if (err == 0) {
       err = EVP_CipherInit(encCtx, NULL, key, NULL, -1) != 1;
    }
    if (err == 0) {
       err = EVP_CIPHER_CTX_ctrl(encCtx, EVP_CTRL_GCM_IV_GEN, 1,
                                 lastiv) != 1;
    }
    if (err == 0) {
       err = EVP_Cipher(encCtx, NULL, aad, (int)strlen((char *)aad)) <= 0;
    }
    if (err == 0) {
       err = EVP_Cipher(encCtx, enc, msg, 1) != 1;
    }
    if (err == 0) {
        err = EVP_Cipher(encCtx, enc + 1, msg + 1, len - 1) != (len - 1);
    }
    if (err == 0) {
       err = EVP_Cipher(encCtx, NULL, NULL, 0) < 0;
    }
    if (err == 0) {
       err = EVP_CIPHER_CTX_ctrl(encCtx, EVP_CTRL_GCM_GET_TAG, tagLen,
                                 tag) != 1;
    }
    if (err == 0) {
        PRINT_BUFFER("Encrypted", enc, len);
        PRINT_BUFFER("Tag", tag, 16);
    }

    EVP_CIPHER_CTX_free(encCtx);
    return err;
}

static int test_aes_tag_dec_ossh(const EVP_CIPHER *cipher,
    unsigned char *key, unsigned char *iv,
    unsigned char *aad, unsigned char *msg, int len, unsigned char *enc,
    unsigned char *tag, unsigned char *dec)
{
    int err;
    EVP_CIPHER_CTX *decCtx;
    unsigned int tagLen = 16;
    char lastiv[1];

    /* Test decryption flow used by openSSH */
    err = (decCtx = EVP_CIPHER_CTX_new()) == NULL;
    if (err == 0) {
       err = EVP_CipherInit(decCtx, cipher, NULL, iv, 0) != 1;
    }
    if (err == 0) {
       err = EVP_CIPHER_CTX_ctrl(decCtx, EVP_CTRL_GCM_SET_IV_FIXED, -1,
                                 iv) != 1;
    }
    if (err == 0) {
       err = EVP_CipherInit(decCtx, NULL, key, NULL, -1) != 1;
    }
    if (err == 0) {
       err = EVP_CIPHER_CTX_ctrl(decCtx, EVP_CTRL_GCM_IV_GEN, 1,
                                 lastiv) != 1;
    }
    if (err == 0) {
       err = EVP_CIPHER_CTX_ctrl(decCtx, EVP_CTRL_GCM_SET_TAG, tagLen,
                                 tag) != 1;
    }
    if (err == 0) {
        err = EVP_Cipher(decCtx, NULL, aad, (int)strlen((char *)aad)) <= 0;
    }
    if (err == 0) {
       err = EVP_Cipher(decCtx, dec, enc, len) != len;
    }
    if (err == 0) {
       err = EVP_Cipher(decCtx, NULL, NULL, 0) < 0;
    }
    if (err == 0 && dec != NULL && msg != NULL) {
        PRINT_BUFFER("Decrypted", dec, len);

        if (memcmp(dec, msg, len) != 0) {
            err = 1;
        }
    }

    EVP_CIPHER_CTX_free(decCtx);
    return err;
}

static int test_aes_tag_dec_ossh_multi(const EVP_CIPHER *cipher,
    unsigned char *key, unsigned char *iv,
    unsigned char *aad, unsigned char *msg, int len, unsigned char *enc,
    unsigned char *tag, unsigned char *dec)
{
    int err;
    EVP_CIPHER_CTX *decCtx;
    unsigned int tagLen = 16;
    char lastiv[1];

    /* Test decryption flow used by openSSH */
    err = (decCtx = EVP_CIPHER_CTX_new()) == NULL;
    if (err == 0) {
       err = EVP_CipherInit(decCtx, cipher, NULL, iv, 0) != 1;
    }
    if (err == 0) {
       err = EVP_CIPHER_CTX_ctrl(decCtx, EVP_CTRL_GCM_SET_IV_FIXED, -1,
                                 iv) != 1;
    }
    if (err == 0) {
       err = EVP_CipherInit(decCtx, NULL, key, NULL, -1) != 1;
    }
    if (err == 0) {
       err = EVP_CIPHER_CTX_ctrl(decCtx, EVP_CTRL_GCM_IV_GEN, 1,
                                 lastiv) != 1;
    }
    if (err == 0) {
       err = EVP_CIPHER_CTX_ctrl(decCtx, EVP_CTRL_GCM_SET_TAG, tagLen,
                                 tag) != 1;
    }
    if (err == 0) {
        err = EVP_Cipher(decCtx, NULL, aad, (int)strlen((char *)aad)) <= 0;
    }
    if (err == 0) {
       err = EVP_Cipher(decCtx, dec, enc, 1) != 1;
    }
    if (err == 0) {
        err = EVP_Cipher(decCtx, dec + 1, enc + 1, len - 1) != (len - 1);
    }
    if (err == 0) {
       err = EVP_Cipher(decCtx, NULL, NULL, 0) < 0;
    }
    if (err == 0 && dec != NULL && msg != NULL) {
        PRINT_BUFFER("Decrypted", dec, len);

        if (memcmp(dec, msg, len) != 0) {
            err = 1;
        }
    }

    EVP_CIPHER_CTX_free(decCtx);
    return err;
}

static int test_aes_tag_fixed(void *data, const char *cipher,
                              int keyLen, int ivFixedLen, int ivLen)
{
    int err = 0;
    unsigned char msg[] = "Test pattern";
    unsigned char key[32];
    unsigned char iv[12];
    unsigned char aad[] = "AAD";
    unsigned char enc[sizeof(msg)];
    unsigned char tag[AES_BLOCK_SIZE];
    unsigned char dec[sizeof(msg)];
    EVP_CIPHER* ocipher;
    EVP_CIPHER* wcipher;

    (void)data;

    ocipher = EVP_CIPHER_fetch(osslLibCtx, cipher, "");
    wcipher = EVP_CIPHER_fetch(wpLibCtx, cipher, "");

    if (RAND_bytes(key, keyLen) == 0) {
        err = 1;
    }
    if (err == 0) {
        if (RAND_bytes(iv, sizeof(iv)) == 0) {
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
        err = test_aes_tag_fixed_enc(ocipher, key, iv, ivFixedLen, ivLen,
                                     aad, msg, sizeof(msg), enc, tag);
    }
    if (err == 0) {
        PRINT_MSG("Decrypt with wolfprovider");
        err = test_aes_tag_dec(wcipher, key, iv, ivLen, aad, msg, sizeof(msg),
                               enc, tag, dec, 0, 0);
    }
    if (err == 0) {
        PRINT_MSG("Encrypt with wolfprovider");
        err = test_aes_tag_fixed_enc(wcipher, key, iv, ivFixedLen, ivLen, aad,
                                     msg, sizeof(msg), enc, tag);
    }
    if (err == 0) {
        PRINT_MSG("Decrypt with OpenSSL");
        err = test_aes_tag_dec(ocipher, key, iv, ivLen, aad, msg,
                               sizeof(msg), enc, tag, dec, 0, 0);
    }
    if (err == 0) {
        PRINT_MSG("Encrypt with OpenSSL (multiple updates)");
        err = test_aes_tag_fixed_enc_multi(ocipher, key, iv, ivFixedLen, ivLen,
                                     aad, msg, sizeof(msg), enc, tag);
    }
    if (err == 0) {
        PRINT_MSG("Decrypt with wolfprovider (multiple updates)");
        err = test_aes_tag_dec_multi(wcipher, key, iv, ivLen, aad, msg, sizeof(msg),
                               enc, tag, dec);
    }
#ifdef WOLFSSL_AESGCM_STREAM
    /* Module-generated IV encryption needs streaming for multipart input. */
    if (err == 0) {
        PRINT_MSG("Encrypt with wolfprovider (multiple updates)");
        err = test_aes_tag_fixed_enc_multi(wcipher, key, iv, ivFixedLen, ivLen, aad,
                                     msg, sizeof(msg), enc, tag);
    }
    if (err == 0) {
        PRINT_MSG("Decrypt with OpenSSL (multiple updates)");
        err = test_aes_tag_dec_multi(ocipher, key, iv, ivLen, aad, msg,
                               sizeof(msg), enc, tag, dec);
    }
#endif
    if (err == 0) {
        PRINT_MSG("Encrypt with wolfprovider");
        err = test_aes_tag_enc_ossh(wcipher, key, iv,
                              aad, msg, sizeof(msg), enc, tag);
    }
    if (err == 0) {
        PRINT_MSG("Decrypt with OpenSSL");
        err = test_aes_tag_dec_ossh(ocipher, key, iv,
                              aad, msg, sizeof(msg), enc, tag, dec);
    }
    if (err == 0) {
        PRINT_MSG("Encrypt with OpenSSL");
        err = test_aes_tag_enc_ossh(ocipher, key, iv,
                              aad, msg, sizeof(msg), enc, tag);
    }
    if (err == 0) {
        PRINT_MSG("Decrypt with wolfprovider");
        err = test_aes_tag_dec_ossh(wcipher, key, iv,
                              aad, msg, sizeof(msg), enc, tag, dec);
    }
    if (err == 0) {
        PRINT_MSG("Encrypt with wolfprovider (multiple updates)");
        err = test_aes_tag_enc_ossh_multi(wcipher, key, iv,
                              aad, msg, sizeof(msg), enc, tag);
    }
    if (err == 0) {
        PRINT_MSG("Decrypt with OpenSSL (multiple updates)");
        err = test_aes_tag_dec_ossh_multi(ocipher, key, iv,
                              aad, msg, sizeof(msg), enc, tag, dec);
    }
    if (err == 0) {
        PRINT_MSG("Encrypt with OpenSSL (multiple updates)");
        err = test_aes_tag_enc_ossh_multi(ocipher, key, iv,
                              aad, msg, sizeof(msg), enc, tag);
    }
    if (err == 0) {
        PRINT_MSG("Decrypt with wolfprovider (multiple updates)");
        err = test_aes_tag_dec_ossh_multi(wcipher, key, iv,
                              aad, msg, sizeof(msg), enc, tag, dec);
    }

    EVP_CIPHER_free(wcipher);
    EVP_CIPHER_free(ocipher);

    return err;
}

#endif

/******************************************************************************/

static int test_aes_tag_tls_enc(const EVP_CIPHER *cipher,
                                unsigned char *key, unsigned char *iv,
                                int ivLen, unsigned char *aad,
                                unsigned char *msg, int len, int ccm)
{
    int err;
    EVP_CIPHER_CTX *ctx;
    int tagLen;
    int outLen;

    err = (ctx = EVP_CIPHER_CTX_new()) == NULL;
    if (err == 0) {
       err = EVP_EncryptInit(ctx, cipher, ccm ? NULL : key, NULL) != 1;
    }
    if ((err == 0) && ccm) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) != 1;
    }
    if ((err == 0) && ccm) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, NULL) != 1;
    }
    if (err == 0) {
       err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IV_FIXED, ivLen,
                                 iv) != 1;
    }
    if ((err == 0) && ccm) {
        err = EVP_EncryptInit(ctx, NULL, key, NULL) != 1;
    }
    if (err == 0) {
       tagLen = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_TLS1_AAD,
                                    EVP_AEAD_TLS1_AAD_LEN, aad);
       if (ccm) {
           err = (tagLen != EVP_CCM_TLS_TAG_LEN);
       }
       else {
           err = (tagLen != EVP_GCM_TLS_TAG_LEN);
       }
    }
    if (err == 0) {
        err = EVP_CipherUpdate(ctx, msg, &outLen, msg, len) != 1;
    }
    if (err == 0) {
        err = outLen != len;
    }

    if (err == 0) {
        int eLen = len - EVP_GCM_TLS_EXPLICIT_IV_LEN - EVP_GCM_TLS_TAG_LEN;
        PRINT_BUFFER("Message Buffer", msg, len);
        PRINT_BUFFER("Explicit IV", msg, EVP_GCM_TLS_EXPLICIT_IV_LEN);
        PRINT_BUFFER("Encrypted", msg + EVP_GCM_TLS_EXPLICIT_IV_LEN, eLen);
        PRINT_BUFFER("Tag", msg + (len - 16), 16);
        (void)eLen;
    }

    EVP_CIPHER_CTX_free(ctx);

    return err;
}

static int test_aes_tag_tls_dec(const EVP_CIPHER *cipher,
                                unsigned char *key, unsigned char *iv,
                                int ivLen, unsigned char *aad,
                                unsigned char *msg, int len, int ccm)
{
    int err;
    EVP_CIPHER_CTX *ctx;
    int dLen = len - EVP_GCM_TLS_EXPLICIT_IV_LEN - EVP_GCM_TLS_TAG_LEN;

    err = (ctx = EVP_CIPHER_CTX_new()) == NULL;
    if (err == 0) {
       err = EVP_DecryptInit(ctx, cipher, NULL, NULL) != 1;
    }
    if ((err == 0) && ccm) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) != 1;
    }
    if ((err == 0) && ccm) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, NULL) != 1;
    }
    if (err == 0) {
       err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IV_FIXED, ivLen,
                                 iv) != 1;
    }
    if (err == 0) {
        err = EVP_DecryptInit(ctx, NULL, key, NULL) != 1;
    }
    if (err == 0) {
       err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_TLS1_AAD,
                                 EVP_AEAD_TLS1_AAD_LEN,
                                 aad) != EVP_GCM_TLS_TAG_LEN;
    }
    if (err == 0) {
        int decLen;
        err = EVP_CipherUpdate(ctx, msg, &decLen, msg, len) != 1;
        err = decLen != dLen;
    }

    if (err == 0) {
        PRINT_BUFFER("Decrypted", msg + EVP_GCM_TLS_EXPLICIT_IV_LEN, dLen);
        (void)dLen;
    }

    EVP_CIPHER_CTX_free(ctx);

    return err;
}

static int test_aes_tag_tls(void *data, const char *cipher,
                            int keyLen, int ivLen, int ccm)
{
    int err = 0;
    unsigned char aad[EVP_AEAD_TLS1_AAD_LEN] = {0,};
    unsigned char msg[24];
    unsigned char buf[48] = {0,};
    unsigned char key[32];
    unsigned char iv[EVP_GCM_TLS_FIXED_IV_LEN];
    int dataLen = sizeof(msg);
    EVP_CIPHER* ocipher;
    EVP_CIPHER* wcipher;

    (void)data;

    ocipher = EVP_CIPHER_fetch(osslLibCtx, cipher, "");
    wcipher = EVP_CIPHER_fetch(wpLibCtx, cipher, "");

    aad[8]  = 23; /* Content type */
    aad[9]  = 3;  /* Protocol major version */
    aad[10] = 2;  /* Protocol minor version */

    if (RAND_bytes(key, keyLen) == 0) {
        err = 1;
    }
    if (err == 0) {
        if (RAND_bytes(iv, ivLen) == 0) {
            err = 1;
        }
    }
    if (err == 0) {
        if (RAND_bytes(msg, dataLen) == 0) {
            err = 1;
        }
    }

    if (err == 0) {
        memcpy(buf + EVP_GCM_TLS_EXPLICIT_IV_LEN, msg, dataLen);

        PRINT_BUFFER("Key", key, keyLen);
        PRINT_BUFFER("Implicit IV", iv, sizeof(iv));
        PRINT_BUFFER("Message Buffer", buf, sizeof(buf));
        PRINT_BUFFER("Message", msg, dataLen);

        PRINT_MSG("Encrypt with OpenSSL - TLS");
        aad[12] = sizeof(buf) - EVP_GCM_TLS_TAG_LEN;
        err = test_aes_tag_tls_enc(ocipher, key, iv, ivLen, aad, buf,
                                   sizeof(buf), ccm);
    }
    if (err == 0) {
        PRINT_MSG("Decrypt with wolfprovider - TLS");
        aad[12] = sizeof(buf);
        err = test_aes_tag_tls_dec(wcipher, key, iv, ivLen, aad, buf,
                                   sizeof(buf), ccm);
    }

    if (err == 0) {
        memset(buf, 0, sizeof(buf));
        memcpy(buf + EVP_GCM_TLS_EXPLICIT_IV_LEN, msg, dataLen);

        PRINT_BUFFER("Message Buffer", buf, sizeof(buf));

        aad[12] = sizeof(buf) - EVP_GCM_TLS_TAG_LEN;
        PRINT_MSG("Encrypt with wolfprovider - TLS");
        err = test_aes_tag_tls_enc(wcipher, key, iv, ivLen, aad, buf,
                                   sizeof(buf), ccm);
    }
    if (err == 0) {
        PRINT_MSG("Decrypt with OpenSSL - TLS");
        aad[12] = sizeof(buf);
        err = test_aes_tag_tls_dec(ocipher, key, iv, ivLen, aad, buf,
                                   sizeof(buf), ccm);
    }

    EVP_CIPHER_free(wcipher);
    EVP_CIPHER_free(ocipher);

    return err;
}

/*
 * Shared driver for the "key supplied, IV/nonce deliberately omitted" AEAD
 * tests. GCM and CCM, encrypt and decrypt, single-shot and streaming all reduce
 * to the same skeleton, so they are described by a small config and run here.
 */
typedef struct {
    int keyLen;
    int isCCM;  /* CCM-style init (set ivlen/tag before key, pre-declare len) */
    int enc;    /* 1 = encrypt, 0 = decrypt */
    int chunk;  /* >0: feed the payload in fixed-size chunks (streaming) */
} aead_no_iv_cfg;

/*
 * Run one key-only test with IV not supplied.
 */
static int aead_no_iv_pass(EVP_CIPHER *cipher, const aead_no_iv_cfg *cfg,
    unsigned char *out, int *outLen)
{
    EVP_CIPHER_CTX *ctx;
    unsigned char key[32];
    unsigned char aad[] = "aad";
    unsigned char payload[32];
    unsigned char tag[16];
    unsigned char buf[64];
    /* Default CCM nonce length: 15 - L(=8) = 7 bytes. */
    const int ivLen = 7;
    const int aadLen = (int)(sizeof(aad) - 1);
    const int payloadLen = (int)sizeof(payload);
    const int step = cfg->chunk > 0 ? cfg->chunk : payloadLen;
    int total = 0;
    int len = 0;
    int off;
    int ok = 1;

    memset(key, 0x42, cfg->keyLen);
    memset(payload, 0x5A, sizeof(payload));
    memset(tag, 0, sizeof(tag));
    memset(buf, 0, sizeof(buf));
    if (outLen != NULL)
        *outLen = 0;

    ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL)
        return -1;

    /* Init with the key but no IV/nonce. CCM needs the IV and tag lengths fixed
     * before the key is set. GCM decrypt supplies a tag so the only missing
     * input is the IV. */
    if (cfg->isCCM) {
        if (cfg->enc ? EVP_EncryptInit(ctx, cipher, NULL, NULL) != 1
                     : EVP_DecryptInit(ctx, cipher, NULL, NULL) != 1)
            ok = 0;
        if (ok && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, ivLen,
                NULL) != 1)
            ok = 0;
        if (ok && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG,
                (int)sizeof(tag), cfg->enc ? NULL : tag) != 1)
            ok = 0;
        if (ok && (cfg->enc ? EVP_EncryptInit(ctx, NULL, key, NULL) != 1
                            : EVP_DecryptInit(ctx, NULL, key, NULL) != 1))
            ok = 0;
    }
    else {
        if (cfg->enc ? EVP_EncryptInit_ex(ctx, cipher, NULL, key, NULL) != 1
                     : EVP_DecryptInit_ex(ctx, cipher, NULL, key, NULL) != 1)
            ok = 0;
        if (ok && !cfg->enc &&
                EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG,
                    (int)sizeof(tag), tag) != 1)
            ok = 0;
    }

    /* CCM pre-declares the total payload length. GCM feeds AAD instead. */
    if (ok) {
        if (cfg->isCCM) {
            if (cfg->enc ? EVP_EncryptUpdate(ctx, NULL, &len, NULL,
                               payloadLen) != 1
                         : EVP_DecryptUpdate(ctx, NULL, &len, NULL,
                               payloadLen) != 1)
                ok = 0;
        }
        else if (cfg->enc ? EVP_EncryptUpdate(ctx, NULL, &len, aad,
                                aadLen) != 1
                          : EVP_DecryptUpdate(ctx, NULL, &len, aad,
                                aadLen) != 1) {
            ok = 0;
        }
    }

    /* Feed the payload, in fixed-size chunks when streaming. */
    for (off = 0; ok && off < payloadLen; off += step) {
        int n = (payloadLen - off < step) ? (payloadLen - off) : step;
        if (cfg->enc ? EVP_EncryptUpdate(ctx, buf + total, &len,
                           payload + off, n) != 1
                     : EVP_DecryptUpdate(ctx, buf + total, &len,
                           payload + off, n) != 1)
            ok = 0;
        else
            total += len;
    }

    /* GCM verifies the tag (and CCM completes the encrypt) at Final. A CCM
     * decrypt is a one-shot whose rejection already happened in the update
     * above, so there is nothing left to finalise. */
    if (ok && !(cfg->isCCM && !cfg->enc)) {
        if (cfg->enc ? EVP_EncryptFinal_ex(ctx, buf + total, &len) != 1
                     : EVP_DecryptFinal_ex(ctx, buf + total, &len) != 1)
            ok = 0;
        else
            total += len;
    }

    EVP_CIPHER_CTX_free(ctx);

    if (ok && out != NULL && total <= (int)sizeof(buf))
        memcpy(out, buf, (size_t)total);
    if (outLen != NULL)
        *outLen = total;
    return ok;
}

/*
 * Encrypt with a key but no IV/nonce must be rejected. If it is instead
 * accepted, a second pass that yields identical ciphertext additionally flags a
 * reused nonce.
 */
static int test_aes_aead_encrypt_key_no_iv(OSSL_LIB_CTX *libCtx,
    const char *cipherName, int keyLen, int isCCM, int chunk)
{
    int err = 0;
    EVP_CIPHER *cipher;
    aead_no_iv_cfg cfg;
    unsigned char ct1[64];
    unsigned char ct2[64];
    int len1 = 0;
    int len2 = 0;
    const char *stream = chunk > 0 ? "streaming " : "";
    int st;

    cfg.keyLen = keyLen;
    cfg.isCCM  = isCCM;
    cfg.enc    = 1;
    cfg.chunk  = chunk;

    cipher = EVP_CIPHER_fetch(libCtx, cipherName, "");
    if (cipher == NULL)
        return 1;

    st = aead_no_iv_pass(cipher, &cfg, ct1, &len1);
    if (st < 0) {
        err = 1;
    }
    else if (st == 1) {
        PRINT_ERR_MSG("%s: %sencrypt without %s succeeded", cipherName, stream,
                      isCCM ? "nonce" : "IV");
        err = 1;

        if (aead_no_iv_pass(cipher, &cfg, ct2, &len2) == 1 &&
                len1 > 0 && len1 == len2 &&
                memcmp(ct1, ct2, (size_t)len1) == 0) {
            PRINT_ERR_MSG("%s: two key-only %sencrypts produced identical "
                          "ciphertext (nonce reused)", cipherName, stream);
        }
    }

    EVP_CIPHER_free(cipher);
    return err;
}

/*
 * Decrypt with a key (and tag) but no IV/nonce must be rejected.
 */
static int test_aes_aead_decrypt_key_no_iv(OSSL_LIB_CTX *libCtx,
    const char *cipherName, int keyLen, int isCCM, int chunk)
{
    int err = 0;
    EVP_CIPHER *cipher;
    aead_no_iv_cfg cfg;
    const char *stream = chunk > 0 ? "streaming " : "";
    int st;

    cfg.keyLen = keyLen;
    cfg.isCCM  = isCCM;
    cfg.enc    = 0;
    cfg.chunk  = chunk;

    cipher = EVP_CIPHER_fetch(libCtx, cipherName, "");
    if (cipher == NULL)
        return 1;

    st = aead_no_iv_pass(cipher, &cfg, NULL, NULL);
    if (st < 0) {
        err = 1;
    }
    else if (st == 1) {
        PRINT_ERR_MSG("%s: %sdecrypt without %s succeeded", cipherName, stream,
                      isCCM ? "nonce" : "IV");
        err = 1;
    }

    EVP_CIPHER_free(cipher);
    return err;
}

#endif /* WP_HAVE_AESGCM || WP_HAVE_AESCCM */

#ifdef WP_HAVE_AESGCM

int test_aes128_gcm(void *data)
{
    int err = 0;

    err = test_aes_tag(data, "AES-128-GCM", 16, 12, 0, 0);

    if (err == 0) {
        err = test_aes_gcm_gmac(data, "AES-128-GCM", 16, 12);
    }

    return err;
}

/******************************************************************************/

int test_aes192_gcm(void *data)
{
    int err = 0;

    err = test_aes_tag(data, "AES-192-GCM", 24, 12, 0, 0);

    if (err == 0) {
        err = test_aes_gcm_gmac(data, "AES-192-GCM", 24, 12);
    }

    return err;
}

/******************************************************************************/

int test_aes256_gcm(void *data)
{
    int err = 0;

    err = test_aes_tag(data, "AES-256-GCM", 32, 12, 0, 0);

    if (err == 0) {
        err = test_aes_gcm_gmac(data, "AES-256-GCM", 32, 12);
    }

    return err;
}

/******************************************************************************/

int test_aes128_gcm_fixed(void *data)
{
    return test_aes_tag_fixed(data, "AES-128-GCM", 16,
                              EVP_GCM_TLS_FIXED_IV_LEN, 12);
}

/******************************************************************************/

int test_aes128_gcm_tls(void *data)
{
    return test_aes_tag_tls(data, "AES-128-GCM", 16,
                            EVP_GCM_TLS_FIXED_IV_LEN, 0);
}

/******************************************************************************/

int test_aes_gcm_tls_multi_record(void *data)
{
    int err;
    int i;
    int j;
    int outLen;
    unsigned char aad[EVP_AEAD_TLS1_AAD_LEN] = {0,};
    unsigned char msg[24];
    unsigned char rec[4][48];
    unsigned char key[16];
    unsigned char iv[EVP_GCM_TLS_FIXED_IV_LEN];
    unsigned char expIv[EVP_GCM_TLS_EXPLICIT_IV_LEN];
    int numRec = (int)(sizeof(rec) / sizeof(rec[0]));
    EVP_CIPHER* ocipher = NULL;
    EVP_CIPHER* wcipher = NULL;
    EVP_CIPHER_CTX* ctx = NULL;

    (void)data;

    aad[8]  = 23; /* Content type */
    aad[9]  = 3;  /* Protocol major version */
    aad[10] = 3;  /* Protocol minor version */
    aad[12] = sizeof(rec[0]) - EVP_GCM_TLS_TAG_LEN;

    ocipher = EVP_CIPHER_fetch(osslLibCtx, "AES-128-GCM", "");
    wcipher = EVP_CIPHER_fetch(wpLibCtx, "AES-128-GCM", "");
    err = (ocipher == NULL) || (wcipher == NULL);

    if (err == 0) {
        err = (RAND_bytes(key, (int)sizeof(key)) != 1) ||
              (RAND_bytes(iv, (int)sizeof(iv)) != 1) ||
              (RAND_bytes(msg, (int)sizeof(msg)) != 1);
    }
    if (err == 0) {
        err = (ctx = EVP_CIPHER_CTX_new()) == NULL;
    }
    if (err == 0) {
        err = EVP_EncryptInit(ctx, wcipher, key, NULL) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IV_FIXED,
                                  (int)sizeof(iv), iv) != 1;
    }

    for (i = 0; (err == 0) && (i < numRec); i++) {
        memset(rec[i], 0, sizeof(rec[i]));
        memcpy(rec[i] + EVP_GCM_TLS_EXPLICIT_IV_LEN, msg, sizeof(msg));
        aad[7] = (unsigned char)i;
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_TLS1_AAD,
                                  EVP_AEAD_TLS1_AAD_LEN, aad) !=
                                  EVP_GCM_TLS_TAG_LEN;
        if (err == 0) {
            err = EVP_CipherUpdate(ctx, rec[i], &outLen, rec[i],
                                   (int)sizeof(rec[i])) != 1;
        }
        if (err == 0) {
            err = outLen != (int)sizeof(rec[i]);
        }
        if (err == 0) {
            PRINT_BUFFER("Explicit IV", rec[i], EVP_GCM_TLS_EXPLICIT_IV_LEN);
        }
    }

    for (i = 1; (err == 0) && (i < numRec); i++) {
        memcpy(expIv, rec[i - 1], sizeof(expIv));
        for (j = (int)sizeof(expIv) - 1; (j >= 0) && (++expIv[j] == 0); j--) {
            /* Nothing to do. */
        }
        err = memcmp(rec[i], expIv, sizeof(expIv)) != 0;
    }

    aad[12] = sizeof(rec[0]);
    for (i = 0; (err == 0) && (i < numRec); i++) {
        aad[7] = (unsigned char)i;
        PRINT_MSG("Decrypt with OpenSSL - TLS record %d", i);
        err = test_aes_tag_tls_dec(ocipher, key, iv, (int)sizeof(iv), aad,
                                   rec[i], (int)sizeof(rec[i]), 0);
        if (err == 0) {
            err = memcmp(rec[i] + EVP_GCM_TLS_EXPLICIT_IV_LEN, msg,
                         sizeof(msg)) != 0;
        }
    }

    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(wcipher);
    EVP_CIPHER_free(ocipher);

    return err;
}

/******************************************************************************/

/* IV-fixed then IV-gen per message on one context: each IV keeps the fixed
 * field, differs from every earlier one and decrypts with OpenSSL. */
int test_aes_gcm_iv_gen_multi(void *data)
{
    int err;
    int i;
    int j;
    int outLen;
    unsigned char msg[] = "Test pattern";
    unsigned char aad[] = "AAD";
    unsigned char key[16];
    unsigned char fixed[EVP_GCM_TLS_FIXED_IV_LEN];
    unsigned char iv[8][12];
    unsigned char abandonedIv[sizeof(iv[0])];
    unsigned char enc[sizeof(msg)];
    unsigned char tag[AES_BLOCK_SIZE];
    unsigned char dec[sizeof(msg)];
    int numIv = (int)(sizeof(iv) / sizeof(iv[0]));
    EVP_CIPHER* ocipher = NULL;
    EVP_CIPHER* wcipher = NULL;
    EVP_CIPHER_CTX* ctx = NULL;

    (void)data;

    ocipher = EVP_CIPHER_fetch(osslLibCtx, "AES-128-GCM", "");
    wcipher = EVP_CIPHER_fetch(wpLibCtx, "AES-128-GCM", "");
    err = (ocipher == NULL) || (wcipher == NULL);
    if (err == 0) {
        err = (RAND_bytes(key, (int)sizeof(key)) != 1) ||
              (RAND_bytes(fixed, (int)sizeof(fixed)) != 1);
    }
    if (err == 0) {
        err = (ctx = EVP_CIPHER_CTX_new()) == NULL;
    }
    if (err == 0) {
        err = EVP_EncryptInit(ctx, wcipher, key, NULL) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IV_FIXED,
                                  (int)sizeof(fixed), fixed) != 1;
    }
    if (err == 0) {
        PRINT_MSG("Request two IVs before encrypting");
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_IV_GEN,
                                  sizeof(abandonedIv), abandonedIv) != 1 ||
            memcmp(abandonedIv, fixed, sizeof(fixed)) != 0;
    }

    for (i = 0; (err == 0) && (i < numIv); i++) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_IV_GEN,
                                  (int)sizeof(iv[i]), iv[i]) != 1;
        if (err == 0) {
            PRINT_BUFFER("IV", iv[i], sizeof(iv[i]));
            err = memcmp(iv[i], fixed, sizeof(fixed)) != 0 ||
                memcmp(iv[i], abandonedIv, sizeof(abandonedIv)) == 0;
        }
        for (j = 0; (err == 0) && (j < i); j++) {
            err = memcmp(iv[i], iv[j], sizeof(iv[i])) == 0;
        }
        if (err == 0) {
            err = EVP_EncryptUpdate(ctx, NULL, &outLen, aad,
                                    (int)strlen((char *)aad)) != 1;
        }
        if (err == 0) {
            err = EVP_EncryptUpdate(ctx, enc, &outLen, msg,
                                    (int)sizeof(msg)) != 1;
        }
        if (err == 0) {
            err = EVP_EncryptFinal_ex(ctx, enc + outLen, &outLen) != 1;
        }
        if (err == 0) {
            err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG,
                                      (int)sizeof(tag), tag) != 1;
        }
        if (err == 0) {
            PRINT_MSG("Decrypt with OpenSSL - message %d", i);
            err = test_aes_tag_dec(ocipher, key, iv[i], (int)sizeof(iv[i]),
                                   aad, msg, (int)sizeof(msg), enc, tag, dec,
                                   0, 0);
        }
    }

    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(wcipher);
    EVP_CIPHER_free(ocipher);

    return err;
}

#ifndef WOLFSSL_AESGCM_STREAM
int test_aes_gcm_iv_gen_single_update(void *data)
{
    int err;
    int outLen;
    unsigned char key[16] = { 0 };
    unsigned char fixed[EVP_GCM_TLS_FIXED_IV_LEN] = { 1, 2, 3, 4 };
    unsigned char aad[] = "AAD";
    unsigned char freshAad[] = "Fresh AAD";
    unsigned char msg[] = "Test pattern";
    unsigned char iv[2][12];
    unsigned char enc[sizeof(msg)];
    unsigned char rejected[sizeof(msg)];
    unsigned char sentinel[sizeof(msg)];
    unsigned char tag[AES_BLOCK_SIZE];
    unsigned char dec[sizeof(msg)];
    EVP_CIPHER *wp = EVP_CIPHER_fetch(wpLibCtx, "AES-128-GCM", NULL);
    EVP_CIPHER *ossl = EVP_CIPHER_fetch(osslLibCtx, "AES-128-GCM", NULL);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();

    (void)data;

    err = (wp == NULL) || (ossl == NULL) || (ctx == NULL) ||
        (EVP_EncryptInit(ctx, wp, key, NULL) != 1) ||
        (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IV_FIXED, sizeof(fixed),
            fixed) != 1) ||
        (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_IV_GEN, sizeof(iv[0]),
            iv[0]) != 1) ||
        (EVP_EncryptUpdate(ctx, NULL, &outLen, aad, sizeof(aad) - 1) != 1) ||
        (EVP_EncryptUpdate(ctx, enc, &outLen, msg, sizeof(msg)) != 1) ||
        (outLen != (int)sizeof(msg));
    if (err == 0) {
        PRINT_MSG("Module-generated IV tag is unavailable before final");
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, sizeof(tag),
            tag) > 0;
        ERR_clear_error();
    }
    if (err == 0) {
        PRINT_MSG("A second module-generated IV payload update fails");
        memset(sentinel, 0xa5, sizeof(sentinel));
        memcpy(rejected, sentinel, sizeof(rejected));
        outLen = -1;
        err = (EVP_EncryptUpdate(ctx, rejected, &outLen, msg, sizeof(msg))
            != 0) || (outLen != 0) ||
            (memcmp(rejected, sentinel, sizeof(rejected)) != 0);
        ERR_clear_error();
    }
    if (err == 0) {
        PRINT_MSG("Final and tag retrieval fail after a rejected update");
        err = (EVP_EncryptFinal_ex(ctx, enc, &outLen) > 0) ||
            (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, sizeof(tag),
                tag) > 0);
        ERR_clear_error();
    }
    if (err == 0) {
        PRINT_MSG("A fresh module IV starts a new operation after rejection");
        err = (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_IV_GEN, sizeof(iv[1]),
                iv[1]) != 1) || (memcmp(iv[0], iv[1], sizeof(iv[0])) == 0) ||
            (EVP_EncryptUpdate(ctx, NULL, &outLen, freshAad,
                sizeof(freshAad) - 1) != 1) ||
            (EVP_EncryptFinal_ex(ctx, enc, &outLen) != 1) || (outLen != 0) ||
            (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, sizeof(tag),
                tag) != 1) ||
            test_aes_tag_dec(ossl, key, iv[1], sizeof(iv[1]), freshAad, msg,
                0, enc, tag, dec, 0, 0);
    }

    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(wp);
    EVP_CIPHER_free(ossl);
    return err;
}
#endif /* !WOLFSSL_AESGCM_STREAM */

/******************************************************************************/

/* An IV from IV-gen is not handed out again after an abandoned message, the
 * same key set again, or a switch to decrypt and back (which may fail). */
int test_aes_gcm_iv_gen_reuse(void *data)
{
    int err;
    int i;
    int outLen;
    unsigned char msg[] = "Test pattern";
    unsigned char aad[] = "AAD";
    unsigned char tlsAad[EVP_AEAD_TLS1_AAD_LEN] = {0,};
    unsigned char key[16];
    unsigned char fixed[EVP_GCM_TLS_FIXED_IV_LEN];
    unsigned char iv[4][12];
    unsigned char rec[48];
    unsigned char enc[sizeof(msg)];
    unsigned char tag[AES_BLOCK_SIZE];
    unsigned char dec[sizeof(msg)];
    EVP_CIPHER* ocipher = NULL;
    EVP_CIPHER* wcipher = NULL;
    EVP_CIPHER_CTX* ctx = NULL;

    (void)data;

    tlsAad[8]  = 23;
    tlsAad[9]  = 3;
    tlsAad[10] = 3;
    tlsAad[12] = sizeof(rec) - EVP_GCM_TLS_TAG_LEN;

    ocipher = EVP_CIPHER_fetch(osslLibCtx, "AES-128-GCM", "");
    wcipher = EVP_CIPHER_fetch(wpLibCtx, "AES-128-GCM", "");
    err = (ocipher == NULL) || (wcipher == NULL);
    if (err == 0) {
        err = (RAND_bytes(key, (int)sizeof(key)) != 1) ||
              (RAND_bytes(fixed, (int)sizeof(fixed)) != 1);
    }
    if (err == 0) {
        err = (ctx = EVP_CIPHER_CTX_new()) == NULL;
    }
    if (err == 0) {
        err = EVP_EncryptInit(ctx, wcipher, key, NULL) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IV_FIXED,
                                  (int)sizeof(fixed), fixed) != 1;
    }

    /* Message 0 produces ciphertext and is abandoned before final. */
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_IV_GEN,
                                  (int)sizeof(iv[0]), iv[0]) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptUpdate(ctx, enc, &outLen, msg, (int)sizeof(msg)) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptInit_ex(ctx, NULL, NULL, NULL, NULL) != 1;
    }

    /* Message 1 needs a new IV and still decrypts. */
    if (err == 0) {
        PRINT_MSG("IV-gen after an abandoned message");
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_IV_GEN,
                                  (int)sizeof(iv[1]), iv[1]) != 1;
    }
    if (err == 0) {
        PRINT_BUFFER("IV 0", iv[0], sizeof(iv[0]));
        PRINT_BUFFER("IV 1", iv[1], sizeof(iv[1]));
        err = memcmp(iv[0], iv[1], sizeof(iv[0])) == 0;
    }
    if (err == 0) {
        err = EVP_EncryptUpdate(ctx, NULL, &outLen, aad,
                                (int)strlen((char *)aad)) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptUpdate(ctx, enc, &outLen, msg, (int)sizeof(msg)) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptFinal_ex(ctx, enc + outLen, &outLen) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG,
                                  (int)sizeof(tag), tag) != 1;
    }
    if (err == 0) {
        err = test_aes_tag_dec(ocipher, key, iv[1], (int)sizeof(iv[1]), aad,
                               msg, (int)sizeof(msg), enc, tag, dec, 0, 0);
    }

    /* Message 2 after the same key is set again needs a new IV. */
    if (err == 0) {
        PRINT_MSG("IV-gen after the same key is set again");
        err = EVP_EncryptInit_ex(ctx, NULL, NULL, key, NULL) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_IV_GEN,
                                  (int)sizeof(iv[2]), iv[2]) != 1;
    }
    for (i = 0; (err == 0) && (i < 2); i++) {
        err = memcmp(iv[2], iv[i], sizeof(iv[2])) == 0;
    }
    if (err == 0) {
        err = EVP_EncryptUpdate(ctx, NULL, &outLen, aad,
                                (int)strlen((char *)aad)) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptUpdate(ctx, enc, &outLen, msg, (int)sizeof(msg)) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptFinal_ex(ctx, enc + outLen, &outLen) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG,
                                  (int)sizeof(tag), tag) != 1;
    }
    if (err == 0) {
        err = test_aes_tag_dec(ocipher, key, iv[2], (int)sizeof(iv[2]), aad,
                               msg, (int)sizeof(msg), enc, tag, dec, 0, 0);
    }

    /* Switch to decrypt and back with no new key or IV. */
    if (err == 0) {
        PRINT_MSG("IV-gen and TLS record after decrypt init");
        err = EVP_CipherInit_ex(ctx, NULL, NULL, NULL, NULL, 0) != 1;
    }
    if (err == 0) {
        err = EVP_CipherInit_ex(ctx, NULL, NULL, NULL, NULL, 1) != 1;
    }
    if ((err == 0) && (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_IV_GEN,
            (int)sizeof(iv[3]), iv[3]) == 1)) {
        PRINT_BUFFER("IV 3", iv[3], sizeof(iv[3]));
        for (i = 0; (err == 0) && (i < 3); i++) {
            err = memcmp(iv[3], iv[i], sizeof(iv[3])) == 0;
        }
    }
    if (err == 0) {
        memset(rec, 0, sizeof(rec));
        memcpy(rec + EVP_GCM_TLS_EXPLICIT_IV_LEN, msg, sizeof(msg));
    }
    if ((err == 0) && (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_TLS1_AAD,
            EVP_AEAD_TLS1_AAD_LEN, tlsAad) == EVP_GCM_TLS_TAG_LEN) &&
            (EVP_CipherUpdate(ctx, rec, &outLen, rec, (int)sizeof(rec)) == 1)) {
        PRINT_BUFFER("Explicit IV", rec, EVP_GCM_TLS_EXPLICIT_IV_LEN);
        for (i = 0; (err == 0) && (i < 3); i++) {
            err = memcmp(rec, iv[i] + EVP_GCM_TLS_FIXED_IV_LEN,
                         EVP_GCM_TLS_EXPLICIT_IV_LEN) == 0;
        }
    }

    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(wcipher);
    EVP_CIPHER_free(ocipher);

    return err;
}

/******************************************************************************/

/* Test that OSSL_CIPHER_PARAM_AEAD_TLS1_SET_IV_INV correctly sets the
 * explicit/random portion of the IV on the decrypt side via the OSSL_PARAM
 * interface. This exercises the fix in wp_aead_set_ctx_params where the
 * parameter key comparison was corrected from AEAD_TLS1_IV_FIXED to
 * AEAD_TLS1_SET_IV_INV. */
static int test_aes_gcm_set_iv_inv_dec(const EVP_CIPHER *cipher,
    unsigned char *key, unsigned char *iv, int ivFixedLen, int ivLen,
    unsigned char *aad, unsigned char *msg, int len,
    unsigned char *enc, unsigned char *tag, unsigned char *dec)
{
    int err;
    EVP_CIPHER_CTX *ctx;
    int decLen;
    unsigned int tagLen = 16;
    OSSL_PARAM params[2];

    err = (ctx = EVP_CIPHER_CTX_new()) == NULL;
    /* Init decrypt with key. */
    if (err == 0) {
        err = EVP_DecryptInit(ctx, cipher, key, NULL) != 1;
    }
    /* Set the fixed IV portion - this also sets ivGen. */
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IV_FIXED,
                                  ivFixedLen, iv) != 1;
    }
    /* Use OSSL_PARAM AEAD_TLS1_SET_IV_INV to set the explicit/random part
     * of the IV from the encrypt side. This is the code path fixed by the
     * commit. */
    if (err == 0) {
        params[0] = OSSL_PARAM_construct_octet_string(
            OSSL_CIPHER_PARAM_AEAD_TLS1_SET_IV_INV,
            (void *)(iv + ivFixedLen), ivLen - ivFixedLen);
        params[1] = OSSL_PARAM_construct_end();
        err = EVP_CIPHER_CTX_set_params(ctx, params) != 1;
    }
    /* Set tag for verification. */
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, tagLen,
                                  (void *)tag) != 1;
    }
    /* AAD. */
    if (err == 0) {
        err = EVP_DecryptUpdate(ctx, NULL, &decLen, aad,
                                (int)strlen((char *)aad)) != 1;
    }
    /* Decrypt. */
    if (err == 0) {
        err = EVP_DecryptUpdate(ctx, dec, &decLen, enc, len) != 1;
    }
    if (err == 0) {
        err = EVP_DecryptFinal_ex(ctx, dec + decLen, &decLen) != 1;
    }
    if (err == 0 && dec != NULL && msg != NULL) {
        PRINT_BUFFER("Decrypted", dec, len);
        if (memcmp(dec, msg, len) != 0) {
            err = 1;
        }
    }

    EVP_CIPHER_CTX_free(ctx);
    return err;
}

static int test_aes_gcm_set_iv_inv(void *data, const char *cipher,
                                    int keyLen, int ivFixedLen, int ivLen)
{
    int err = 0;
    unsigned char msg[] = "Test pattern";
    unsigned char key[32];
    unsigned char iv[12];
    unsigned char aad[] = "AAD";
    unsigned char enc[sizeof(msg)];
    unsigned char tag[AES_BLOCK_SIZE];
    unsigned char dec[sizeof(msg)];
    EVP_CIPHER* ocipher;
    EVP_CIPHER* wcipher;

    (void)data;

    ocipher = EVP_CIPHER_fetch(osslLibCtx, cipher, "");
    wcipher = EVP_CIPHER_fetch(wpLibCtx, cipher, "");

    if (RAND_bytes(key, keyLen) == 0) {
        err = 1;
    }
    if (err == 0) {
        if (RAND_bytes(iv, sizeof(iv)) == 0) {
            err = 1;
        }
    }

    if (err == 0) {
        PRINT_BUFFER("Key", key, keyLen);
        PRINT_BUFFER("IV", iv, ivLen);
        PRINT_BUFFER("Message", msg, sizeof(msg));
    }

    /* Encrypt with OpenSSL using fixed IV, decrypt with wolfProvider
     * using OSSL_PARAM SET_IV_INV. */
    if (err == 0) {
        PRINT_MSG("Encrypt with OpenSSL (fixed IV)");
        err = test_aes_tag_fixed_enc(ocipher, key, iv, ivFixedLen, ivLen,
                                     aad, msg, sizeof(msg), enc, tag);
    }
    if (err == 0) {
        PRINT_MSG("Decrypt with wolfprovider (SET_IV_INV via OSSL_PARAM)");
        err = test_aes_gcm_set_iv_inv_dec(wcipher, key, iv, ivFixedLen, ivLen,
                                           aad, msg, sizeof(msg), enc, tag,
                                           dec);
    }

    /* Encrypt with wolfProvider using fixed IV, decrypt with wolfProvider
     * using OSSL_PARAM SET_IV_INV. */
    if (err == 0) {
        PRINT_MSG("Encrypt with wolfprovider (fixed IV)");
        err = test_aes_tag_fixed_enc(wcipher, key, iv, ivFixedLen, ivLen,
                                     aad, msg, sizeof(msg), enc, tag);
    }
    if (err == 0) {
        PRINT_MSG("Decrypt with wolfprovider (SET_IV_INV via OSSL_PARAM)");
        err = test_aes_gcm_set_iv_inv_dec(wcipher, key, iv, ivFixedLen, ivLen,
                                           aad, msg, sizeof(msg), enc, tag,
                                           dec);
    }

    /* Encrypt with wolfProvider using fixed IV, decrypt with OpenSSL
     * using OSSL_PARAM SET_IV_INV. */
    if (err == 0) {
        PRINT_MSG("Encrypt with wolfprovider (fixed IV)");
        err = test_aes_tag_fixed_enc(wcipher, key, iv, ivFixedLen, ivLen,
                                     aad, msg, sizeof(msg), enc, tag);
    }
    if (err == 0) {
        PRINT_MSG("Decrypt with OpenSSL (SET_IV_INV via OSSL_PARAM)");
        err = test_aes_gcm_set_iv_inv_dec(ocipher, key, iv, ivFixedLen, ivLen,
                                           aad, msg, sizeof(msg), enc, tag,
                                           dec);
    }

    EVP_CIPHER_free(wcipher);
    EVP_CIPHER_free(ocipher);

    return err;
}

int test_aes128_gcm_set_iv_inv(void *data)
{
    return test_aes_gcm_set_iv_inv(data, "AES-128-GCM", 16,
                                    EVP_GCM_TLS_FIXED_IV_LEN, 12);
}

/******************************************************************************/

/**
 * Test GCM decrypt init with key only (NULL IV), then set IV via params.
 * Without the F-175 fix, this would crash with a NULL pointer dereference
 * under WOLFSSL_AESGCM_STREAM.
 */
static int test_gcm_key_then_iv_helper(OSSL_LIB_CTX *libCtx)
{
    int err;
    EVP_CIPHER_CTX *encCtx = NULL;
    EVP_CIPHER_CTX *decCtx = NULL;
    EVP_CIPHER *cipher = NULL;
    unsigned char key[16];
    unsigned char iv[12];
    unsigned char msg[] = "GCM key-then-iv test";
    unsigned char aad[] = "additional data";
    unsigned char enc[sizeof(msg) + 16];
    unsigned char dec[sizeof(msg) + 16];
    unsigned char tag[16];
    int encLen = 0;
    int decLen = 0;
    int fLen = 0;

    RAND_bytes(key, sizeof(key));
    RAND_bytes(iv, sizeof(iv));

    err = (cipher = EVP_CIPHER_fetch(libCtx, "AES-128-GCM", "")) == NULL;

    /* Encrypt normally to produce ciphertext + tag */
    if (err == 0) {
        err = (encCtx = EVP_CIPHER_CTX_new()) == NULL;
    }
    if (err == 0) {
        err = EVP_EncryptInit(encCtx, cipher, key, iv) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptUpdate(encCtx, NULL, &encLen, aad,
            sizeof(aad)) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptUpdate(encCtx, enc, &encLen, msg,
            sizeof(msg)) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptFinal_ex(encCtx, enc + encLen, &fLen) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(encCtx, EVP_CTRL_AEAD_GET_TAG, sizeof(tag),
            tag) != 1;
    }
    EVP_CIPHER_CTX_free(encCtx);

    /* Decrypt with key-only init, then set IV separately */
    if (err == 0) {
        err = (decCtx = EVP_CIPHER_CTX_new()) == NULL;
    }
    if (err == 0) {
        /* Init with key but NULL IV */
        err = EVP_DecryptInit_ex(decCtx, cipher, NULL, key, NULL) != 1;
    }
    if (err == 0) {
        /* Set IV via ctrl */
        err = EVP_CIPHER_CTX_ctrl(decCtx, EVP_CTRL_AEAD_SET_IVLEN,
            sizeof(iv), NULL) != 1;
    }
    if (err == 0) {
        err = EVP_DecryptInit_ex(decCtx, NULL, NULL, NULL, iv) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(decCtx, EVP_CTRL_AEAD_SET_TAG, sizeof(tag),
            tag) != 1;
    }
    if (err == 0) {
        err = EVP_DecryptUpdate(decCtx, NULL, &decLen, aad,
            sizeof(aad)) != 1;
    }
    if (err == 0) {
        err = EVP_DecryptUpdate(decCtx, dec, &decLen, enc, encLen) != 1;
    }
    if (err == 0) {
        err = EVP_DecryptFinal_ex(decCtx, dec + decLen, &fLen) != 1;
    }
    if (err == 0) {
        if (decLen != (int)sizeof(msg) ||
            memcmp(dec, msg, sizeof(msg)) != 0) {
            PRINT_ERR_MSG("GCM key-then-iv decrypt mismatch");
            err = 1;
        }
    }

    EVP_CIPHER_CTX_free(decCtx);
    EVP_CIPHER_free(cipher);
    return err;
}

int test_aes128_gcm_key_then_iv(void *data)
{
    int err;

    (void)data;

    PRINT_MSG("GCM key-then-iv with OpenSSL");
    err = test_gcm_key_then_iv_helper(osslLibCtx);
    if (err == 0) {
        PRINT_MSG("GCM key-then-iv with wolfProvider");
        err = test_gcm_key_then_iv_helper(wpLibCtx);
    }

    return err;
}

#ifdef WP_TEST_AESGCM_SHORT_IV
#ifdef HAVE_FIPS
/* OpenSSL names the parameter from 3.4; the provider always has it. */
#ifdef OSSL_CIPHER_PARAM_FIPS_APPROVED_INDICATOR
    #define TEST_AESGCM_PARAM_FIPS_IND OSSL_CIPHER_PARAM_FIPS_APPROVED_INDICATOR
#else
    #define TEST_AESGCM_PARAM_FIPS_IND "fips-indicator"
#endif

/* Encrypt, then decrypt, with one IV length and check the indicator after
 * each. Without data, only the final call sets up the IV. */
static int test_aes_gcm_indicator_step(EVP_CIPHER_CTX* ctx, int ivLen,
    int withData, int expected)
{
    int err = 0;
    int enc;
    int len;
    int indicator;
    unsigned char key[16] = { 0 };
    unsigned char iv[AES_BLOCK_SIZE] = { 0 };
    unsigned char msg[] = "Test pattern";
    unsigned char ct[sizeof(msg)];
    unsigned char pt[sizeof(msg)];
    unsigned char tag[AES_BLOCK_SIZE];
    unsigned char fin[AES_BLOCK_SIZE];
    OSSL_PARAM params[2];

    params[0] = OSSL_PARAM_construct_int(TEST_AESGCM_PARAM_FIPS_IND,
        &indicator);
    params[1] = OSSL_PARAM_construct_end();

    PRINT_MSG("AES-128-GCM %d-byte IV%s reads as %s", ivLen,
        withData ? "" : ", no data", expected ? "approved" : "not approved");
    for (enc = 1; (err == 0) && (enc >= 0); enc--) {
        indicator = -1;
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, ivLen,
            NULL) != 1;
        if (err == 0) {
            err = EVP_CipherInit_ex2(ctx, NULL, key, iv, enc, NULL) != 1;
        }
        if ((err == 0) && withData) {
            err = EVP_CipherUpdate(ctx, enc ? ct : pt, &len, enc ? msg : ct,
                (int)sizeof(msg)) != 1;
        }
        if ((err == 0) && (!enc)) {
            err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG,
                (int)sizeof(tag), tag) != 1;
        }
        if (err == 0) {
            err = EVP_CipherFinal_ex(ctx, fin, &len) != 1;
        }
        if ((err == 0) && enc) {
            err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG,
                (int)sizeof(tag), tag) != 1;
        }
        if ((err == 0) && withData && (!enc) &&
                (memcmp(pt, msg, sizeof(msg)) != 0)) {
            err = 1;
        }
        if ((err == 0) && (EVP_CIPHER_CTX_get_params(ctx, params) != 1)) {
            PRINT_MSG("AES-GCM FIPS indicator not readable");
            err = 1;
        }
        if ((err == 0) && (indicator != expected)) {
            PRINT_MSG("AES-GCM FIPS indicator is %d", indicator);
            err = 1;
        }
        /* The answer belongs to the finished operation, not the next IV. */
        if (err == 0) {
            err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN,
                (ivLen < 12) ? 12 : 8, NULL) != 1;
        }
        indicator = -1;
        if ((err == 0) && ((EVP_CIPHER_CTX_get_params(ctx, params) != 1) ||
                (indicator != expected))) {
            PRINT_MSG("AES-GCM FIPS indicator changed with the IV length");
            err = 1;
        }
    }

    return err;
}

/* A new key and an IV wolfCrypt generates after a short IV read as approved
 * again. FIPS v7 keeps marking a key used with a short IV until it is reset. */
static int test_aes_gcm_indicator_iv_gen(EVP_CIPHER_CTX* ctx)
{
    int err;
    int len;
    int indicator = -1;
    unsigned char key[16] = { 0 };
    unsigned char fixed[EVP_GCM_TLS_FIXED_IV_LEN] = { 0 };
    unsigned char ivOut[EVP_GCM_TLS_EXPLICIT_IV_LEN];
    unsigned char msg[] = "Test pattern";
    unsigned char ct[sizeof(msg)];
    unsigned char fin[AES_BLOCK_SIZE];
    OSSL_PARAM params[2];

    params[0] = OSSL_PARAM_construct_int(TEST_AESGCM_PARAM_FIPS_IND,
        &indicator);
    params[1] = OSSL_PARAM_construct_end();

    err = test_aes_gcm_indicator_step(ctx, 8, 1, 0);
    if (err == 0) {
        PRINT_MSG("AES-128-GCM generated 12-byte IV reads as approved");
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12,
            NULL) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptInit_ex2(ctx, NULL, key, NULL, NULL) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IV_FIXED,
            (int)sizeof(fixed), fixed) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_IV_GEN,
            (int)sizeof(ivOut), ivOut) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptUpdate(ctx, ct, &len, msg, (int)sizeof(msg)) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptFinal_ex(ctx, fin, &len) != 1;
    }
    if ((err == 0) && ((EVP_CIPHER_CTX_get_params(ctx, params) != 1) ||
            (indicator != 1))) {
        PRINT_MSG("AES-GCM FIPS indicator is %d", indicator);
        err = 1;
    }

    return err;
}

/* A TLS record with the key of a short IV runs and reads as not approved, as
 * the module marks that key until it is set again. */
static int test_aes_gcm_indicator_tls(EVP_CIPHER* cipher)
{
    /* Encrypt, fixed IV length (-1 is the whole IV), new key, expected. */
    static const int recs[][4] = {
        { 1, -1,                       0, 0 },
        { 1, EVP_GCM_TLS_FIXED_IV_LEN, 0, 0 },
        { 0, EVP_GCM_TLS_FIXED_IV_LEN, 0, 0 },
        { 1, -1,                       1, 1 }
    };
    int err = 0;
    int i;
    int len;
    int indicator;
    unsigned char key[16] = { 0 };
    unsigned char iv[12] = { 0 };
    unsigned char aad[EVP_AEAD_TLS1_AAD_LEN] = { 0 };
    unsigned char msg[] = "Test pattern";
    unsigned char rec[EVP_GCM_TLS_EXPLICIT_IV_LEN + sizeof(msg) +
        EVP_GCM_TLS_TAG_LEN];
    unsigned char sent[sizeof(rec)];
    OSSL_PARAM params[2];
    EVP_CIPHER_CTX* ctx = NULL;

    params[0] = OSSL_PARAM_construct_int(TEST_AESGCM_PARAM_FIPS_IND,
        &indicator);
    params[1] = OSSL_PARAM_construct_end();

    aad[8]  = 23; /* Content type */
    aad[9]  = 3;  /* Protocol major version */
    aad[10] = 3;  /* Protocol minor version */

    for (i = 0; (err == 0) && (i < (int)(sizeof(recs) / sizeof(*recs)));
            i++) {
        ctx = EVP_CIPHER_CTX_new();
        if (ctx == NULL) {
            err = 1;
        }
        if (err == 0) {
            err = EVP_CipherInit_ex2(ctx, cipher, NULL, NULL, 1, NULL) != 1;
        }
        if (err == 0) {
            err = test_aes_gcm_indicator_step(ctx, 8, 1, 0);
        }
        if (err == 0) {
            PRINT_MSG("AES-128-GCM TLS %s with %s reads as %s",
                recs[i][0] ? "encrypt" : "decrypt",
                recs[i][2] ? "a new key" : "the short IV's key",
                recs[i][3] ? "approved" : "not approved");
            err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN,
                (int)sizeof(iv), NULL) != 1;
        }
        if (err == 0) {
            err = EVP_CipherInit_ex2(ctx, NULL, recs[i][2] ? key : NULL, NULL,
                recs[i][0], NULL) != 1;
        }
        if (err == 0) {
            err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IV_FIXED,
                recs[i][1], iv) != 1;
        }
        if (err == 0) {
            if (recs[i][0]) {
                memset(rec, 0, sizeof(rec));
                memcpy(rec + EVP_GCM_TLS_EXPLICIT_IV_LEN, msg, sizeof(msg));
                aad[12] = (unsigned char)(sizeof(rec) - EVP_GCM_TLS_TAG_LEN);
            }
            else {
                memcpy(rec, sent, sizeof(rec));
                aad[12] = (unsigned char)sizeof(rec);
            }
            err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_TLS1_AAD,
                EVP_AEAD_TLS1_AAD_LEN, aad) != EVP_GCM_TLS_TAG_LEN;
        }
        if (err == 0) {
            err = EVP_CipherUpdate(ctx, rec, &len, rec, (int)sizeof(rec)) != 1;
        }
        if ((err == 0) && recs[i][0]) {
            memcpy(sent, rec, sizeof(rec));
        }
        if ((err == 0) && (!recs[i][0])) {
            err = memcmp(rec + EVP_GCM_TLS_EXPLICIT_IV_LEN, msg,
                sizeof(msg)) != 0;
        }
        indicator = -1;
        if ((err == 0) && ((EVP_CIPHER_CTX_get_params(ctx, params) != 1) ||
                (indicator != recs[i][3]))) {
            PRINT_MSG("AES-GCM FIPS indicator is %d", indicator);
            err = 1;
        }
        EVP_CIPHER_CTX_free(ctx);
        ctx = NULL;
    }

    return err;
}

/* Only a GCM context lists the indicator. */
static int test_aes_gcm_indicator_gettable(const char* name, int expected)
{
    int err = 0;
    EVP_CIPHER* cipher;
    EVP_CIPHER_CTX* ctx = NULL;
    const OSSL_PARAM* p;

    PRINT_MSG("%s %s the FIPS indicator", name,
        expected ? "lists" : "does not list");
    cipher = EVP_CIPHER_fetch(wpLibCtx, name, "");
    if (cipher == NULL) {
        err = 1;
    }
    if (err == 0) {
        ctx = EVP_CIPHER_CTX_new();
        if (ctx == NULL) {
            err = 1;
        }
    }
    if (err == 0) {
        err = EVP_CipherInit_ex2(ctx, cipher, NULL, NULL, 1, NULL) != 1;
    }
    if (err == 0) {
        p = OSSL_PARAM_locate_const(EVP_CIPHER_CTX_gettable_params(ctx),
            TEST_AESGCM_PARAM_FIPS_IND);
        if ((p != NULL) != (expected != 0)) {
            err = 1;
        }
    }

    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
    return err;
}

/* The indicator follows the IV length on one reused context. */
static int test_aes_gcm_indicator(void)
{
    static const int steps[][3] = {
        { 12, 1, 1 },
        {  8, 1, 0 },
        { 12, 1, 1 },
        {  1, 1, 0 },
        { 16, 1, 1 },
        {  8, 0, 0 },
        { 12, 0, 1 }
    };
    int err = 0;
    size_t i;
    EVP_CIPHER* cipher;
    EVP_CIPHER_CTX* ctx = NULL;

    cipher = EVP_CIPHER_fetch(wpLibCtx, "AES-128-GCM", "");
    if (cipher == NULL) {
        err = 1;
    }
    if (err == 0) {
        ctx = EVP_CIPHER_CTX_new();
        if (ctx == NULL) {
            err = 1;
        }
    }
    if (err == 0) {
        err = EVP_CipherInit_ex2(ctx, cipher, NULL, NULL, 1, NULL) != 1;
    }
    for (i = 0; (err == 0) && (i < (sizeof(steps) / sizeof(*steps))); i++) {
        err = test_aes_gcm_indicator_step(ctx, steps[i][0], steps[i][1],
            steps[i][2]);
    }
    if (err == 0) {
        err = test_aes_gcm_indicator_iv_gen(ctx);
    }
    if (err == 0) {
        err = test_aes_gcm_indicator_tls(cipher);
    }

    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
    return err;
}
#endif

/*
 * AES-GCM with a 64-bit IV matches OpenSSL. FIPS v7 marks an IV under 96 bits
 * as not approved, which is not a failure.
 */
int test_aes_gcm_short_iv(void *data)
{
    int err;

    PRINT_MSG("AES-128-GCM with a 64-bit IV, against OpenSSL");
    err = test_aes_tag(data, "AES-128-GCM", 16, 8, 0, 0);
#ifdef HAVE_FIPS
    if (err == 0) {
        err = test_aes_gcm_indicator();
    }
    if (err == 0) {
        err = test_aes_gcm_indicator_gettable("AES-128-GCM", 1);
    }
#ifdef WP_HAVE_AESCCM
    if (err == 0) {
        err = test_aes_gcm_indicator_gettable("AES-128-CCM", 0);
    }
#endif
#endif

    return err;
}
#endif

/*
 * GCM streaming decryption with a tampered authentication tag.
 * Verifies that DecryptFinal correctly rejects a forged tag.
 */
static int test_aes_gcm_bad_tag_helper(OSSL_LIB_CTX *libCtx,
    const char *cipherName, int keyLen)
{
    int err = 0;
    EVP_CIPHER *cipher = NULL;
    EVP_CIPHER_CTX *ctx = NULL;
    unsigned char key[32];
    unsigned char iv[12];
    unsigned char aad[] = "additional data";
    unsigned char pt[] = "GCM plaintext for tag test";
    int ptLen = (int)(sizeof(pt) - 1);
    unsigned char ct[64];
    unsigned char tag[16];
    unsigned char dec[64];
    int outLen = 0, fLen = 0;

    memset(key, 0xAA, keyLen);
    memset(iv, 0xBB, sizeof(iv));

    cipher = EVP_CIPHER_fetch(libCtx, cipherName, "");
    if (cipher == NULL) {
        err = 1;
    }

    /* Encrypt */
    if (err == 0) {
        ctx = EVP_CIPHER_CTX_new();
        if (ctx == NULL)
            err = 1;
    }
    if (err == 0) {
        err = EVP_EncryptInit_ex(ctx, cipher, NULL, key, iv) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptUpdate(ctx, NULL, &outLen, aad,
                                (int)(sizeof(aad) - 1)) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptUpdate(ctx, ct, &outLen, pt, ptLen) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptFinal_ex(ctx, ct + outLen, &fLen) != 1;
        outLen += fLen;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag) != 1;
    }
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;

    /* Tamper with the tag */
    if (err == 0) {
        tag[0] ^= 0x01;
    }

    /* Decrypt with tampered tag -- must fail at DecryptFinal */
    if (err == 0) {
        ctx = EVP_CIPHER_CTX_new();
        if (ctx == NULL)
            err = 1;
    }
    if (err == 0) {
        err = EVP_DecryptInit_ex(ctx, cipher, NULL, key, iv) != 1;
    }
    if (err == 0) {
        err = EVP_DecryptUpdate(ctx, NULL, &fLen, aad,
                                (int)(sizeof(aad) - 1)) != 1;
    }
    if (err == 0) {
        err = EVP_DecryptUpdate(ctx, dec, &fLen, ct, outLen) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, tag) != 1;
    }
    if (err == 0) {
        int ret = EVP_DecryptFinal_ex(ctx, dec + fLen, &fLen);
        if (ret == 1) {
            PRINT_ERR_MSG("%s bad-tag: DecryptFinal should have failed",
                          cipherName);
            err = 1;
        }
    }

    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
    return err;
}

int test_aes_gcm_bad_tag(void *data)
{
    int err = 0;

    (void)data;

    PRINT_MSG("AES-128-GCM streaming decryption with tampered tag");
    err = test_aes_gcm_bad_tag_helper(wpLibCtx, "AES-128-GCM", 16);
    if (err == 0) {
        PRINT_MSG("AES-256-GCM streaming decryption with tampered tag");
        err = test_aes_gcm_bad_tag_helper(wpLibCtx, "AES-256-GCM", 32);
    }

    return err;
}

/******************************************************************************/

int test_aes_gcm_decrypt_ctx_reuse(void *data)
{
    int err = 0;
    EVP_CIPHER *cipher = NULL;
    EVP_CIPHER_CTX *ctx = NULL;
    unsigned char key[16];
    unsigned char iv[12];
    unsigned char aad[] = "additional data";
    unsigned char pt[] = "GCM plaintext for reuse test";
    int ptLen = (int)(sizeof(pt) - 1);
    unsigned char ct[64];
    unsigned char tag[16];
    unsigned char dec[64];
    int outLen = 0, fLen = 0;
    int decLen = 0, decFinal = 0;

    (void)data;

    memset(key, 0xAA, sizeof(key));
    memset(iv, 0xBB, sizeof(iv));

    cipher = EVP_CIPHER_fetch(wpLibCtx, "AES-128-GCM", "");
    err = cipher == NULL;

    if (err == 0) {
        err = (ctx = EVP_CIPHER_CTX_new()) == NULL;
    }
    if (err == 0) {
        err = EVP_EncryptInit_ex(ctx, cipher, NULL, key, iv) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptUpdate(ctx, NULL, &outLen, aad,
                                (int)(sizeof(aad) - 1)) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptUpdate(ctx, ct, &outLen, pt, ptLen) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptFinal_ex(ctx, ct + outLen, &fLen) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag) != 1;
    }

    /* Run a decrypt that does not authenticate on this context. */
    if (err == 0) {
        tag[0] ^= 0x01;
        err = EVP_DecryptInit_ex(ctx, cipher, NULL, key, iv) != 1;
    }
    if (err == 0) {
        err = EVP_DecryptUpdate(ctx, NULL, &fLen, aad,
                                (int)(sizeof(aad) - 1)) != 1;
    }
    if (err == 0) {
        err = EVP_DecryptUpdate(ctx, dec, &fLen, ct, outLen) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, tag) != 1;
    }
    if (err == 0) {
        err = EVP_DecryptFinal_ex(ctx, dec + fLen, &fLen) == 1;
    }

    /* Reinitialize the same context (reusing the provider state, cipher NULL)
     * and decrypt again. The context must remain usable. */
    if (err == 0) {
        tag[0] ^= 0x01;
        err = EVP_DecryptInit_ex(ctx, NULL, NULL, key, iv) != 1;
    }
    if (err == 0) {
        err = EVP_DecryptUpdate(ctx, NULL, &decLen, aad,
                                (int)(sizeof(aad) - 1)) != 1;
    }
    if (err == 0) {
        /* Clear so the plaintext check cannot pass on stale data. */
        memset(dec, 0, sizeof(dec));
        err = EVP_DecryptUpdate(ctx, dec, &decLen, ct, outLen) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, tag) != 1;
    }
    if (err == 0) {
        err = EVP_DecryptFinal_ex(ctx, dec + decLen, &decFinal) != 1;
    }
    if (err == 0) {
        err = (decLen + decFinal != ptLen) || (memcmp(dec, pt, ptLen) != 0);
        if (err) {
            PRINT_MSG("Reinitialized context did not decrypt correctly");
        }
    }

    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);

    return err;
}


/* A GCM IV shorter than the explicit nonce has no invocation field to
 * advance; generating a nonce must fail cleanly rather than write out of
 * bounds. */
int test_aes_gcm_iv_gen_short(void *data)
{
    int err = 0;
    EVP_CIPHER *cipher = NULL;
    EVP_CIPHER_CTX *ctx = NULL;
    unsigned char key[16];
    unsigned char fixed[4];
    unsigned char out[16];

    (void)data;

    memset(key, 0xAA, sizeof(key));
    memset(fixed, 0xBB, sizeof(fixed));

    cipher = EVP_CIPHER_fetch(wpLibCtx, "AES-128-GCM", "");
    err = cipher == NULL;

    if (err == 0) {
        err = (ctx = EVP_CIPHER_CTX_new()) == NULL;
    }
    if (err == 0) {
        err = EVP_EncryptInit_ex(ctx, cipher, NULL, NULL, NULL) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN,
                                  (int)sizeof(fixed), NULL) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptInit_ex(ctx, NULL, NULL, key, NULL) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IV_FIXED, -1,
                                  fixed) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_IV_GEN,
                                  (int)sizeof(out), out) == 1;
        if (err) {
            PRINT_MSG("IV generation with short IV length should have failed");
        }
    }

    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);

    return err;
}

int test_aes_gcm_encrypt_partial_reuse_no_iv(void *data)
{
    int err = 0;
    EVP_CIPHER *cipher = NULL;
    EVP_CIPHER_CTX *ctx = NULL;
    unsigned char key[16];
    unsigned char iv[12];
    unsigned char iv2[12];
    unsigned char aad[] = "additional data";
    unsigned char pt[] = "GCM plaintext for partial reuse test";
    int ptLen = (int)(sizeof(pt) - 1);
    unsigned char ct[64];
    int outLen = 0, fLen = 0;

    (void)data;

    memset(key, 0xAA, sizeof(key));
    memset(iv, 0xBB, sizeof(iv));
    memset(iv2, 0xCC, sizeof(iv2));

    cipher = EVP_CIPHER_fetch(wpLibCtx, "AES-128-GCM", "");
    err = cipher == NULL;

    if (err == 0) {
        err = (ctx = EVP_CIPHER_CTX_new()) == NULL;
    }
    if (err == 0) {
        err = EVP_EncryptInit_ex(ctx, cipher, NULL, key, iv) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptUpdate(ctx, NULL, &outLen, aad,
                                (int)(sizeof(aad) - 1)) != 1;
    }
    /* Emit ciphertext, then abandon the operation without finalizing. */
    if (err == 0) {
        err = EVP_EncryptUpdate(ctx, ct, &outLen, pt, ptLen) != 1;
    }
    /* Re-init the same context without a fresh IV. */
    if (err == 0) {
        err = EVP_EncryptInit_ex(ctx, NULL, NULL, NULL, NULL) != 1;
    }
    /* Encrypting again must be rejected: it would repeat the nonce. */
    if (err == 0) {
        int r = EVP_EncryptUpdate(ctx, ct, &outLen, pt, ptLen);
        if (r == 1) {
            r = EVP_EncryptFinal_ex(ctx, ct + outLen, &fLen);
        }
        err = (r == 1);
        if (err) {
            PRINT_MSG("GCM reused the nonce after partial-op reinit");
        }
    }
    /* A fresh IV restores normal operation. */
    if (err == 0) {
        err = EVP_EncryptInit_ex(ctx, NULL, NULL, NULL, iv2) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptUpdate(ctx, ct, &outLen, pt, ptLen) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptFinal_ex(ctx, ct + outLen, &fLen) != 1;
    }

    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);

    return err;
}

int test_aes_gcm_encrypt_reuse_no_iv(void *data)
{
    int err = 0;
    EVP_CIPHER *cipher = NULL;
    EVP_CIPHER_CTX *ctx = NULL;
    unsigned char key[16];
    unsigned char iv[12];
    unsigned char iv2[12];
    unsigned char aad[] = "additional data";
    unsigned char pt[] = "GCM plaintext for reuse-no-iv test";
    int ptLen = (int)(sizeof(pt) - 1);
    unsigned char ct[64];
    unsigned char tag[16];
    int outLen = 0, fLen = 0;

    (void)data;

    memset(key, 0xAA, sizeof(key));
    memset(iv, 0xBB, sizeof(iv));
    memset(iv2, 0xCC, sizeof(iv2));

    cipher = EVP_CIPHER_fetch(wpLibCtx, "AES-128-GCM", "");
    err = cipher == NULL;

    if (err == 0) {
        err = (ctx = EVP_CIPHER_CTX_new()) == NULL;
    }
    if (err == 0) {
        err = EVP_EncryptInit_ex(ctx, cipher, NULL, key, iv) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptUpdate(ctx, NULL, &outLen, aad,
                                (int)(sizeof(aad) - 1)) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptUpdate(ctx, ct, &outLen, pt, ptLen) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptFinal_ex(ctx, ct + outLen, &fLen) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag) != 1;
    }
    /* Re-init on the same context without supplying a fresh IV. */
    if (err == 0) {
        err = EVP_EncryptInit_ex(ctx, NULL, NULL, NULL, NULL) != 1;
    }
    /* A second encrypt must be rejected: it would repeat the nonce. */
    if (err == 0) {
        int r = EVP_EncryptUpdate(ctx, ct, &outLen, pt, ptLen);
        if (r == 1) {
            r = EVP_EncryptFinal_ex(ctx, ct + outLen, &fLen);
        }
        err = (r == 1);
        if (err) {
            PRINT_MSG("GCM encrypt reused the nonce without a fresh IV");
        }
    }
    /* Re-init WITH a fresh IV must restore normal operation. */
    if (err == 0) {
        err = EVP_EncryptInit_ex(ctx, NULL, NULL, NULL, iv2) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptUpdate(ctx, ct, &outLen, pt, ptLen) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptFinal_ex(ctx, ct + outLen, &fLen) != 1;
    }

    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);

    return err;
}

int test_aes_gcm_reuse_tag_bypass(void *data)
{
    int err = 0;
    EVP_CIPHER *cipher = NULL;
    EVP_CIPHER_CTX *ctx = NULL;
    unsigned char key[16];
    unsigned char iv[12];
    unsigned char aad[] = "additional data";
    unsigned char pt[] = "GCM plaintext for bypass test";
    int ptLen = (int)(sizeof(pt) - 1);
    unsigned char ct[64];
    unsigned char dec[64];
    unsigned char forged[16];
    int outLen = 0, fLen = 0;
    int decLen = 0;

    (void)data;

    memset(key, 0xAA, sizeof(key));
    memset(iv, 0xBB, sizeof(iv));
    memset(forged, 0x00, sizeof(forged));

    cipher = EVP_CIPHER_fetch(wpLibCtx, "AES-128-GCM", "");
    err = cipher == NULL;

    if (err == 0) {
        err = (ctx = EVP_CIPHER_CTX_new()) == NULL;
    }
    /* Encrypt and deliberately never fetch the tag, leaving the internal
     * tag-available flag set on the context. */
    if (err == 0) {
        err = EVP_EncryptInit_ex(ctx, cipher, NULL, key, iv) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptUpdate(ctx, NULL, &outLen, aad,
                                (int)(sizeof(aad) - 1)) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptUpdate(ctx, ct, &outLen, pt, ptLen) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptFinal_ex(ctx, ct + outLen, &fLen) != 1;
    }
    /* Reuse the same context to decrypt the record with a forged tag. A stale
     * tag-available flag must not skip authentication. */
    if (err == 0) {
        err = EVP_DecryptInit_ex(ctx, NULL, NULL, key, iv) != 1;
    }
    if (err == 0) {
        err = EVP_DecryptUpdate(ctx, NULL, &decLen, aad,
                                (int)(sizeof(aad) - 1)) != 1;
    }
    if (err == 0) {
        err = EVP_DecryptUpdate(ctx, dec, &decLen, ct, outLen) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, forged) != 1;
    }
    if (err == 0) {
        /* Forged tag: finalisation must fail, not silently succeed. */
        err = EVP_DecryptFinal_ex(ctx, dec + decLen, &fLen) == 1;
        if (err) {
            PRINT_MSG("Forged tag accepted after context reuse (bypass)");
        }
    }

    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);

    return err;
}

int test_aes_gcm_set_iv_inv_short(void *data)
{
    int err = 0;
    EVP_CIPHER *cipher = NULL;
    EVP_CIPHER_CTX *ctx = NULL;
    unsigned char key[16];
    unsigned char fixed[4];
    unsigned char inv[8];

    (void)data;

    memset(key, 0xAA, sizeof(key));
    memset(fixed, 0xBB, sizeof(fixed));
    memset(inv, 0xCC, sizeof(inv));

    cipher = EVP_CIPHER_fetch(wpLibCtx, "AES-128-GCM", "");
    err = cipher == NULL;

    if (err == 0) {
        err = (ctx = EVP_CIPHER_CTX_new()) == NULL;
    }
    if (err == 0) {
        err = EVP_DecryptInit_ex(ctx, cipher, NULL, NULL, NULL) != 1;
    }
    /* An IV shorter than the invocation field must reject SET_IV_INV, which
     * would otherwise underflow ctx->iv + ctx->ivLen - inLen. */
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN,
                                  (int)sizeof(fixed), NULL) != 1;
    }
    if (err == 0) {
        err = EVP_DecryptInit_ex(ctx, NULL, NULL, key, NULL) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IV_FIXED, -1,
                                  fixed) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IV_INV,
                                  (int)sizeof(inv), inv) == 1;
        if (err) {
            PRINT_MSG("SET_IV_INV with short IV length should have failed");
        }
    }

    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);

    return err;
}

static int test_aes_gcm_tls_iv_fixed_oversized_helper(OSSL_LIB_CTX *libCtx,
    const char *cipherName, int keyLen)
{
    int err;
    EVP_CIPHER *cipher = NULL;
    EVP_CIPHER_CTX *ctx = NULL;
    unsigned char key[32];
    /* ivLen (12, the GCM default) + EVP_GCM_TLS_EXPLICIT_IV_LEN (8) = 20: */
    unsigned char iv[20];

    memset(key, 0xCC, keyLen);
    memset(iv, 0xDD, sizeof(iv));

    cipher = EVP_CIPHER_fetch(libCtx, cipherName, "");
    err = cipher == NULL;

    if (err == 0) {
        ctx = EVP_CIPHER_CTX_new();
        err = ctx == NULL;
    }
    if (err == 0) {
        err = EVP_DecryptInit_ex(ctx, cipher, NULL, key, NULL) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IV_FIXED,
            EVP_GCM_TLS_FIXED_IV_LEN, iv) != 1;
    }
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;

    if (err == 0) {
        ctx = EVP_CIPHER_CTX_new();
        err = ctx == NULL;
    }
    if (err == 0) {
        err = EVP_DecryptInit_ex(ctx, cipher, NULL, key, NULL) != 1;
    }
    if (err == 0) {
        int ivLen = EVP_GCM_TLS_FIXED_IV_LEN + EVP_GCM_TLS_EXPLICIT_IV_LEN;
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IV_FIXED,
                ivLen, iv) == 1) {
            PRINT_ERR_MSG("%s: EVP_CTRL_GCM_SET_IV_FIXED incorrectly "
                          "accepted a fixed IV length (%d) equal to the "
                          "IV length, leaving no room for the explicit "
                          "field", cipherName, ivLen);
            err = 1;
        }
    }
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;

    /* Oversized fixed len (> ctx->ivLen, default 12) must be rejected. */
    if (err == 0) {
        ctx = EVP_CIPHER_CTX_new();
        err = ctx == NULL;
    }
    if (err == 0) {
        err = EVP_DecryptInit_ex(ctx, cipher, NULL, key, NULL) != 1;
    }
    if (err == 0) {
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IV_FIXED,
                (int)sizeof(iv), iv) == 1) {
            PRINT_ERR_MSG("%s: EVP_CTRL_GCM_SET_IV_FIXED incorrectly "
                          "accepted a fixed IV length (%d) larger than "
                          "the IV length", cipherName, (int)sizeof(iv));
            err = 1;
        }
    }

    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
    return err;
}

int test_aes_gcm_tls_iv_fixed_oversized(void *data)
{
    int err;

    (void)data;

    PRINT_MSG("AES-128-GCM TLS1 fixed-IV length boundary rejection");
    err = test_aes_gcm_tls_iv_fixed_oversized_helper(wpLibCtx,
        "AES-128-GCM", 16);
    if (err == 0) {
        PRINT_MSG("AES-256-GCM TLS1 fixed-IV length boundary rejection");
        err = test_aes_gcm_tls_iv_fixed_oversized_helper(wpLibCtx,
            "AES-256-GCM", 32);
    }

    return err;
}

int test_aes_gcm_key_no_iv(void *data)
{
    int err = 0;

    (void)data;

    PRINT_MSG("AES-128-GCM: encrypt without IV must be rejected");
    err = test_aes_aead_encrypt_key_no_iv(wpLibCtx, "AES-128-GCM", 16, 0, 0);
    if (err == 0) {
        PRINT_MSG("AES-192-GCM: encrypt without IV must be rejected");
        err = test_aes_aead_encrypt_key_no_iv(wpLibCtx, "AES-192-GCM", 24, 0, 0);
    }
    if (err == 0) {
        PRINT_MSG("AES-256-GCM: encrypt without IV must be rejected");
        err = test_aes_aead_encrypt_key_no_iv(wpLibCtx, "AES-256-GCM", 32, 0, 0);
    }
    if (err == 0) {
        PRINT_MSG("AES-128-GCM: decrypt without IV must be rejected");
        err = test_aes_aead_decrypt_key_no_iv(wpLibCtx, "AES-128-GCM", 16, 0, 0);
    }
    if (err == 0) {
        PRINT_MSG("AES-192-GCM: decrypt without IV must be rejected");
        err = test_aes_aead_decrypt_key_no_iv(wpLibCtx, "AES-192-GCM", 24, 0, 0);
    }
    if (err == 0) {
        PRINT_MSG("AES-256-GCM: decrypt without IV must be rejected");
        err = test_aes_aead_decrypt_key_no_iv(wpLibCtx, "AES-256-GCM", 32, 0, 0);
    }

    return err;
}

/*
 * Test that GCM tag lengths are validated against the NIST SP 800-38D table.
 */
static int test_aes_gcm_tag_len_helper(OSSL_LIB_CTX *libCtx,
    const char *cipherName)
{
    int err;
    int i;
    EVP_CIPHER *cipher = NULL;
    EVP_CIPHER_CTX *ctx = NULL;
    unsigned char tag[16];
    static const int invalidLen[] = { 1, 2, 3, 5, 6, 7 };
    static const int validLen[] = { 4, 8, 12, 13, 14, 15, 16 };
    int numInvalid = (int)(sizeof(invalidLen) / sizeof(invalidLen[0]));
    int numValid = (int)(sizeof(validLen) / sizeof(validLen[0]));

    memset(tag, 0, sizeof(tag));

    cipher = EVP_CIPHER_fetch(libCtx, cipherName, "");
    err = cipher == NULL;

    for (i = 0; (err == 0) && (i < numInvalid); i++) {
        ctx = EVP_CIPHER_CTX_new();
        err = ctx == NULL;
        if (err == 0) {
            err = EVP_DecryptInit(ctx, cipher, NULL, NULL) != 1;
        }
        if ((err == 0) &&
                EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, invalidLen[i],
                                    tag) == 1) {
            PRINT_ERR_MSG("%s: EVP_CTRL_AEAD_SET_TAG incorrectly accepted "
                          "tag length %d", cipherName, invalidLen[i]);
            err = 1;
        }
        EVP_CIPHER_CTX_free(ctx);
        ctx = NULL;
    }

    for (i = 0; (err == 0) && (i < numValid); i++) {
        ctx = EVP_CIPHER_CTX_new();
        err = ctx == NULL;
        if (err == 0) {
            err = EVP_DecryptInit(ctx, cipher, NULL, NULL) != 1;
        }
        if ((err == 0) &&
                EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, validLen[i],
                                    tag) != 1) {
            PRINT_ERR_MSG("%s: EVP_CTRL_AEAD_SET_TAG incorrectly rejected "
                          "tag length %d", cipherName, validLen[i]);
            err = 1;
        }
        EVP_CIPHER_CTX_free(ctx);
        ctx = NULL;
    }

    /* Get-tag (encrypt) path, after a normal encrypt, EVP_CTRL_AEAD_GET_TAG
     * must reject tag lengths outside the allowed set and accept allowed ones,
     * mirroring the set-tag validation above. */
    if (err == 0) {
        unsigned char key[32];
        unsigned char iv[12];
        unsigned char aad[16];
        unsigned char msg[32];
        unsigned char enc[32];
        int encLen;

        memset(key, 0, sizeof(key));
        memset(iv, 0, sizeof(iv));
        memset(aad, 0, sizeof(aad));
        memset(msg, 0, sizeof(msg));

        ctx = EVP_CIPHER_CTX_new();
        err = ctx == NULL;
        if (err == 0) {
            err = EVP_EncryptInit(ctx, cipher, key, iv) != 1;
        }
        if (err == 0) {
            err = EVP_EncryptUpdate(ctx, NULL, &encLen, aad,
                                    (int)sizeof(aad)) != 1;
        }
        if (err == 0) {
            err = EVP_EncryptUpdate(ctx, enc, &encLen, msg,
                                    (int)sizeof(msg)) != 1;
        }
        if (err == 0) {
            err = EVP_EncryptFinal_ex(ctx, enc + encLen, &encLen) != 1;
        }
        for (i = 0; (err == 0) && (i < numInvalid); i++) {
            if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, invalidLen[i],
                                    tag) == 1) {
                PRINT_ERR_MSG("%s: EVP_CTRL_AEAD_GET_TAG incorrectly accepted "
                              "tag length %d", cipherName, invalidLen[i]);
                err = 1;
            }
        }
        for (i = 0; (err == 0) && (i < numValid); i++) {
            if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, validLen[i],
                                    tag) != 1) {
                PRINT_ERR_MSG("%s: EVP_CTRL_AEAD_GET_TAG incorrectly rejected "
                              "tag length %d", cipherName, validLen[i]);
                err = 1;
            }
        }
        EVP_CIPHER_CTX_free(ctx);
        ctx = NULL;
    }

    EVP_CIPHER_free(cipher);
    return err;
}

int test_aes_gcm_tag_len_undersized(void *data)
{
    int err;

    (void)data;

    PRINT_MSG("AES-128-GCM tag length validation");
    err = test_aes_gcm_tag_len_helper(wpLibCtx, "AES-128-GCM");
    if (err == 0) {
        PRINT_MSG("AES-256-GCM tag length validation");
        err = test_aes_gcm_tag_len_helper(wpLibCtx, "AES-256-GCM");
    }

    return err;
}

int test_aes_gcm_stream_key_no_iv(void *data)
{
    int err = 0;

    (void)data;

    PRINT_MSG("AES-128-GCM: streaming encrypt without IV must be rejected");
    err = test_aes_aead_encrypt_key_no_iv(wpLibCtx, "AES-128-GCM", 16, 0, 8);
    if (err == 0) {
        PRINT_MSG("AES-192-GCM: streaming encrypt without IV must be rejected");
        err = test_aes_aead_encrypt_key_no_iv(wpLibCtx, "AES-192-GCM", 24, 0, 8);
    }
    if (err == 0) {
        PRINT_MSG("AES-256-GCM: streaming encrypt without IV must be rejected");
        err = test_aes_aead_encrypt_key_no_iv(wpLibCtx, "AES-256-GCM", 32, 0, 8);
    }
    if (err == 0) {
        PRINT_MSG("AES-128-GCM: streaming decrypt without IV must be rejected");
        err = test_aes_aead_decrypt_key_no_iv(wpLibCtx, "AES-128-GCM", 16, 0, 8);
    }
    if (err == 0) {
        PRINT_MSG("AES-192-GCM: streaming decrypt without IV must be rejected");
        err = test_aes_aead_decrypt_key_no_iv(wpLibCtx, "AES-192-GCM", 24, 0, 8);
    }
    if (err == 0) {
        PRINT_MSG("AES-256-GCM: streaming decrypt without IV must be rejected");
        err = test_aes_aead_decrypt_key_no_iv(wpLibCtx, "AES-256-GCM", 32, 0, 8);
    }

    return err;
}

/*
 * GCM encrypt/decrypt with a key but no IV that goes straight to final without
 * any update call must be rejected.
 */
static int test_aes_gcm_final_no_update_no_iv_helper(OSSL_LIB_CTX *libCtx,
    const char *cipherName, int keyLen)
{
    int err = 0;
    EVP_CIPHER *cipher = NULL;
    EVP_CIPHER_CTX *ctx = NULL;
    unsigned char key[32];
    unsigned char out[16];
    unsigned char tag[16];
    int fLen = 0;

    memset(key, 0x42, keyLen);
    memset(out, 0, sizeof(out));
    memset(tag, 0x00, sizeof(tag));

    cipher = EVP_CIPHER_fetch(libCtx, cipherName, "");
    if (cipher == NULL) {
        err = 1;
    }

    /* Encrypt: key supplied, IV deliberately omitted, no update. */
    if (err == 0) {
        ctx = EVP_CIPHER_CTX_new();
        if (ctx == NULL)
            err = 1;
    }
    if (err == 0) {
        if (EVP_EncryptInit_ex(ctx, cipher, NULL, key, NULL) != 1)
            err = 1;
    }
    if (err == 0) {
        if (EVP_EncryptFinal_ex(ctx, out, &fLen) == 1) {
            PRINT_ERR_MSG("%s: encrypt final without IV/update succeeded",
                          cipherName);
            err = 1;
        }
    }
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;

    /* Decrypt: key supplied, IV deliberately omitted, no update. */
    if (err == 0) {
        ctx = EVP_CIPHER_CTX_new();
        if (ctx == NULL)
            err = 1;
    }
    if (err == 0) {
        if (EVP_DecryptInit_ex(ctx, cipher, NULL, key, NULL) != 1)
            err = 1;
    }
    /* Supply a tag so the decrypt path reaches the IV guard rather than being
     * rejected earlier for a missing tag. */
    if (err == 0) {
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, (int)sizeof(tag),
                tag) != 1)
            err = 1;
    }
    if (err == 0) {
        if (EVP_DecryptFinal_ex(ctx, out, &fLen) == 1) {
            PRINT_ERR_MSG("%s: decrypt final without IV/update succeeded",
                          cipherName);
            err = 1;
        }
    }
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;

    EVP_CIPHER_free(cipher);
    return err;
}

int test_aes_gcm_final_no_update_no_iv(void *data)
{
    int err = 0;

    (void)data;

    PRINT_MSG("AES-128-GCM: final without IV/update must be rejected");
    err = test_aes_gcm_final_no_update_no_iv_helper(wpLibCtx, "AES-128-GCM", 16);
    if (err == 0) {
        PRINT_MSG("AES-192-GCM: final without IV/update must be rejected");
        err = test_aes_gcm_final_no_update_no_iv_helper(wpLibCtx, "AES-192-GCM",
            24);
    }
    if (err == 0) {
        PRINT_MSG("AES-256-GCM: final without IV/update must be rejected");
        err = test_aes_gcm_final_no_update_no_iv_helper(wpLibCtx, "AES-256-GCM",
            32);
    }

    return err;
}

#ifndef WOLFSSL_AESGCM_STREAM

static int test_aes_gcm_single_init(EVP_CIPHER_CTX *ctx, EVP_CIPHER *cipher,
    int enc, unsigned char *key, unsigned char *iv, unsigned char *aad,
    int aadLen)
{
    OSSL_PARAM params[2];
    int on = 1;
    int len = 0;

    params[0] = OSSL_PARAM_construct_int(WP_PARAM_GCM_SINGLE_UPDATE, &on);
    params[1] = OSSL_PARAM_construct_end();

    return (EVP_CipherInit_ex(ctx, cipher, NULL, key, iv, enc) == 1) &&
           (EVP_CIPHER_CTX_set_params(ctx, params) == 1) &&
           (EVP_CipherUpdate(ctx, NULL, &len, aad, aadLen) == 1);
}

static EVP_CIPHER_CTX *test_aes_gcm_single_ctx(EVP_CIPHER *cipher, int enc,
    unsigned char *key, unsigned char *iv, unsigned char *aad, int aadLen)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();

    if ((ctx != NULL) &&
        !test_aes_gcm_single_init(ctx, cipher, enc, key, iv, aad, aadLen)) {
        EVP_CIPHER_CTX_free(ctx);
        ctx = NULL;
    }
    return ctx;
}

static int test_aes_gcm_single_dec(EVP_CIPHER *cipher, unsigned char *key,
    unsigned char *iv, unsigned char *aad, int aadLen, unsigned char *ct,
    int len, unsigned char *tag, unsigned char *pt)
{
    EVP_CIPHER_CTX *ctx;
    unsigned char dec[64];
    int decLen = 0, fLen = 0;
    int ok;

    ctx = test_aes_gcm_single_ctx(cipher, 0, key, iv, aad, aadLen);
    ok = (ctx != NULL) &&
         (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, tag) == 1) &&
         (EVP_DecryptUpdate(ctx, dec, &decLen, ct, len) == 1) &&
         (EVP_DecryptFinal_ex(ctx, dec + decLen, &fLen) == 1) &&
         (memcmp(dec, pt, len) == 0);
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

int test_aes_gcm_single_update(void *data)
{
    int err;
    EVP_CIPHER *ossl;
    EVP_CIPHER *wp;
    EVP_CIPHER_CTX *ctx = NULL;
    unsigned char key[16];
    unsigned char iv[12];
    unsigned char aad[] = "additional data";
    int aadLen = (int)(sizeof(aad) - 1);
    unsigned char pt[] = "GCM plaintext for single update test";
    int ptLen = (int)(sizeof(pt) - 1);
    unsigned char refCt[64];
    unsigned char refTag[16];
    unsigned char emptyTag[16];
    unsigned char ct[64];
    unsigned char tag[16];
    int len = 0, fLen = 0;

    (void)data;

    memset(key, 0xAA, sizeof(key));
    memset(iv, 0xBB, sizeof(iv));

    ossl = EVP_CIPHER_fetch(osslLibCtx, "AES-128-GCM", "");
    wp = EVP_CIPHER_fetch(wpLibCtx, "AES-128-GCM", "");
    err = (ossl == NULL) || (wp == NULL);
    if (err == 0) {
        err = test_aes_tag_enc(ossl, key, iv, sizeof(iv), aad, pt, ptLen,
                               refCt, refTag, 0, 0);
    }
    if (err == 0) {
        err = test_aes_tag_enc(ossl, key, iv, sizeof(iv), aad, pt, 0, ct,
                               emptyTag, 0, 0);
    }

    if (err == 0) {
        PRINT_MSG("Single-update encrypt matches OpenSSL");
        ctx = test_aes_gcm_single_ctx(wp, 1, key, iv, aad, aadLen);
        err = (ctx == NULL) ||
              (EVP_EncryptUpdate(ctx, ct, &len, pt, ptLen) != 1) ||
              (EVP_EncryptFinal_ex(ctx, ct + len, &fLen) != 1) ||
              (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag) != 1) ||
              (memcmp(ct, refCt, ptLen) != 0) || (memcmp(tag, refTag, 16) != 0);
    }
    if (err == 0) {
        /* The reused context still holds the computed tag. */
        PRINT_MSG("Single-update decrypt rejects a missing tag");
        err = !test_aes_gcm_single_init(ctx, NULL, 0, key, iv, aad, aadLen) ||
              (EVP_DecryptUpdate(ctx, ct, &len, refCt, ptLen) == 1);
    }
    EVP_CIPHER_CTX_free(ctx);
    if (err == 0) {
        PRINT_MSG("Single-update rejects a second payload Update");
        ctx = test_aes_gcm_single_ctx(wp, 1, key, iv, aad, aadLen);
        err = (ctx == NULL) ||
              (EVP_EncryptUpdate(ctx, ct, &len, pt, 16) != 1) ||
              (EVP_EncryptUpdate(ctx, ct + 16, &len, pt + 16,
                                 ptLen - 16) == 1);
        EVP_CIPHER_CTX_free(ctx);
    }
    if (err == 0) {
        PRINT_MSG("Single-update empty Final matches OpenSSL");
        ctx = test_aes_gcm_single_ctx(wp, 1, key, iv, aad, aadLen);
        err = (ctx == NULL) ||
              (EVP_EncryptFinal_ex(ctx, ct, &fLen) != 1) || (fLen != 0) ||
              (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag) != 1) ||
              (memcmp(tag, emptyTag, 16) != 0);
        EVP_CIPHER_CTX_free(ctx);
    }
    if (err == 0) {
        PRINT_MSG("Single-update decrypt with early tag");
        err = !test_aes_gcm_single_dec(wp, key, iv, aad, aadLen, refCt, ptLen,
                                       refTag, pt);
    }
    if (err == 0) {
        PRINT_MSG("Single-update decrypt rejects a bad tag");
        refTag[0] ^= 0x01;
        err = test_aes_gcm_single_dec(wp, key, iv, aad, aadLen, refCt, ptLen,
                                      refTag, pt);
    }

    EVP_CIPHER_free(wp);
    EVP_CIPHER_free(ossl);
    return err;
}

#endif /* !WOLFSSL_AESGCM_STREAM */

#endif /* WP_HAVE_AESGCM */

#if defined(WP_HAVE_AESGCM) || defined(WP_HAVE_AESCCM)
static const unsigned char aead_copy_iv[12] = { 1, 2, 3 };
static const unsigned char aead_copy_aad[] = "aad";

static EVP_CIPHER_CTX *aead_base(EVP_CIPHER *cipher, int enc, int ccm,
    const unsigned char *key)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();

    if (ctx != NULL && (EVP_CipherInit_ex(ctx, cipher, NULL, NULL, NULL,
            enc) != 1 ||
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) != 1 ||
            (ccm && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16,
                NULL) != 1) ||
            EVP_CipherInit_ex(ctx, NULL, NULL, key, NULL, enc) != 1)) {
        EVP_CIPHER_CTX_free(ctx);
        ctx = NULL;
    }
    return ctx;
}

/* pyca/cryptography copies a keyed base context for every operation. */
static int aead_copy_op(EVP_CIPHER_CTX *base, int copy, int enc, int ccm,
    int len, const unsigned char *in, unsigned char *out, unsigned char *tag)
{
    EVP_CIPHER_CTX *ctx = copy ? EVP_CIPHER_CTX_new() : base;
    int n = 0, fin, err;

    err = ctx == NULL || (copy && EVP_CIPHER_CTX_copy(ctx, base) != 1) ||
        EVP_CipherInit_ex(ctx, NULL, NULL, NULL, aead_copy_iv, enc) != 1 ||
        (!enc && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16,
            tag) != 1) ||
        (ccm && EVP_CipherUpdate(ctx, NULL, &n, NULL, len) != 1) ||
        (len > 0 && (EVP_CipherUpdate(ctx, NULL, &n, aead_copy_aad,
            sizeof(aead_copy_aad)) != 1 ||
            EVP_CipherUpdate(ctx, out, &n, in, len) != 1 || n != len)) ||
        EVP_CipherFinal_ex(ctx, out + n, &fin) != 1 ||
        (enc && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag) != 1);
    if (copy) {
        EVP_CIPHER_CTX_free(ctx);
    }
    return err;
}

static int aead_copy_after_update(EVP_CIPHER *cipher, EVP_CIPHER *refCipher,
    int ccm, int prefixLen, int expectCopy)
{
    static const unsigned char key[32] = { 4, 5, 6 };
    unsigned char pt[32] = { 7, 8, 9 };
    unsigned char ct[32], refCt[32], tag[16], refTag[16];
    EVP_CIPHER_CTX *ctx[2] = { aead_base(cipher, 1, ccm, key),
        EVP_CIPHER_CTX_new() };
    int len = 0, finalLen, i;
    int err = (ctx[0] == NULL) || (ctx[1] == NULL) ||
        (EVP_EncryptInit_ex(ctx[0], NULL, NULL, NULL, aead_copy_iv) != 1) ||
        (ccm && EVP_EncryptUpdate(ctx[0], NULL, &len, NULL, sizeof(pt)) != 1) ||
        (EVP_EncryptUpdate(ctx[0], NULL, &len, aead_copy_aad,
            sizeof(aead_copy_aad)) != 1);

    if (!err && (prefixLen != 0)) {
        err = (EVP_EncryptUpdate(ctx[0], ct, &len, pt, prefixLen) != 1) ||
            (len != prefixLen);
    }
    if (!err) {
        err = (EVP_CIPHER_CTX_copy(ctx[1], ctx[0]) == 1) != expectCopy;
        if (!expectCopy) {
            ERR_clear_error();
        }
    }
    for (i = 0; !err && (i < 1 + expectCopy); i++) {
        EVP_CIPHER_CTX *ref = aead_base(refCipher, 1, ccm, key);

        /* Each branch finishes with a different payload suffix. */
        pt[prefixLen] ^= 0x01;
        err = aead_copy_op(ref, 0, 1, ccm, sizeof(pt), pt, refCt, refTag) ||
            (EVP_EncryptUpdate(ctx[i], ct + prefixLen, &len, pt + prefixLen,
                (int)sizeof(pt) - prefixLen) != 1) ||
            (len != (int)sizeof(pt) - prefixLen) ||
            (EVP_EncryptFinal_ex(ctx[i], ct + sizeof(ct), &finalLen) != 1) ||
            (finalLen != 0) ||
            (EVP_CIPHER_CTX_ctrl(ctx[i], EVP_CTRL_AEAD_GET_TAG, sizeof(tag),
                tag) != 1) ||
            (memcmp(ct, refCt, sizeof(ct)) != 0) ||
            (memcmp(tag, refTag, sizeof(tag)) != 0);
        EVP_CIPHER_CTX_free(ref);
        EVP_CIPHER_CTX_free(ctx[i]);
        ctx[i] = NULL;
    }
    EVP_CIPHER_CTX_free(ctx[0]);
    EVP_CIPHER_CTX_free(ctx[1]);
    return err;
}

#ifdef WP_HAVE_AESGCM
static int aead_copy_module_iv(EVP_CIPHER *cipher, const unsigned char *key)
{
    unsigned char fixedIv[4] = { 1, 2, 3, 4 };
    unsigned char generatedIv[12];
    EVP_CIPHER_CTX *base = aead_base(cipher, 1, 0, key);
    EVP_CIPHER_CTX *copy = EVP_CIPHER_CTX_new();
    int err = (base == NULL) || (copy == NULL) ||
        (EVP_CIPHER_CTX_ctrl(base, EVP_CTRL_GCM_SET_IV_FIXED, sizeof(fixedIv),
            fixedIv) != 1);

    if (!err) {
        err = EVP_CIPHER_CTX_copy(copy, base) == 1;
        ERR_clear_error();
    }
    if (!err) {
        err = (EVP_CIPHER_CTX_ctrl(base, EVP_CTRL_GCM_IV_GEN,
            sizeof(generatedIv), generatedIv) != 1) ||
            (memcmp(generatedIv, fixedIv, sizeof(fixedIv)) != 0);
    }
    EVP_CIPHER_CTX_free(copy);
    EVP_CIPHER_CTX_free(base);
    return err;
}
#endif /* WP_HAVE_AESGCM */

int test_aes_aead_ctx_copy(void *data)
{
    static const char *names[] = {
#ifdef WP_HAVE_AESGCM
        "AES-128-GCM", "AES-192-GCM", "AES-256-GCM",
#endif
#ifdef WP_HAVE_AESCCM
        "AES-128-CCM", "AES-192-CCM", "AES-256-CCM",
#endif
    };
    unsigned char key[32] = { 4, 5, 6 }, pt[32] = { 7, 8, 9 };
    unsigned char ct[2][32], tag[2][16], dec[32];
    EVP_CIPHER *cipher[2];
    EVP_CIPHER_CTX *base[2], *ref;
    int i, j, ccm, len, err = 0;

    (void)data;

    for (i = 0; i < (int)(sizeof(names) / sizeof(*names)) && !err; i++) {
        PRINT_MSG("%s: copy keyed context", names[i]);
        ccm = strstr(names[i], "CCM") != NULL;
        cipher[0] = EVP_CIPHER_fetch(osslLibCtx, names[i], "");
        cipher[1] = EVP_CIPHER_fetch(wpLibCtx, names[i], "");
        base[0] = aead_base(cipher[1], 1, ccm, key);
        base[1] = aead_base(cipher[1], 0, ccm, key);
        /* Round two copies the bases again; GCM goes straight to Final. */
        for (j = 0; j < 2 && !err; j++) {
            len = (ccm || j == 0) ? 32 : 0;
            /* Default can't copy GCM/CCM before 3.0.13/3.1.5. */
            ref = aead_base(cipher[0], 1, ccm, key);
            err = aead_copy_op(ref, 0, 1, ccm, len, pt, ct[0], tag[0]) ||
                aead_copy_op(base[0], 1, 1, ccm, len, pt, ct[1], tag[1]) ||
                memcmp(ct[0], ct[1], len) != 0 ||
                memcmp(tag[0], tag[1], 16) != 0 ||
                aead_copy_op(base[1], 1, 0, ccm, len, ct[1], dec, tag[1]) ||
                memcmp(dec, pt, len) != 0;
            EVP_CIPHER_CTX_free(ref);
        }
        if (!err && ccm) {
            PRINT_MSG("%s: copy after cached AAD", names[i]);
            err = aead_copy_after_update(cipher[1], cipher[0], 1, 0, 1);
        }
#ifdef WP_HAVE_AESGCM
        if (!err && !ccm) {
#ifndef WOLFSSL_AESGCM_STREAM
            PRINT_MSG("%s: copy after cached AAD and after partial payload",
                names[i]);
            err = aead_copy_after_update(cipher[1], cipher[0], 0, 0, 1) ||
                aead_copy_after_update(cipher[1], cipher[0], 0, 16, 1);
#else
            PRINT_MSG("%s: reject copy after streaming starts", names[i]);
            err = aead_copy_after_update(cipher[1], cipher[0], 0, 16, 0);
#endif
            if (!err) {
                PRINT_MSG("%s: reject copy with a module-managed IV", names[i]);
                err = aead_copy_module_iv(cipher[1], key);
            }
        }
#endif
        EVP_CIPHER_CTX_free(base[0]);
        EVP_CIPHER_CTX_free(base[1]);
        EVP_CIPHER_free(cipher[0]);
        EVP_CIPHER_free(cipher[1]);
    }
    return err;
}

#endif /* WP_HAVE_AESGCM || WP_HAVE_AESCCM */

/******************************************************************************/

#ifdef WP_HAVE_AESCCM

int test_aes128_ccm(void *data)
{
    int err = 0;

    /* test with default length field (L) */
    err = test_aes_tag(data, "AES-128-CCM", 16, 13, 1, 0);

    return err;
}

/******************************************************************************/

int test_aes192_ccm(void *data)
{
    int err = 0;

    /* test with default length field (L) */
    err = test_aes_tag(data, "AES-192-CCM", 24, 13, 1, 0);

    return err;
}

/******************************************************************************/

int test_aes256_ccm(void *data)
{
    int err = 0;

    /* test with default length field (L) */
    err = test_aes_tag(data, "AES-256-CCM", 32, 13, 1, 0);

    return err;
}

/******************************************************************************/

/* Older versions don't support TLS ops with CCM. */
int test_aes128_ccm_tls(void *data)
{
    return test_aes_tag_tls(data, "AES-128-CCM", 16,
                            EVP_CCM_TLS_FIXED_IV_LEN, 1);
}

/******************************************************************************/

/*
 * CCM streaming decryption with a tampered authentication tag.
 * Verifies that DecryptFinal correctly rejects a forged tag.
 */
static int test_aes_ccm_bad_tag_helper(OSSL_LIB_CTX *libCtx,
    const char *cipherName, int keyLen)
{
    int err = 0;
    EVP_CIPHER *cipher = NULL;
    EVP_CIPHER_CTX *ctx = NULL;
    unsigned char key[32];
    unsigned char iv[13];
    unsigned char aad[] = "additional data";
    unsigned char pt[] = "CCM plaintext for tag test";
    int ptLen = (int)(sizeof(pt) - 1);
    unsigned char ct[64];
    unsigned char tag[16];
    unsigned char dec[64];
    int outLen = 0, fLen = 0;

    memset(key, 0xAA, keyLen);
    memset(iv, 0xBB, sizeof(iv));

    cipher = EVP_CIPHER_fetch(libCtx, cipherName, "");
    if (cipher == NULL) {
        err = 1;
    }

    /* Encrypt */
    if (err == 0) {
        ctx = EVP_CIPHER_CTX_new();
        if (ctx == NULL)
            err = 1;
    }
    if (err == 0) {
        err = EVP_EncryptInit(ctx, cipher, NULL, NULL) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN,
                                  (int)sizeof(iv), NULL) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, NULL) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptInit(ctx, NULL, key, iv) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptUpdate(ctx, NULL, &outLen, NULL, ptLen) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptUpdate(ctx, NULL, &outLen, aad,
                                (int)(sizeof(aad) - 1)) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptUpdate(ctx, ct, &outLen, pt, ptLen) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptFinal_ex(ctx, ct + outLen, &fLen) != 1;
        outLen += fLen;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag) != 1;
    }
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;

    /* Tamper with the tag */
    if (err == 0) {
        tag[0] ^= 0x01;
    }

    /* Decrypt with tampered tag -- must fail */
    if (err == 0) {
        ctx = EVP_CIPHER_CTX_new();
        if (ctx == NULL)
            err = 1;
    }
    if (err == 0) {
        err = EVP_DecryptInit(ctx, cipher, NULL, NULL) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN,
                                  (int)sizeof(iv), NULL) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, tag) != 1;
    }
    if (err == 0) {
        err = EVP_DecryptInit(ctx, NULL, key, iv) != 1;
    }
    if (err == 0) {
        err = EVP_DecryptUpdate(ctx, NULL, &fLen, NULL, outLen) != 1;
    }
    if (err == 0) {
        err = EVP_DecryptUpdate(ctx, NULL, &fLen, aad,
                                (int)(sizeof(aad) - 1)) != 1;
    }
    if (err == 0) {
        /* CCM DecryptUpdate should fail with bad tag */
        int ret = EVP_DecryptUpdate(ctx, dec, &fLen, ct, outLen);
        if (ret == 1) {
            /* If Update succeeded, Final must fail */
            ret = EVP_DecryptFinal_ex(ctx, dec + fLen, &fLen);
            if (ret == 1) {
                PRINT_ERR_MSG("%s bad-tag: decryption should have failed",
                              cipherName);
                err = 1;
            }
        }
        /* else: Update failed, which is also correct for CCM bad tag */
    }

    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
    return err;
}


static int test_aes_ccm_ctx_reuse_helper(OSSL_LIB_CTX *libCtx,
    const char *cipherName, int keyLen)
{
    int err = 0;
    EVP_CIPHER *cipher = NULL;
    EVP_CIPHER_CTX *ctx = NULL;
    unsigned char key[32];
    unsigned char iv[13];
    unsigned char aad[] = "additional data";
    unsigned char pt[] = "CCM plaintext for reuse test";
    int ptLen = (int)(sizeof(pt) - 1);
    unsigned char ct[64];
    unsigned char tag[16];
    unsigned char dec[64];
    int outLen = 0, fLen = 0;
    int decLen = 0;

    memset(key, 0xAA, keyLen);
    memset(iv, 0xBB, sizeof(iv));

    cipher = EVP_CIPHER_fetch(libCtx, cipherName, "");
    err = cipher == NULL;

    /* Encrypt with a fresh context. */
    if (err == 0) {
        err = (ctx = EVP_CIPHER_CTX_new()) == NULL;
    }
    if (err == 0) {
        err = EVP_EncryptInit(ctx, cipher, NULL, NULL) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN,
                                  (int)sizeof(iv), NULL) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, NULL) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptInit(ctx, NULL, key, iv) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptUpdate(ctx, NULL, &outLen, NULL, ptLen) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptUpdate(ctx, NULL, &outLen, aad,
                                (int)(sizeof(aad) - 1)) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptUpdate(ctx, ct, &outLen, pt, ptLen) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptFinal_ex(ctx, ct + outLen, &fLen) != 1;
        outLen += fLen;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag) != 1;
    }

    /* Decrypt with a tampered tag -- must fail and poison the context. The
     * NULL cipher keeps the same provider context so the reset is exercised. */
    if (err == 0) {
        tag[0] ^= 0x01;
        err = EVP_DecryptInit(ctx, NULL, NULL, NULL) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN,
                                  (int)sizeof(iv), NULL) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, tag) != 1;
    }
    if (err == 0) {
        err = EVP_DecryptInit(ctx, NULL, key, iv) != 1;
    }
    if (err == 0) {
        err = EVP_DecryptUpdate(ctx, NULL, &fLen, NULL, outLen) != 1;
    }
    if (err == 0) {
        err = EVP_DecryptUpdate(ctx, NULL, &fLen, aad,
                                (int)(sizeof(aad) - 1)) != 1;
    }
    if (err == 0) {
        int ret = EVP_DecryptUpdate(ctx, dec, &fLen, ct, outLen);
        if (ret == 1) {
            ret = EVP_DecryptFinal_ex(ctx, dec + fLen, &fLen);
        }
        if (ret == 1) {
            PRINT_ERR_MSG("%s reuse: bad-tag decrypt should have failed",
                          cipherName);
            err = 1;
        }
    }

    /* Reinitialize the SAME context with the correct tag. The poisoned auth
     * state must not persist across re-init. */
    if (err == 0) {
        tag[0] ^= 0x01;
        err = EVP_DecryptInit(ctx, NULL, NULL, NULL) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN,
                                  (int)sizeof(iv), NULL) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, tag) != 1;
    }
    if (err == 0) {
        err = EVP_DecryptInit(ctx, NULL, key, iv) != 1;
    }
    if (err == 0) {
        err = EVP_DecryptUpdate(ctx, NULL, &decLen, NULL, outLen) != 1;
    }
    if (err == 0) {
        err = EVP_DecryptUpdate(ctx, NULL, &decLen, aad,
                                (int)(sizeof(aad) - 1)) != 1;
    }
    if (err == 0) {
        memset(dec, 0, sizeof(dec));
        err = EVP_DecryptUpdate(ctx, dec, &decLen, ct, outLen) != 1;
    }
    if (err == 0) {
        err = EVP_DecryptFinal_ex(ctx, dec + decLen, &fLen) != 1;
    }
    if (err == 0) {
        err = (decLen != ptLen) || (memcmp(dec, pt, ptLen) != 0);
        if (err) {
            PRINT_ERR_MSG("%s reuse: reinitialized decrypt failed", cipherName);
        }
    }

    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
    return err;
}

int test_aes_ccm_ctx_reuse(void *data)
{
    int err = 0;

    (void)data;

    PRINT_MSG("AES-128-CCM context reuse after authentication failure");
    err = test_aes_ccm_ctx_reuse_helper(wpLibCtx, "AES-128-CCM", 16);
    if (err == 0) {
        PRINT_MSG("AES-256-CCM context reuse after authentication failure");
        err = test_aes_ccm_ctx_reuse_helper(wpLibCtx, "AES-256-CCM", 32);
    }

    return err;
}

static int test_aes_ccm_oneshot_enc_helper(OSSL_LIB_CTX *libCtx,
    const char *cipherName, int getTagBeforeFinal)
{
    int err = 0;
    EVP_CIPHER *cipher = NULL;
    EVP_CIPHER_CTX *ctx = NULL;
    unsigned char key[32];
    unsigned char iv[13];
    unsigned char aad[] = "additional data";
    unsigned char pt[] = "CCM one-shot plaintext";
    int ptLen = (int)(sizeof(pt) - 1);
    unsigned char ct[64];
    unsigned char tag[16];
    unsigned char dec[64];
    unsigned char scratch[64];

    memset(key, 0xAA, sizeof(key));
    memset(iv, 0xBB, sizeof(iv));

    cipher = EVP_CIPHER_fetch(libCtx, cipherName, "");
    err = cipher == NULL;
    if (err == 0) {
        err = (ctx = EVP_CIPHER_CTX_new()) == NULL;
    }

    /* Encrypt through the one-shot EVP_Cipher() API a caller such as libacvp
     * uses: a NULL/NULL total-length pass, an AAD pass, the payload, then a
     * trailing NULL/NULL finalise. The length pass must not be mistaken for a
     * finalise or the payload is rejected. */
    if (err == 0) {
        err = EVP_CipherInit(ctx, cipher, NULL, NULL, 1) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN,
                                  (int)sizeof(iv), NULL) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG,
                                  (int)sizeof(tag), NULL) != 1;
    }
    if (err == 0) {
        err = EVP_CipherInit(ctx, NULL, key, iv, 1) != 1;
    }
    if (err == 0) {
        err = EVP_Cipher(ctx, NULL, NULL, ptLen) < 0;
    }
    if (err == 0) {
        err = EVP_Cipher(ctx, NULL, aad, (int)(sizeof(aad) - 1)) < 0;
    }
    if (err == 0) {
        err = EVP_Cipher(ctx, ct, pt, ptLen) < 0;
        if (err) {
            PRINT_ERR_MSG("%s one-shot encrypt failed", cipherName);
        }
    }
    /* The trailing NULL/NULL finalise must finalise the operation - so the nonce
     * cannot be reused - whether the tag is fetched before or after it. GET_TAG
     * clears the tag-available flag, which must not turn the finalise back into a
     * length declaration. getTagBeforeFinal drives the GET_TAG-first order. */
    if ((err == 0) && getTagBeforeFinal) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG,
                                  (int)sizeof(tag), tag) != 1;
    }
    if (err == 0) {
        /* Trailing no-op finalise must succeed and finalise the operation so
         * the nonce cannot be reused. */
        err = EVP_Cipher(ctx, NULL, NULL, 0) < 0;
        if (err) {
            PRINT_ERR_MSG("%s trailing finalise failed", cipherName);
        }
    }
    if ((err == 0) && (!getTagBeforeFinal)) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG,
                                  (int)sizeof(tag), tag) != 1;
    }
    if (err == 0) {
        /* Reusing the finalised context without a fresh IV must be rejected. */
        err = EVP_Cipher(ctx, scratch, pt, ptLen) >= 0;
        if (err) {
            PRINT_ERR_MSG("%s reuse after finalise not rejected", cipherName);
        }
    }

    /* Decrypt the ciphertext through the same one-shot EVP_Cipher() path and
     * confirm it round-trips to the plaintext. */
    if (err == 0) {
        err = EVP_CipherInit(ctx, NULL, NULL, NULL, 0) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN,
                                  (int)sizeof(iv), NULL) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG,
                                  (int)sizeof(tag), tag) != 1;
    }
    if (err == 0) {
        err = EVP_CipherInit(ctx, NULL, key, iv, 0) != 1;
    }
    if (err == 0) {
        err = EVP_Cipher(ctx, NULL, NULL, ptLen) < 0;
    }
    if (err == 0) {
        err = EVP_Cipher(ctx, NULL, aad, (int)(sizeof(aad) - 1)) < 0;
    }
    if (err == 0) {
        memset(dec, 0, sizeof(dec));
        err = EVP_Cipher(ctx, dec, ct, ptLen) < 0;
        if (err) {
            PRINT_ERR_MSG("%s one-shot decrypt failed", cipherName);
        }
    }
    if (err == 0) {
        err = memcmp(dec, pt, ptLen) != 0;
        if (err) {
            PRINT_ERR_MSG("%s one-shot round-trip mismatch", cipherName);
        }
    }

    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
    return err;
}

int test_aes_ccm_oneshot_encrypt(void *data)
{
    int err = 0;

    (void)data;

    PRINT_MSG("AES-128-CCM one-shot EVP_Cipher encrypt/decrypt");
    err = test_aes_ccm_oneshot_enc_helper(wpLibCtx, "AES-128-CCM", 0);
    if (err == 0) {
        PRINT_MSG("AES-256-CCM one-shot EVP_Cipher encrypt/decrypt");
        err = test_aes_ccm_oneshot_enc_helper(wpLibCtx, "AES-256-CCM", 0);
    }
    if (err == 0) {
        PRINT_MSG("AES-128-CCM one-shot EVP_Cipher GET_TAG before finalise");
        err = test_aes_ccm_oneshot_enc_helper(wpLibCtx, "AES-128-CCM", 1);
    }
    if (err == 0) {
        PRINT_MSG("AES-256-CCM one-shot EVP_Cipher GET_TAG before finalise");
        err = test_aes_ccm_oneshot_enc_helper(wpLibCtx, "AES-256-CCM", 1);
    }

    return err;
}

static int test_aes_ccm_iv_reuse_helper(OSSL_LIB_CTX *libCtx,
    const char *cipherName, int keyLen)
{
    int err = 0;
    EVP_CIPHER *cipher = NULL;
    EVP_CIPHER_CTX *ctx = NULL;
    unsigned char key[32];
    unsigned char iv[13];
    unsigned char iv2[13];
    unsigned char aad[] = "additional data";
    unsigned char pt[] = "CCM plaintext for IV reuse test";
    int ptLen = (int)(sizeof(pt) - 1);
    int aadLen = (int)(sizeof(aad) - 1);
    unsigned char ct[64];
    unsigned char ct2[64];
    unsigned char tag[16];
    int outLen = 0, fLen = 0;

    memset(key, 0xAA, keyLen);
    memset(iv, 0xBB, sizeof(iv));
    memset(iv2, 0xCC, sizeof(iv2));
    memset(ct, 0, sizeof(ct));
    memset(ct2, 0, sizeof(ct2));

    cipher = EVP_CIPHER_fetch(libCtx, cipherName, "");
    err = cipher == NULL;

    if (err == 0) {
        err = (ctx = EVP_CIPHER_CTX_new()) == NULL;
    }
    if (err == 0) {
        err = EVP_EncryptInit(ctx, cipher, NULL, NULL) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN,
                                  (int)sizeof(iv), NULL) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, NULL) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptInit(ctx, NULL, key, iv) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptUpdate(ctx, NULL, &outLen, NULL, ptLen) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptUpdate(ctx, NULL, &outLen, aad, aadLen) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptUpdate(ctx, ct, &outLen, pt, ptLen) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptFinal_ex(ctx, ct + outLen, &fLen) != 1;
    }
    if (err == 0) {
        err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag) != 1;
    }

    /* Reusing the IV that already produced output would repeat the nonce
     * under the same key, so the second encryption must not complete. */
    if (err == 0) {
        int ret = EVP_EncryptInit(ctx, NULL, key, iv);
        if (ret == 1) {
            ret = EVP_EncryptUpdate(ctx, NULL, &outLen, NULL, ptLen);
        }
        if (ret == 1) {
            ret = EVP_EncryptUpdate(ctx, NULL, &outLen, aad, aadLen);
        }
        if (ret == 1) {
            ret = EVP_EncryptUpdate(ctx, ct2, &outLen, pt, ptLen);
        }
        if (ret == 1) {
            PRINT_ERR_MSG("%s: second encrypt reused the IV", cipherName);
            err = 1;
        }
    }

    /* A different IV starts a new operation and must still work. */
    if (err == 0) {
        err = EVP_EncryptInit(ctx, NULL, key, iv2) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptUpdate(ctx, NULL, &outLen, NULL, ptLen) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptUpdate(ctx, NULL, &outLen, aad, aadLen) != 1;
    }
    if (err == 0) {
        err = EVP_EncryptUpdate(ctx, ct2, &outLen, pt, ptLen) != 1;
        if (err) {
            PRINT_ERR_MSG("%s: encrypt with a fresh IV failed", cipherName);
        }
    }
    if (err == 0) {
        err = EVP_EncryptFinal_ex(ctx, ct2 + outLen, &fLen) != 1;
    }
    if (err == 0) {
        err = (outLen != ptLen) || (memcmp(ct, ct2, ptLen) == 0);
        if (err) {
            PRINT_ERR_MSG("%s: fresh IV did not change the ciphertext",
                          cipherName);
        }
    }

    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
    return err;
}

int test_aes_ccm_iv_reuse(void *data)
{
    int err = 0;

    (void)data;

    PRINT_MSG("AES-128-CCM encrypt with a reused IV");
    err = test_aes_ccm_iv_reuse_helper(wpLibCtx, "AES-128-CCM", 16);
    if (err == 0) {
        PRINT_MSG("AES-256-CCM encrypt with a reused IV");
        err = test_aes_ccm_iv_reuse_helper(wpLibCtx, "AES-256-CCM", 32);
    }

    return err;
}

int test_aes_ccm_bad_tag(void *data)
{
    int err = 0;

    (void)data;

    PRINT_MSG("AES-128-CCM streaming decryption with tampered tag");
    err = test_aes_ccm_bad_tag_helper(wpLibCtx, "AES-128-CCM", 16);
    if (err == 0) {
        PRINT_MSG("AES-256-CCM streaming decryption with tampered tag");
        err = test_aes_ccm_bad_tag_helper(wpLibCtx, "AES-256-CCM", 32);
    }

    return err;
}

/*
 * Test that CCM tag lengths are validated against the NIST SP 800-38C.
 */
static int test_aes_ccm_tag_len_helper(OSSL_LIB_CTX *libCtx,
    const char *cipherName)
{
    int err;
    int i;
    EVP_CIPHER *cipher = NULL;
    EVP_CIPHER_CTX *ctx = NULL;
    unsigned char iv[13];
    unsigned char tag[16];
    static const int invalidLen[] = { 1, 2, 3, 5, 7, 9 };
    static const int validLen[] = { 4, 6, 8, 10, 12, 14, 16 };
    int numInvalid = (int)(sizeof(invalidLen) / sizeof(invalidLen[0]));
    int numValid = (int)(sizeof(validLen) / sizeof(validLen[0]));

    memset(tag, 0, sizeof(tag));

    cipher = EVP_CIPHER_fetch(libCtx, cipherName, "");
    err = cipher == NULL;

    for (i = 0; (err == 0) && (i < numInvalid); i++) {
        ctx = EVP_CIPHER_CTX_new();
        err = ctx == NULL;
        if (err == 0) {
            err = EVP_DecryptInit(ctx, cipher, NULL, NULL) != 1;
        }
        if (err == 0) {
            err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN,
                                      (int)sizeof(iv), NULL) != 1;
        }
        if ((err == 0) &&
                EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, invalidLen[i],
                                    tag) == 1) {
            PRINT_ERR_MSG("%s: EVP_CTRL_AEAD_SET_TAG incorrectly accepted "
                          "tag length %d", cipherName, invalidLen[i]);
            err = 1;
        }
        EVP_CIPHER_CTX_free(ctx);
        ctx = NULL;
    }

    for (i = 0; (err == 0) && (i < numValid); i++) {
        ctx = EVP_CIPHER_CTX_new();
        err = ctx == NULL;
        if (err == 0) {
            err = EVP_DecryptInit(ctx, cipher, NULL, NULL) != 1;
        }
        if (err == 0) {
            err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN,
                                      (int)sizeof(iv), NULL) != 1;
        }
        if ((err == 0) &&
                EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, validLen[i],
                                    tag) != 1) {
            PRINT_ERR_MSG("%s: EVP_CTRL_AEAD_SET_TAG incorrectly rejected "
                          "tag length %d", cipherName, validLen[i]);
            err = 1;
        }
        EVP_CIPHER_CTX_free(ctx);
        ctx = NULL;
    }

    /* Get-tag (encrypt) path: after a normal encrypt, EVP_CTRL_AEAD_GET_TAG
     * must reject tag lengths outside the allowed set and accept allowed ones,
     * mirroring the set-tag validation above. */
    if (err == 0) {
        unsigned char key[32];
        unsigned char aad[16];
        unsigned char msg[32];
        unsigned char enc[32];
        int encLen;

        memset(key, 0, sizeof(key));
        memset(iv, 0, sizeof(iv));
        memset(aad, 0, sizeof(aad));
        memset(msg, 0, sizeof(msg));

        ctx = EVP_CIPHER_CTX_new();
        err = ctx == NULL;
        if (err == 0) {
            err = EVP_EncryptInit(ctx, cipher, NULL, NULL) != 1;
        }
        if (err == 0) {
            err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN,
                                      (int)sizeof(iv), NULL) != 1;
        }
        if (err == 0) {
            /* CCM needs the tag length fixed before encryption. */
            err = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16,
                                      NULL) != 1;
        }
        if (err == 0) {
            err = EVP_EncryptInit(ctx, NULL, key, iv) != 1;
        }
        if (err == 0) {
            /* CCM requires the total plaintext length up front. */
            err = EVP_EncryptUpdate(ctx, NULL, &encLen, NULL,
                                    (int)sizeof(msg)) != 1;
        }
        if (err == 0) {
            err = EVP_EncryptUpdate(ctx, NULL, &encLen, aad,
                                    (int)sizeof(aad)) != 1;
        }
        if (err == 0) {
            err = EVP_EncryptUpdate(ctx, enc, &encLen, msg,
                                    (int)sizeof(msg)) != 1;
        }
        if (err == 0) {
            err = EVP_EncryptFinal_ex(ctx, enc + encLen, &encLen) != 1;
        }
        for (i = 0; (err == 0) && (i < numInvalid); i++) {
            if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, invalidLen[i],
                                    tag) == 1) {
                PRINT_ERR_MSG("%s: EVP_CTRL_AEAD_GET_TAG incorrectly accepted "
                              "tag length %d", cipherName, invalidLen[i]);
                err = 1;
            }
        }
        for (i = 0; (err == 0) && (i < numValid); i++) {
            if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, validLen[i],
                                    tag) != 1) {
                PRINT_ERR_MSG("%s: EVP_CTRL_AEAD_GET_TAG incorrectly rejected "
                              "tag length %d", cipherName, validLen[i]);
                err = 1;
            }
        }
        EVP_CIPHER_CTX_free(ctx);
        ctx = NULL;
    }

    EVP_CIPHER_free(cipher);
    return err;
}

int test_aes_ccm_tag_len_undersized(void *data)
{
    int err;

    (void)data;

    PRINT_MSG("AES-128-CCM tag length validation");
    err = test_aes_ccm_tag_len_helper(wpLibCtx, "AES-128-CCM");
    if (err == 0) {
        PRINT_MSG("AES-256-CCM tag length validation");
        err = test_aes_ccm_tag_len_helper(wpLibCtx, "AES-256-CCM");
    }

    return err;
}

int test_aes_ccm_key_no_iv(void *data)
{
    int err = 0;

    (void)data;

    PRINT_MSG("AES-128-CCM: encrypt without nonce must be rejected");
    err = test_aes_aead_encrypt_key_no_iv(wpLibCtx, "AES-128-CCM", 16, 1, 0);
    if (err == 0) {
        PRINT_MSG("AES-192-CCM: encrypt without nonce must be rejected");
        err = test_aes_aead_encrypt_key_no_iv(wpLibCtx, "AES-192-CCM", 24, 1, 0);
    }
    if (err == 0) {
        PRINT_MSG("AES-256-CCM: encrypt without nonce must be rejected");
        err = test_aes_aead_encrypt_key_no_iv(wpLibCtx, "AES-256-CCM", 32, 1, 0);
    }
    if (err == 0) {
        PRINT_MSG("AES-128-CCM: decrypt without nonce must be rejected");
        err = test_aes_aead_decrypt_key_no_iv(wpLibCtx, "AES-128-CCM", 16, 1, 0);
    }
    if (err == 0) {
        PRINT_MSG("AES-192-CCM: decrypt without nonce must be rejected");
        err = test_aes_aead_decrypt_key_no_iv(wpLibCtx, "AES-192-CCM", 24, 1, 0);
    }
    if (err == 0) {
        PRINT_MSG("AES-256-CCM: decrypt without nonce must be rejected");
        err = test_aes_aead_decrypt_key_no_iv(wpLibCtx, "AES-256-CCM", 32, 1, 0);
    }

    return err;
}

#endif /* WP_HAVE_AESCCM */

