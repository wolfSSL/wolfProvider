/* test_ecc.c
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

#include <openssl/store.h>
#include <openssl/core_names.h>
#include <openssl/param_build.h>
#include <wolfssl/wolfcrypt/ed25519.h>
#include <wolfssl/wolfcrypt/ed448.h>
#if defined(HAVE_PTHREAD) || defined(_POSIX_THREADS)
#include <pthread.h>
#define WP_HAVE_ECX_SHARED_KEY_TEST
#endif

#ifndef ARRAY_SIZE
    #define ARRAY_SIZE(a)   ((sizeof(a)/sizeof(a[0])))
#endif

#if defined(WP_HAVE_ED25519) || defined(WP_HAVE_ED448)

#ifndef MAX
    #define MAX(a,b)       ((a) > (b) ? (a) : (b))
#endif

#ifdef WP_HAVE_ED25519
// Generated with OpenSSL:
// openssl genpkey -algorithm ed25519 -outform der -out ed25519.der
static const unsigned char ed25519_key_der[] = {
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70,
    0x04, 0x22, 0x04, 0x20, 0x55, 0xba, 0xe1, 0x23, 0x18, 0x24, 0xea, 0x90,
    0x5f, 0x29, 0xe2, 0x8c, 0xe7, 0x6d, 0x99, 0x99, 0x8c, 0x15, 0x06, 0x1e,
    0x53, 0x61, 0x1a, 0x94, 0xd0, 0x4e, 0x83, 0xef, 0x04, 0xf1, 0x77, 0xdd,
};
// Isolated private key for the keypair above.
// > openssl pkey -in ed25519.der
static const unsigned char ed25519_priv_key_raw[] = {
    0x55, 0xBA, 0xE1, 0x23, 0x18, 0x24, 0xEA, 0x90, 0x5F, 0x29, 0xE2, 0x8C,
    0xE7, 0x6D, 0x99, 0x99, 0x8C, 0x15, 0x06, 0x1E, 0x53, 0x61, 0x1A, 0x94, 
    0xD0, 0x4E, 0x83, 0xEF, 0x04, 0xF1, 0x77, 0xDD
};
// Isolated public key for the keypair above.
// > openssl pkey -in ed25519.der -pubout
static const unsigned char ed25519_pub_key_raw[] = {
    0x19, 0x31, 0xC8, 0xA8, 0x5F, 0x8F, 0x5C, 0x50, 0xEF, 0xD9, 0xB4, 0x97, 
    0x4B, 0xDE, 0xBC, 0xF5, 0x0E, 0x13, 0x1B, 0xDC, 0x51, 0x91, 0x8C, 0x62, 
    0xF1, 0x9C, 0x36, 0x15, 0x5C, 0x9A, 0x5F, 0x69
};
#endif /* WP_HAVE_ED25519 */

#ifdef WP_HAVE_ED448
// Generated with OpenSSL:
// > openssl genpkey -algorithm ed448 -outform der -out ed448.der
static const unsigned char ed448_key_der[] = {
    0x30, 0x47, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x71,
    0x04, 0x3b, 0x04, 0x39, 0xe9, 0x6c, 0x21, 0x55, 0x78, 0x4d, 0x3b, 0x4e,
    0x61, 0xb2, 0xd1, 0xa8, 0x8a, 0x2a, 0xcd, 0xd7, 0xa3, 0x5f, 0xb4, 0x49,
    0x9d, 0xa8, 0x4e, 0x0c, 0xdd, 0x7b, 0x24, 0xd9, 0x79, 0x89, 0x03, 0x64,
    0x93, 0x01, 0xff, 0xc9, 0x4f, 0x72, 0x57, 0x28, 0x36, 0x81, 0x06, 0x52,
    0x38, 0xa3, 0x5f, 0x45, 0xea, 0x6f, 0xdf, 0xef, 0xc4, 0x67, 0xfc, 0xb4,
    0x53,
};
// Isolated private key for the keypair above.
// > openssl pkey -in ed448.der
static const unsigned char ed448_priv_key_raw[] = {
    0xE9, 0x6C, 0x21, 0x55, 0x78, 0x4D, 0x3B, 0x4E, 0x61, 0xB2, 0xD1, 0xA8,
    0x8A, 0x2A, 0xCD, 0xD7, 0xA3, 0x5F, 0xB4, 0x49, 0x9D, 0xA8, 0x4E, 0x0C,
    0xDD, 0x7B, 0x24, 0xD9, 0x79, 0x89, 0x03, 0x64, 0x93, 0x01, 0xFF, 0xC9,
    0x4F, 0x72, 0x57, 0x28, 0x36, 0x81, 0x06, 0x52, 0x38, 0xA3, 0x5F, 0x45,
    0xEA, 0x6F, 0xDF, 0xEF, 0xC4, 0x67, 0xFC, 0xB4, 0x53
};
// Isolated public key for the keypair above.
// > openssl pkey -in ed448.der -pubout
static const unsigned char ed448_pub_key_raw[] = {
    0x3D, 0x05, 0x53, 0x9D, 0x4B, 0x89, 0xA2, 0xD1, 0xED, 0x2A, 0x2F, 0xB5, 
    0xF2, 0x90, 0x38, 0x95, 0x70, 0x0D, 0xA1, 0xBB, 0x84, 0x2B, 0x52, 0x56, 
    0x4E, 0xAB, 0x55, 0xF3, 0xB5, 0x9E, 0x05, 0x1F, 0x08, 0xB0, 0xBE, 0xB6, 
    0x29, 0xC8, 0x68, 0x21, 0xBE, 0x21, 0xE4, 0x51, 0xB2, 0x20, 0x79, 0xB1, 
    0x19, 0x6A, 0x80, 0xE7, 0x9A, 0x51, 0xF5, 0xAC, 0x00
};
#endif /* WP_HAVE_ED448 */

static int sign_verify(unsigned char* sig, size_t sigLen,
    EVP_PKEY *pkey, const char* name)
{
    int err = 0;
    static unsigned char buf[128];
    static size_t bufLen = 0;

    if (bufLen == 0) {
        err = RAND_bytes(buf, sizeof(buf)) == 0;
        bufLen = sizeof(buf);
    }

    if (err == 0) {
        PRINT_MSG("Sign with OpenSSL (%s)", name);
        err = test_digest_sign(pkey, osslLibCtx, buf, bufLen, NULL, NULL, sig,
                              &sigLen, 0, 0);
    }
    if (err == 0) {
        PRINT_MSG("Verify with WolfProvider (%s)", name);
        err = test_digest_verify(pkey, wpLibCtx, buf, bufLen, NULL, NULL, sig,
                                sigLen, 0, 0);
    }
    if (err == 0) {
        PRINT_MSG("Verify bad signature with WolfProvider (%s)", name);
        sig[1] ^= 0x80;
        err = test_digest_verify(pkey, wpLibCtx, buf, bufLen, NULL, NULL, sig,
                                sigLen, 0, 0) != 1;
    }
    if (err == 0) {
        PRINT_MSG("Sign with WolfProvider (%s)", name);
        err = test_digest_sign(pkey, wpLibCtx, buf, bufLen, NULL, NULL, sig,
                              &sigLen, 0, 0);
    }
    if (err == 0) {
        PRINT_MSG("Verify with OpenSSL (%s)", name);
        err = test_digest_verify(pkey, osslLibCtx, buf, bufLen, NULL, NULL, sig,
                                sigLen, 0, 0);
    }

    return err;
}

#if defined(WP_HAVE_ED25519) && defined(WP_HAVE_EPKI_TEST)
int test_ecx_encode_epki(void *data)
{
    int err = 0;
    const unsigned char* p = ed25519_key_der;
    EVP_PKEY* pkey = NULL;

    (void)data;

    /* Load an Ed25519 key into a wolfProvider-backed EVP_PKEY. */
    pkey = d2i_PrivateKey_ex(EVP_PKEY_ED25519, NULL, &p, sizeof(ed25519_key_der),
        wpLibCtx, NULL);
    err = (pkey == NULL);

    /* Ed25519's PKCS#8 is an exact AES block multiple, the case needing a whole
     * extra PKCS#7 pad block. wolfSSL omitted it until wc_EncryptPKCS8Key_ex
     * was fixed after v5.9.2-stable, and its own decoder accepts the short
     * form, so only OpenSSL catches it. Assert once a release carries the fix. */
#if LIBWOLFSSL_VERSION_HEX > 0x05009002
    if (err == 0) {
        PRINT_MSG("EncryptedPrivateKeyInfo DER: wolfProvider -> OpenSSL");
        err = test_epki_encode_decode(pkey, "DER", "provider=libwolfprov",
            osslLibCtx);
    }
    if (err == 0) {
        PRINT_MSG("EncryptedPrivateKeyInfo PEM: wolfProvider -> OpenSSL");
        err = test_epki_encode_decode(pkey, "PEM", "provider=libwolfprov",
            osslLibCtx);
    }
#endif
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
#endif /* WP_HAVE_ED25519 && WP_HAVE_EPKI_TEST */

/* Size the scratch buffers from the largest EdDSA type that is built, so
 * an Ed25519-only build compiles. */
#ifdef WP_HAVE_ED448
#define WP_ECX_SIG_SIZE_MAX     ED448_SIG_SIZE
#else
#define WP_ECX_SIG_SIZE_MAX     ED25519_SIG_SIZE
#endif

/* Fill byte for the undersized buffer, so a stray write is visible. */
#define WP_ECX_SIG_GUARD        0x5a

/**
 * Sign with an output buffer larger than the signature.
 *
 * The length passed in is the size of the buffer, an upper bound, so a
 * caller with a fixed maximum signature buffer must be accepted.
 *
 * @param [in] libCtx    Library context to sign with.
 * @param [in] type      Key type, ED25519 or ED448.
 * @param [in] keyDer    DER encoded private key.
 * @param [in] keyDerSz  Length of the DER key in bytes.
 * @param [in] sigSize   Size of the signature for the key type.
 * @return  0 on success, non-zero on failure.
 */
static int test_ecx_sign_buffer_size(OSSL_LIB_CTX *libCtx, int type,
    const unsigned char *keyDer, size_t keyDerSz, size_t sigSize)
{
    int err = 0;
    const unsigned char *p = keyDer;
    EVP_PKEY *pkey = NULL;
    EVP_MD_CTX *mdCtx = NULL;
    unsigned char sigExact[WP_ECX_SIG_SIZE_MAX];
    unsigned char sigLarge[WP_ECX_SIG_SIZE_MAX * 2];
    unsigned char sigSmall[WP_ECX_SIG_SIZE_MAX];
    size_t exactLen = sigSize;
    size_t largeLen = sizeof(sigLarge);
    size_t smallLen = 0;
    size_t i;
    static const unsigned char msg[] = "ECX signature buffer size message";

    pkey = d2i_PrivateKey_ex(type, NULL, &p, (long)keyDerSz, libCtx, NULL);
    err = (pkey == NULL);

    /* An exactly sized buffer has always worked; keep it covered. */
    if (err == 0) {
        mdCtx = EVP_MD_CTX_new();
        err = (mdCtx == NULL);
    }
    if (err == 0) {
        err = EVP_DigestSignInit_ex(mdCtx, NULL, NULL, libCtx, NULL, pkey,
            NULL) != 1;
    }
    if (err == 0) {
        err = EVP_DigestSign(mdCtx, sigExact, &exactLen, msg,
            sizeof(msg) - 1) != 1;
        if (err) {
            PRINT_ERR_MSG("Sign with an exactly sized buffer failed");
        }
    }
    EVP_MD_CTX_free(mdCtx);
    mdCtx = NULL;

    if (err == 0) {
        mdCtx = EVP_MD_CTX_new();
        err = (mdCtx == NULL);
    }
    if (err == 0) {
        err = EVP_DigestSignInit_ex(mdCtx, NULL, NULL, libCtx, NULL, pkey,
            NULL) != 1;
    }
    if (err == 0) {
        err = EVP_DigestSign(mdCtx, sigLarge, &largeLen, msg,
            sizeof(msg) - 1) != 1;
        if (err) {
            PRINT_ERR_MSG("Sign with an oversized buffer failed");
        }
    }
    if (err == 0) {
        err = (largeLen != sigSize);
        if (err) {
            PRINT_ERR_MSG("Oversized buffer returned the wrong length");
        }
    }
    if (err == 0) {
        err = (exactLen != largeLen) ||
            (memcmp(sigExact, sigLarge, exactLen) != 0);
        if (err) {
            PRINT_ERR_MSG("Buffer size changed the signature");
        }
    }
    EVP_MD_CTX_free(mdCtx);
    mdCtx = NULL;

    /* A buffer smaller than the signature must be refused and left alone. */
    if (err == 0) {
        mdCtx = EVP_MD_CTX_new();
        err = (mdCtx == NULL);
    }
    if (err == 0) {
        err = EVP_DigestSignInit_ex(mdCtx, NULL, NULL, libCtx, NULL, pkey,
            NULL) != 1;
    }
    if (err == 0) {
        memset(sigSmall, WP_ECX_SIG_GUARD, sizeof(sigSmall));
        smallLen = sigSize - 1;
        err = EVP_DigestSign(mdCtx, sigSmall, &smallLen, msg,
            sizeof(msg) - 1) == 1;
        if (err) {
            PRINT_ERR_MSG("Sign with an undersized buffer succeeded");
        }
    }
    for (i = 0; (err == 0) && (i < sizeof(sigSmall)); i++) {
        if (sigSmall[i] != WP_ECX_SIG_GUARD) {
            PRINT_ERR_MSG("Undersized buffer was written to");
            err = 1;
        }
    }

    EVP_MD_CTX_free(mdCtx);
    EVP_PKEY_free(pkey);
    return err;
}

int test_ecx_sign_buffer_sizes(void *data)
{
    int err = 0;

    (void)data;

    #ifdef WP_HAVE_ED25519
    PRINT_MSG("Ed25519 signature output buffer sizes");
    err = test_ecx_sign_buffer_size(wpLibCtx, EVP_PKEY_ED25519,
        ed25519_key_der, sizeof(ed25519_key_der), ED25519_SIG_SIZE);
    #endif
    #ifdef WP_HAVE_ED448
    if (err == 0) {
        PRINT_MSG("Ed448 signature output buffer sizes");
        err = test_ecx_sign_buffer_size(wpLibCtx, EVP_PKEY_ED448,
            ed448_key_der, sizeof(ed448_key_der), ED448_SIG_SIZE);
    }
    #endif

    return err;
}

int test_ecx_sign_verify(void *data)
{
    int err = 0;
    EVP_PKEY *pkey = NULL;
    unsigned char buf[128];
    const unsigned char *p;

    #ifdef WP_HAVE_ED25519
    unsigned char sig_ed25519[ED25519_SIG_SIZE];
    #endif
    #ifdef WP_HAVE_ED448
    unsigned char sig_ed448[ED448_SIG_SIZE];
    #endif

    (void)data;

    struct {
        int type;
        size_t keyLen;
        const unsigned char* key;
        size_t sigLen;
        unsigned char* sig;
        const char* name;
    } types[] = {
        #ifdef WP_HAVE_ED25519
        { EVP_PKEY_ED25519, sizeof(ed25519_key_der), ed25519_key_der, 
            sizeof(sig_ed25519), sig_ed25519, "ed25519" },
        #endif
        #ifdef WP_HAVE_ED448
        { EVP_PKEY_ED448, sizeof(ed448_key_der), ed448_key_der, 
            sizeof(sig_ed448), sig_ed448, "ed448" },
        #endif
    };

    for (unsigned i = 0; i < ARRAY_SIZE(types) && err == 0; i++) {
        PRINT_MSG("Testing %s", types[i].name);
        PRINT_MSG("Testing ECX sign/verify with DER keys (%s)", 
            types[i].name);
        err = RAND_bytes(buf, sizeof(buf)) == 0;
        p = types[i].key;

        if (err == 0) {
            pkey = d2i_PrivateKey_ex(types[i].type, NULL, &p, types[i].keyLen, 
                wpLibCtx, NULL);
            err = pkey == NULL;
            if (err) {
                PRINT_MSG("could not create key");
            }
        }

        if (err == 0) {
            err = sign_verify(types[i].sig, types[i].sigLen, pkey, types[i].name);
        }

        EVP_PKEY_free(pkey);
    }

    return err;
}

int test_ecx_sign_verify_raw_priv(void *data)
{
    int err = 0;
    (void)data;

    EVP_PKEY *pkey_ossl = NULL;
    EVP_PKEY *pkey_wolf = NULL;
    #if defined(WP_HAVE_ED25519) && defined(WP_HAVE_ED448)
    unsigned char readback_ossl[MAX(ED25519_KEY_SIZE, ED448_KEY_SIZE)];
    unsigned char readback_wolf[MAX(ED25519_KEY_SIZE, ED448_KEY_SIZE)];
    #elif defined(WP_HAVE_ED25519)
    unsigned char readback_ossl[ED25519_KEY_SIZE];
    unsigned char readback_wolf[ED25519_KEY_SIZE];
    #elif defined(WP_HAVE_ED448)
    unsigned char readback_ossl[ED448_KEY_SIZE];
    unsigned char readback_wolf[ED448_KEY_SIZE];
    #endif

    #ifdef WP_HAVE_ED25519
    unsigned char sig_ed25519[ED25519_SIG_SIZE];
    #endif
    #ifdef WP_HAVE_ED448
    unsigned char sig_ed448[ED448_SIG_SIZE];
    #endif

    struct {
        int type;
        size_t keyLen;
        const unsigned char* key;
        size_t sigLen;
        unsigned char* sig;
        const char* name;
    } types[] = {
        #ifdef WP_HAVE_ED25519
        { EVP_PKEY_ED25519, sizeof(ed25519_priv_key_raw), ed25519_priv_key_raw, 
            sizeof(sig_ed25519), sig_ed25519, "ED25519" },
        #endif
        #ifdef WP_HAVE_ED448
        { EVP_PKEY_ED448, sizeof(ed448_priv_key_raw), ed448_priv_key_raw,
            sizeof(sig_ed448), sig_ed448, "ED448" },
        #endif
    };

    for (unsigned i = 0; i < ARRAY_SIZE(types) && err == 0; i++) {
        PRINT_MSG("Testing ECX sign/verify with raw keys (%s)", 
            types[i].name);

        /* Create private keys from the byte arrays */
        if (err == 0) {
            pkey_ossl = EVP_PKEY_new_raw_private_key_ex(osslLibCtx, 
                types[i].name, NULL, types[i].key, types[i].keyLen);
            err = pkey_ossl == NULL;
            if (err) {
                PRINT_MSG("could not create key (OpenSSL)");
            }
        }

        if (err == 0) {
            pkey_wolf = EVP_PKEY_new_raw_private_key_ex(wpLibCtx, types[i].name, 
                NULL, types[i].key, types[i].keyLen);
            err = pkey_wolf == NULL;
            if (err) {
                PRINT_MSG("could not create key (wolfSSL)");
            }
        }

        /* Compare keys */
        if (err == 0) {
            if (EVP_PKEY_cmp(pkey_wolf, pkey_ossl) != 1) {
                PRINT_MSG("EVP_PKEY_cmp failed"); 
                err = 1;
            }
            if (EVP_PKEY_cmp_parameters(pkey_wolf, pkey_ossl) != 1) {
                PRINT_MSG("EVP_PKEY_cmp_parameters failed");
                err = 1;
            }
        }

        /* Verify readback of the key */
        if (err == 0) {
            PRINT_MSG("Verify readback of private key with OpenSSL (%s)", types[i].name);
            size_t readbackLen_ossl = types[i].keyLen;
            /* EVP_PKEY_get_raw_private_key returns 1 for success */
            err = EVP_PKEY_get_raw_private_key(pkey_ossl, readback_ossl, &readbackLen_ossl);
            err = err != 1;
            if (err) {
            PRINT_MSG("EVP_PKEY_get_raw_private_key failed");
            err = 1;
            }
            if (readbackLen_ossl != types[i].keyLen) {
            PRINT_MSG("EVP_PKEY_get_raw_private_key length mismatch");
            err = 1;
            }
            if (memcmp(readback_ossl, types[i].key, readbackLen_ossl) != 0) {
            PRINT_MSG("EVP_PKEY_get_raw_private_key data mismatch");
            err = 1;
            }
        }

        /* Compare key with WolfSSL */
        if (err == 0) {
            PRINT_MSG("Verify readback of private key with WolfSSL (%s)", types[i].name);
            size_t readbackLen_wolf = types[i].keyLen;
            /* EVP_PKEY_get_raw_private_key returns 1 for success */
            err = EVP_PKEY_get_raw_private_key(pkey_wolf, readback_wolf, &readbackLen_wolf);
            err = err != 1;
            if (err) {
            PRINT_MSG("EVP_PKEY_get_raw_private_key failed");
            err = 1;
            }
            if (readbackLen_wolf != types[i].keyLen) {
            PRINT_MSG("EVP_PKEY_get_raw_private_key length mismatch");
            err = 1;
            }
            if (memcmp(readback_wolf, types[i].key, readbackLen_wolf) != 0) {
            PRINT_MSG("EVP_PKEY_get_raw_private_key data mismatch");
            err = 1;
            }
        }

        if (err == 0) {
            err = sign_verify(types[i].sig, types[i].sigLen, pkey_ossl, 
                types[i].name);
        }

        if (err == 0) {
            err = sign_verify(types[i].sig, types[i].sigLen, pkey_wolf, 
                types[i].name);
        }

        EVP_PKEY_free(pkey_ossl);
        EVP_PKEY_free(pkey_wolf);
    }

    return err;
}

int test_ecx_sign_verify_raw_pub(void *data)
{
    int err = 0;
    (void)data;

    EVP_PKEY *pkey_der = NULL;
    EVP_PKEY *pkey_ossl = NULL;
    EVP_PKEY *pkey_wolf = NULL;
    const unsigned char *p = NULL;
    unsigned char buf[128];
    size_t bufLen = 0;
    #if defined(WP_HAVE_ED25519) && defined(WP_HAVE_ED448)
    unsigned char readback_ossl[MAX(ED25519_KEY_SIZE, ED448_KEY_SIZE)];
    unsigned char readback_wolf[MAX(ED25519_KEY_SIZE, ED448_KEY_SIZE)];
    #elif defined(WP_HAVE_ED25519)
    unsigned char readback_ossl[ED25519_KEY_SIZE];
    unsigned char readback_wolf[ED25519_KEY_SIZE];
    #elif defined(WP_HAVE_ED448)
    unsigned char readback_ossl[ED448_KEY_SIZE];
    unsigned char readback_wolf[ED448_KEY_SIZE];
    #endif

    #ifdef WP_HAVE_ED25519
    unsigned char sig_ed25519[ED25519_SIG_SIZE];
    #endif
    #ifdef WP_HAVE_ED448
    unsigned char sig_ed448[ED448_SIG_SIZE];
    #endif

    struct {
        int type;
        size_t keyLen;
        const unsigned char* key;
        size_t pubKeyLen;
        const unsigned char* pubKey;
        size_t sigLen;
        unsigned char* sig;
        const char* name;
    } types[] = {
        #ifdef WP_HAVE_ED25519
        { EVP_PKEY_ED25519, 
            sizeof(ed25519_key_der), ed25519_key_der,
            sizeof(ed25519_pub_key_raw), ed25519_pub_key_raw, 
            sizeof(sig_ed25519), sig_ed25519, "ED25519" },
        #endif
        #ifdef WP_HAVE_ED448
        { EVP_PKEY_ED448, 
            sizeof(ed448_key_der), ed448_key_der,
            sizeof(ed448_pub_key_raw), ed448_pub_key_raw,
            sizeof(sig_ed448), sig_ed448, "ED448" },
        #endif
    };

    if (err == 0) {
        err = RAND_bytes(buf, sizeof(buf)) == 0;
        bufLen = sizeof(buf);
    }

    for (unsigned i = 0; i < ARRAY_SIZE(types) && err == 0; i++) {
        PRINT_MSG("Testing ECX sign/verify with raw public keys (%s)", 
            types[i].name);

        /* Use OpenSSL to get the key from the DER */
        if (err == 0) {
            p = types[i].key;
            pkey_der = d2i_PrivateKey(types[i].type, NULL, &p, types[i].keyLen);
            err = pkey_der == NULL;
            if (err) {
                PRINT_MSG("could not create key");
            }
        }

        /* Use OpenSSL to sign the block of random bytes. We will use this 
         * signature to verify with the public key */
        if (err == 0) {
            PRINT_MSG("Sign with OpenSSL (%s)", types[i].name);
            err = test_digest_sign(pkey_der, osslLibCtx, buf, bufLen, NULL,
                                    NULL, types[i].sig, &types[i].sigLen, 0, 0);
        }

        /* Create keys from the public byte arrays */
        if (err == 0) {
            pkey_ossl = EVP_PKEY_new_raw_public_key_ex(osslLibCtx, 
                types[i].name, NULL, types[i].pubKey, types[i].pubKeyLen);
            err = pkey_ossl == NULL;
            if (err) {
                PRINT_MSG("could not create key (OpenSSL)");
            }
        }

        if (err == 0) {
            pkey_wolf = EVP_PKEY_new_raw_public_key_ex(wpLibCtx, types[i].name, 
                NULL, types[i].pubKey, types[i].pubKeyLen);
            err = pkey_wolf == NULL;
            if (err) {
                PRINT_MSG("could not create key (wolfSSL)");
            }
        }

        /* Compare keys */
        if (err == 0) {
            if (EVP_PKEY_cmp(pkey_wolf, pkey_ossl) != 1) {
                PRINT_MSG("EVP_PKEY_cmp failed"); 
                err = 1;
            }
            if (EVP_PKEY_cmp_parameters(pkey_wolf, pkey_ossl) != 1) {
                PRINT_MSG("EVP_PKEY_cmp_parameters failed");
                err = 1;
            }
        }

        /* Verify readback of the key with OpenSSL */
        if (err == 0) {
            PRINT_MSG("Verify readback of public key with OpenSSL (%s)", types[i].name);
            size_t readbackLen_ossl = types[i].pubKeyLen;
            /* EVP_PKEY_get_raw_public_key returns 1 for success */
            err = EVP_PKEY_get_raw_public_key(pkey_ossl, readback_ossl, &readbackLen_ossl);
            err = err != 1;
            if (err) {
                PRINT_MSG("EVP_PKEY_get_raw_public_key failed");
                err = 1;
            }
            if (readbackLen_ossl != types[i].pubKeyLen) {
                PRINT_MSG("EVP_PKEY_get_raw_public_key length mismatch");
                err = 1;
            }
            if (memcmp(readback_ossl, types[i].pubKey, readbackLen_ossl) != 0) {
                PRINT_MSG("EVP_PKEY_get_raw_public_key data mismatch");
                err = 1;
            }
        }

        /* Verify readback of the key with WolfSSL */
        if (err == 0) {
            PRINT_MSG("Verify readback of public key with WolfSSL (%s)", types[i].name);
            size_t readbackLen_wolf = types[i].pubKeyLen;
            /* EVP_PKEY_get_raw_public_key returns 1 for success */
            err = EVP_PKEY_get_raw_public_key(pkey_wolf, readback_wolf, &readbackLen_wolf);
            err = err != 1;
            if (err) {
                PRINT_MSG("EVP_PKEY_get_raw_public_key failed");
                err = 1;
            }
            if (readbackLen_wolf != types[i].pubKeyLen) {
                PRINT_MSG("EVP_PKEY_get_raw_public_key length mismatch");
                err = 1;
            }
            if (memcmp(readback_wolf, types[i].pubKey, readbackLen_wolf) != 0) {
                PRINT_MSG("EVP_PKEY_get_raw_public_key data mismatch");
                err = 1;
            }
        }

        /* Verify the signature with the public keys */
        if (err == 0) {
            PRINT_MSG("Verify with OpenSSL (%s)", types[i].name);
            err = test_digest_verify(pkey_ossl, osslLibCtx, buf, bufLen, NULL,
                                    NULL, types[i].sig, types[i].sigLen, 0, 0);
        }
        if (err == 0) {
            PRINT_MSG("Verify with WolfProvider (%s)", types[i].name);
            err = test_digest_verify(pkey_wolf, wpLibCtx, buf, bufLen, NULL,
                                    NULL, types[i].sig, types[i].sigLen, 0, 0);
        }

        /* Verify bad signature with the public keys */
        types[i].sig[1] ^= 0x80;
        if (err == 0) {
            PRINT_MSG("Verify bad signature with OpenSSL (%s)", types[i].name);
            err = test_digest_verify(pkey_ossl, osslLibCtx, buf, bufLen, NULL,
                                    NULL, types[i].sig, types[i].sigLen,
                                    0, 0) != 1;
        }
        if (err == 0) {
            PRINT_MSG("Verify bad signature with WolfProvider (%s)", types[i].name);
            err = test_digest_verify(pkey_wolf, wpLibCtx, buf, bufLen, NULL,
                                    NULL, types[i].sig, types[i].sigLen,
                                    0, 0) != 1;
        }

        EVP_PKEY_free(pkey_der);
        EVP_PKEY_free(pkey_ossl);
        EVP_PKEY_free(pkey_wolf);
    }

    return err;
}

int test_ecx_misc(void *data)
{
    int err = 0;
    (void)data;

    EVP_PKEY *pkey_ossl = NULL;
    EVP_PKEY *pkey_wolf = NULL;
    EVP_PKEY_CTX *ctx_ossl = NULL;
    EVP_PKEY_CTX *ctx_wolf = NULL;

    struct {
        int type;
        const char* name;
    } types[] = {
        #ifdef WP_HAVE_ED25519
        { EVP_PKEY_ED25519, "ED25519" },
        #endif
        #ifdef WP_HAVE_ED448
        { EVP_PKEY_ED448, "ED448" },
        #endif
    };

    for (unsigned i = 0; i < ARRAY_SIZE(types) && err == 0; i++) {
        /* Generate context */
        if (err == 0) {
            ctx_ossl = EVP_PKEY_CTX_new_from_name(osslLibCtx, types[i].name, NULL);
            err = ctx_ossl == NULL;
        }
        if (err == 0) {
            ctx_wolf = EVP_PKEY_CTX_new_from_name(wpLibCtx, types[i].name, NULL);
            err = ctx_wolf == NULL;
        }

        /* Init context */
        if (err == 0) {
            err = EVP_PKEY_keygen_init(ctx_ossl);
            err = err != 1;
        }
        if (err == 0) {
            err = EVP_PKEY_keygen_init(ctx_wolf);
            err = err != 1;
        }

        /* Generate keys */
        if (err == 0) {
            pkey_ossl = NULL;
            err = EVP_PKEY_generate(ctx_ossl, &pkey_ossl);
            err = err != 1;
        }
        if (err == 0) {
            pkey_wolf = NULL;
            err = EVP_PKEY_generate(ctx_wolf, &pkey_wolf);
            err = err != 1;
        }

        /* Compare various util routines */
        if (err == 0) {
            int id_ossl = EVP_PKEY_get_id(pkey_ossl);
            int id_wolf = EVP_PKEY_get_id(pkey_wolf);
            if (id_ossl != id_wolf) {
                PRINT_MSG("EVP_PKEY_get_id failed %d %d", id_ossl, id_wolf);
                err = 1;
            }
        }

        if (err == 0) {
            int base_id_ossl = EVP_PKEY_get_base_id(pkey_ossl);
            int base_id_wolf = EVP_PKEY_get_base_id(pkey_wolf);
            if (base_id_ossl != base_id_wolf) {
                PRINT_MSG("EVP_PKEY_get_base_id failed %d %d",
                    base_id_ossl, base_id_wolf);
                err = 1;
            }
        }

        if (err == 0) {
            int bits_ossl = EVP_PKEY_get_bits(pkey_ossl);
            int bits_wolf = EVP_PKEY_get_bits(pkey_wolf);
            if (bits_ossl != bits_wolf) {
                PRINT_MSG("EVP_PKEY_get_bits failed %d %d", 
                    bits_ossl, bits_wolf);
                err = 1;
            }
        }

        if (err == 0) {
            int sec_ossl = EVP_PKEY_get_security_bits(pkey_ossl);
            int sec_wolf = EVP_PKEY_get_security_bits(pkey_wolf);
            if (sec_ossl != sec_wolf) {
                PRINT_MSG("EVP_PKEY_get_security_bits failed %d %d", 
                    sec_ossl, sec_wolf);
                err = 1;
            }
        }

        if (err == 0) {
            int size_ossl = EVP_PKEY_get_size(pkey_ossl);
            int size_wolf = EVP_PKEY_get_size(pkey_wolf);
            if (size_ossl != size_wolf) {
                PRINT_MSG("EVP_PKEY_get_size failed %d %d", 
                    size_ossl, size_wolf);
                err = 1;
            }
        }

        if (err == 0) {
            int sign_ossl = EVP_PKEY_can_sign(pkey_ossl);
            int sign_wolf = EVP_PKEY_can_sign(pkey_wolf);
            if (sign_ossl != sign_wolf) {
                PRINT_MSG("EVP_PKEY_can_sign failed %d %d", 
                    sign_ossl, sign_wolf);
                err = 1;
            }
        }

        EVP_PKEY_free(pkey_ossl);
        EVP_PKEY_free(pkey_wolf);
        EVP_PKEY_CTX_free(ctx_ossl);
        EVP_PKEY_CTX_free(ctx_wolf);
    }

    return err;
}

static int test_ecx_null_sign_init_ex(OSSL_LIB_CTX *libCtx)
{
    int err = 0;
    EVP_MD_CTX *ctx = NULL;
    EVP_MD *md = NULL;
    EVP_PKEY *pkey = NULL;
#ifdef WP_HAVE_ED25519
    const unsigned char *p = ed25519_key_der;
#endif

#ifndef WP_HAVE_ED25519
    (void)libCtx;
    PRINT_MSG("Skipping test - WP_HAVE_ED25519 not defined");
    return 0;
#endif

    err = (ctx = EVP_MD_CTX_new()) == NULL;
    if (err == 0) {
        pkey = d2i_PrivateKey(EVP_PKEY_ED25519, NULL, &p, sizeof(ed25519_key_der));
        err = pkey == NULL;
    }
    if (err == 0) {
        err = EVP_DigestSignInit_ex(ctx, NULL, NULL, libCtx, NULL, pkey, NULL) != 1;
    }
    if (err == 0) {
        err = EVP_DigestSignInit_ex(ctx, NULL, NULL, libCtx, NULL, NULL, NULL) != 1;
    }

    EVP_PKEY_free(pkey);
    EVP_MD_free(md);
    EVP_MD_CTX_free(ctx);

    return err;
}

int test_ecx_null_init(void* data)
{
    int err = 0;
    (void)data;

    err = test_ecx_null_sign_init_ex(osslLibCtx);
    if (err == 0) {
        err = test_ecx_null_sign_init_ex(wpLibCtx);
    }

    return err;
}

#ifdef WP_HAVE_X25519
/*
 * Test that importing an X25519 private key and reading it back via
 * EVP_PKEY_get_params returns the original unclamped bytes.
 * X25519 clamping modifies the first and last byte internally, but the
 * get_params readback must return the original imported bytes.
 */
int test_ecx_x25519_raw_priv_roundtrip(void *data)
{
    int err = 0;
    EVP_PKEY *pkey = NULL;
    /* RFC 7748 Section 6.1 Alice private key -- first byte 0x77 clamps to
     * 0x70, last byte 0x2a clamps to 0x6a. */
    static const unsigned char privKey[] = {
        0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d,
        0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45,
        0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a,
        0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a
    };
    unsigned char readback[32];
    OSSL_PARAM params[2];

    (void)data;

    PRINT_MSG("X25519 raw private key get_params roundtrip");

    pkey = EVP_PKEY_new_raw_private_key_ex(wpLibCtx, "X25519", NULL,
        privKey, sizeof(privKey));
    if (pkey == NULL) {
        PRINT_ERR_MSG("Failed to import X25519 private key");
        err = 1;
    }

    /* Use EVP_PKEY_get_params to exercise the get_params code path
     * (EVP_PKEY_get_raw_private_key uses the export path instead). */
    if (err == 0) {
        params[0] = OSSL_PARAM_construct_octet_string(
            OSSL_PKEY_PARAM_PRIV_KEY, readback, sizeof(readback));
        params[1] = OSSL_PARAM_construct_end();
        if (EVP_PKEY_get_params(pkey, params) != 1) {
            PRINT_ERR_MSG("EVP_PKEY_get_params for priv key failed");
            err = 1;
        }
    }
    if (err == 0) {
        if (params[0].return_size != sizeof(privKey)) {
            PRINT_ERR_MSG("Readback length mismatch: %zu vs %zu",
                          params[0].return_size, sizeof(privKey));
            err = 1;
        }
    }
    if (err == 0) {
        if (memcmp(readback, privKey, sizeof(privKey)) != 0) {
            PRINT_ERR_MSG("X25519 private key get_params does not match "
                          "original (unclamped bytes not restored)");
            PRINT_BUFFER("Got", readback, (int)sizeof(privKey));
            PRINT_BUFFER("Expected", (unsigned char *)privKey,
                         (int)sizeof(privKey));
            err = 1;
        }
    }

    EVP_PKEY_free(pkey);
    return err;
}

/* get_params must size the export buffer from the caller's data_size, not
 * return_size. A reused param can carry a stale/zero return_size from a prior
 * size query; using it would truncate or fail the export. */
int test_ecx_x25519_get_params_stale_ret(void *data)
{
#ifdef WOLFSSL_CURVE25519_BLINDING
    /* Blinded curve25519 needs an RNG attached with wc_curve25519_set_rng(),
     * which wolfProvider does not do yet. Gated on the macro rather than
     * _WIN32 so builds without blinding keep the coverage. */
    PRINT_MSG("X25519 get_params test skipped - curve25519 blinding enabled");
    (void)data;
    return 0;
#else
    int err = 0;
    EVP_PKEY *pkey = NULL;
    static const unsigned char privKey[] = {
        0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d,
        0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45,
        0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a,
        0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a
    };
    /* RFC 7748 Section 6.1 Alice public key, derived from privKey above. */
    static const unsigned char pubKey[] = {
        0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54,
        0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e, 0xf7, 0x5a,
        0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4,
        0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b, 0x4e, 0x6a
    };
    unsigned char readback[32];
    OSSL_PARAM params[2];

    (void)data;

    PRINT_MSG("X25519 get_params with stale (zero) return_size");

    pkey = EVP_PKEY_new_raw_private_key_ex(wpLibCtx, "X25519", NULL,
        privKey, sizeof(privKey));
    if (pkey == NULL) {
        PRINT_ERR_MSG("Failed to import X25519 private key");
        err = 1;
    }

    /* Private key: full 32-byte buffer but return_size forced to 0. */
    if (err == 0) {
        memset(readback, 0, sizeof(readback));
        params[0] = OSSL_PARAM_construct_octet_string(
            OSSL_PKEY_PARAM_PRIV_KEY, readback, sizeof(readback));
        params[0].return_size = 0;
        params[1] = OSSL_PARAM_construct_end();
        if (EVP_PKEY_get_params(pkey, params) != 1) {
            PRINT_ERR_MSG("priv key get_params failed with stale return_size");
            err = 1;
        }
    }
    if (err == 0 && params[0].return_size != sizeof(privKey)) {
        PRINT_ERR_MSG("priv key return_size wrong: %zu", params[0].return_size);
        err = 1;
    }
    if (err == 0 && memcmp(readback, privKey, sizeof(privKey)) != 0) {
        PRINT_ERR_MSG("priv key bytes not returned correctly");
        err = 1;
    }

    /* Public key: same stale-return_size condition on the export path. */
    if (err == 0) {
        memset(readback, 0, sizeof(readback));
        params[0] = OSSL_PARAM_construct_octet_string(
            OSSL_PKEY_PARAM_PUB_KEY, readback, sizeof(readback));
        params[0].return_size = 0;
        params[1] = OSSL_PARAM_construct_end();
        if (EVP_PKEY_get_params(pkey, params) != 1) {
            PRINT_ERR_MSG("pub key get_params failed with stale return_size");
            err = 1;
        }
    }
    if (err == 0 && params[0].return_size != sizeof(pubKey)) {
        PRINT_ERR_MSG("pub key return_size wrong: %zu", params[0].return_size);
        err = 1;
    }
    if (err == 0 && memcmp(readback, pubKey, sizeof(pubKey)) != 0) {
        PRINT_ERR_MSG("pub key bytes not returned correctly");
        err = 1;
    }

    /* Encoded public key: same helper, exercised via its own key string. */
    if (err == 0) {
        memset(readback, 0, sizeof(readback));
        params[0] = OSSL_PARAM_construct_octet_string(
            OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, readback, sizeof(readback));
        params[0].return_size = 0;
        params[1] = OSSL_PARAM_construct_end();
        if (EVP_PKEY_get_params(pkey, params) != 1) {
            PRINT_ERR_MSG("enc pub key get_params failed with stale "
                          "return_size");
            err = 1;
        }
    }
    if (err == 0 && params[0].return_size != sizeof(pubKey)) {
        PRINT_ERR_MSG("enc pub key return_size wrong: %zu",
                      params[0].return_size);
        err = 1;
    }
    if (err == 0 && memcmp(readback, pubKey, sizeof(pubKey)) != 0) {
        PRINT_ERR_MSG("enc pub key bytes not returned correctly");
        err = 1;
    }

    EVP_PKEY_free(pkey);
    return err;
#endif
}

/* A zero-length private key octet string must be rejected without an
 * out-of-bounds read (privData[len-1] with len==0). */
int test_ecx_import_zero_priv(void *data)
{
    int err = 0;
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *pkey = NULL;
    unsigned char *buf = NULL;
    OSSL_PARAM params[2];

    (void)data;

    buf = OPENSSL_malloc(1);
    if (buf == NULL) {
        err = 1;
    }
    if (err == 0) {
        ctx = EVP_PKEY_CTX_new_from_name(wpLibCtx, "X25519", NULL);
        err = ctx == NULL;
    }
    if (err == 0) {
        err = EVP_PKEY_fromdata_init(ctx) != 1;
    }
    if (err == 0) {
        params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PRIV_KEY,
            buf, 0);
        params[1] = OSSL_PARAM_construct_end();
        if (EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_KEYPAIR, params) == 1) {
            PRINT_ERR_MSG("X25519 import accepted zero-length private key");
            err = 1;
        }
    }

    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(ctx);
    OPENSSL_free(buf);
    return err;
}

/* An undersized public key octet string must be rejected without an
 * out-of-bounds read (in[31] and a 32-byte copy out of a shorter buffer).
 * The buffer is heap allocated so ASan sees the overread. */
int test_ecx_import_short_pub(void *data)
{
    int err = 0;
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *pkey = NULL;
    EVP_PKEY *setPkey = NULL;
    unsigned char *buf = NULL;
    /* RFC 7748 Section 6.1 Alice private key. */
    static const unsigned char privKey[] = {
        0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d,
        0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45,
        0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a,
        0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a
    };
    /* Deliberately shorter than CURVE25519_KEYSIZE. */
    const size_t shortLen = 4;
    OSSL_PARAM params[2];

    (void)data;

    PRINT_MSG("X25519 import of undersized public key");

    buf = OPENSSL_malloc(shortLen);
    if (buf == NULL) {
        err = 1;
    }
    if (err == 0) {
        /* Top bit of the last byte set is what triggers the 32-byte copy. */
        memset(buf, 0xff, shortLen);
        ctx = EVP_PKEY_CTX_new_from_name(wpLibCtx, "X25519", NULL);
        err = ctx == NULL;
    }
    if (err == 0) {
        err = EVP_PKEY_fromdata_init(ctx) != 1;
    }
    if (err == 0) {
        params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
            buf, shortLen);
        params[1] = OSSL_PARAM_construct_end();
        if (EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_PUBLIC_KEY, params) == 1) {
            PRINT_ERR_MSG("X25519 fromdata accepted short public key");
            err = 1;
        }
    }

    /* Same undersized buffer through the encoded public key set_params path. */
    if (err == 0) {
        setPkey = EVP_PKEY_new_raw_private_key_ex(wpLibCtx, "X25519", NULL,
            privKey, sizeof(privKey));
        if (setPkey == NULL) {
            PRINT_ERR_MSG("Failed to import X25519 private key");
            err = 1;
        }
    }
    if (err == 0) {
        if (EVP_PKEY_set1_encoded_public_key(setPkey, buf, shortLen) == 1) {
            PRINT_ERR_MSG("X25519 set1_encoded_public_key accepted short key");
            err = 1;
        }
    }

    EVP_PKEY_free(setPkey);
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(ctx);
    OPENSSL_free(buf);
    return err;
}

#endif /* WP_HAVE_X25519 */

int test_ecx_dup(void *data)
{
    int err = 0;
    EVP_PKEY *pkey = NULL;
    EVP_PKEY *dupKey = NULL;
    const unsigned char *p = NULL;

    (void)data;

#ifdef WP_HAVE_ED25519
    PRINT_MSG("Testing ECX dup with Ed25519");

    /* Load key from DER. */
    p = ed25519_key_der;
    pkey = d2i_PrivateKey_ex(EVP_PKEY_ED25519, NULL, &p,
        sizeof(ed25519_key_der), wpLibCtx, NULL);
    if (pkey == NULL) {
        PRINT_MSG("Failed to load Ed25519 key");
        err = 1;
    }

    /* Duplicate the key. */
    if (err == 0) {
        dupKey = EVP_PKEY_dup(pkey);
        if (dupKey == NULL) {
            PRINT_MSG("EVP_PKEY_dup failed");
            err = 1;
        }
    }

    /* Verify the keys are equal. */
    if (err == 0) {
        if (EVP_PKEY_eq(pkey, dupKey) != 1) {
            PRINT_MSG("EVP_PKEY_eq failed after dup");
            err = 1;
        }
    }

    /* Sign with dup, verify with original. */
    if (err == 0) {
        unsigned char sig[ED25519_SIG_SIZE];
        size_t sigLen = sizeof(sig);
        unsigned char msg[32];

        err = RAND_bytes(msg, sizeof(msg)) == 0;

        if (err == 0) {
            PRINT_MSG("Sign with dup key");
            err = test_digest_sign(dupKey, wpLibCtx, msg, sizeof(msg),
                                    NULL, NULL, sig, &sigLen, 0, 0);
        }
        if (err == 0) {
            PRINT_MSG("Verify with original key");
            err = test_digest_verify(pkey, wpLibCtx, msg, sizeof(msg),
                                      NULL, NULL, sig, sigLen, 0, 0);
        }
    }

    /* Sign with original, verify with dup. */
    if (err == 0) {
        unsigned char sig[ED25519_SIG_SIZE];
        size_t sigLen = sizeof(sig);
        unsigned char msg[32];

        err = RAND_bytes(msg, sizeof(msg)) == 0;

        if (err == 0) {
            PRINT_MSG("Sign with original key");
            err = test_digest_sign(pkey, wpLibCtx, msg, sizeof(msg),
                                    NULL, NULL, sig, &sigLen, 0, 0);
        }
        if (err == 0) {
            PRINT_MSG("Verify with dup key");
            err = test_digest_verify(dupKey, wpLibCtx, msg, sizeof(msg),
                                      NULL, NULL, sig, sigLen, 0, 0);
        }
    }

    EVP_PKEY_free(dupKey);
    EVP_PKEY_free(pkey);
    dupKey = NULL;
    pkey = NULL;
#endif /* WP_HAVE_ED25519 */

#ifdef WP_HAVE_ED448
    if (err == 0) {
        PRINT_MSG("Testing ECX dup with Ed448");

        p = ed448_key_der;
        pkey = d2i_PrivateKey_ex(EVP_PKEY_ED448, NULL, &p,
            sizeof(ed448_key_der), wpLibCtx, NULL);
        if (pkey == NULL) {
            PRINT_MSG("Failed to load Ed448 key");
            err = 1;
        }

        if (err == 0) {
            dupKey = EVP_PKEY_dup(pkey);
            if (dupKey == NULL) {
                PRINT_MSG("EVP_PKEY_dup failed for Ed448");
                err = 1;
            }
        }

        if (err == 0) {
            if (EVP_PKEY_eq(pkey, dupKey) != 1) {
                PRINT_MSG("EVP_PKEY_eq failed after Ed448 dup");
                err = 1;
            }
        }

        if (err == 0) {
            unsigned char sig[ED448_SIG_SIZE];
            size_t sigLen = sizeof(sig);
            unsigned char msg[32];

            err = RAND_bytes(msg, sizeof(msg)) == 0;
            if (err == 0) {
                err = test_digest_sign(dupKey, wpLibCtx, msg, sizeof(msg),
                                        NULL, NULL, sig, &sigLen, 0, 0);
            }
            if (err == 0) {
                err = test_digest_verify(pkey, wpLibCtx, msg, sizeof(msg),
                                          NULL, NULL, sig, sigLen, 0, 0);
            }
        }

        EVP_PKEY_free(dupKey);
        EVP_PKEY_free(pkey);
    }
#endif /* WP_HAVE_ED448 */

    return err;
}

#ifdef WP_HAVE_ECX_SHARED_KEY_TEST
/* Fixed, small workload: any failure is a defect, not bad timing. */
#define WP_ECX_SHARED_THREADS   4
#define WP_ECX_SHARED_TRIALS    2
#define WP_ECX_SHARED_MSG       "wp-ecx-shared-key"
/* Shared helpers run for whichever EdDSA types are built. Size the
 * buffers from the types that exist so an Ed25519-only build compiles. */
#if defined(WP_HAVE_ED25519) && defined(WP_HAVE_ED448)
#define WP_ECX_SHARED_SIG_SIZE  MAX(ED25519_SIG_SIZE, ED448_SIG_SIZE)
#define WP_ECX_SHARED_PUB_SIZE  MAX(ED25519_PUB_KEY_SIZE, ED448_PUB_KEY_SIZE)
#elif defined(WP_HAVE_ED448)
#define WP_ECX_SHARED_SIG_SIZE  ED448_SIG_SIZE
#define WP_ECX_SHARED_PUB_SIZE  ED448_PUB_KEY_SIZE
#else
#define WP_ECX_SHARED_SIG_SIZE  ED25519_SIG_SIZE
#define WP_ECX_SHARED_PUB_SIZE  ED25519_PUB_KEY_SIZE
#endif

/* Worker modes: sign and export are first uses of the shared private-only
 * key; verify runs on a shared wolfProvider public key to exercise the verify
 * lock under contention. */
#define WP_ECX_MODE_SIGN    0
#define WP_ECX_MODE_EXPORT  1
#define WP_ECX_MODE_VERIFY  2

typedef struct {
    EVP_PKEY*            key;
    EVP_PKEY*            verifyKey;
    const unsigned char* pub;
    size_t               pubLen;
    size_t               sigLen;
    unsigned char*       vsig;
    size_t               vsigLen;
    const char*          algName;
    /* Start gate: the parent releases every worker together, but only after
     * each one has parked on startCond. A worker bumps ready and signals
     * readyCond; the parent waits for all workers before it sets start. The
     * mutex and condition variables give a real happens-before edge - a plain
     * shared flag would itself be a data race. */
    pthread_mutex_t*     lock;
    pthread_cond_t*      startCond;
    pthread_cond_t*      readyCond;
    int*                 start;
    int*                 ready;
    int                  mode;
    int                  err;
} wp_ecx_shared_args;

/*
 * Sign with the shared key and verify against a separate public-only key, so
 * a bad public half on the shared key cannot hide a bad signature.
 */
static int wp_ecx_shared_sign(wp_ecx_shared_args* w)
{
    int err;
    unsigned char sig[WP_ECX_SHARED_SIG_SIZE];
    size_t sigLen = w->sigLen;
    unsigned char msg[] = WP_ECX_SHARED_MSG;
    EVP_PKEY* pubKey = NULL;

    err = test_digest_sign(w->key, wpLibCtx, msg, sizeof(msg) - 1, NULL, NULL,
        sig, &sigLen, 0, 0);
    if (err == 0) {
        pubKey = EVP_PKEY_new_raw_public_key_ex(osslLibCtx, w->algName, NULL,
            w->pub, w->pubLen);
        err = (pubKey == NULL);
    }
    if (err == 0) {
        err = test_digest_verify(pubKey, osslLibCtx, msg, sizeof(msg) - 1,
            NULL, NULL, sig, sigLen, 0, 0);
    }

    EVP_PKEY_free(pubKey);
    return err;
}

/* Export the public key of the shared key and check the value. */
static int wp_ecx_shared_get_pub(wp_ecx_shared_args* w)
{
    int err;
    unsigned char pub[WP_ECX_SHARED_PUB_SIZE];
    size_t pubLen = sizeof(pub);

    err = EVP_PKEY_get_raw_public_key(w->key, pub, &pubLen) != 1;
    if (err == 0) {
        err = (pubLen != w->pubLen) || (memcmp(pub, w->pub, pubLen) != 0);
    }

    return err;
}

/*
 * Verify a precomputed valid signature through wolfProvider on a public key
 * shared with the other verify workers. Concurrent verify exercises the key
 * mutex that protects the wolfProvider verification state.
 */
static int wp_ecx_shared_verify(wp_ecx_shared_args* w)
{
    unsigned char msg[] = WP_ECX_SHARED_MSG;

    return test_digest_verify(w->verifyKey, wpLibCtx, msg, sizeof(msg) - 1,
        NULL, NULL, w->vsig, w->vsigLen, 0, 0);
}

static void* wp_ecx_shared_key_thread(void* arg)
{
    wp_ecx_shared_args* w = (wp_ecx_shared_args*)arg;

    /* Tell the parent this worker is parked, then wait so that every worker
     * reaches its first use of the key together. */
    pthread_mutex_lock(w->lock);
    (*w->ready)++;
    pthread_cond_broadcast(w->readyCond);
    while (*w->start == 0) {
        pthread_cond_wait(w->startCond, w->lock);
    }
    pthread_mutex_unlock(w->lock);

    if (w->mode == WP_ECX_MODE_EXPORT) {
        w->err = wp_ecx_shared_get_pub(w);
    }
    else if (w->mode == WP_ECX_MODE_VERIFY) {
        w->err = wp_ecx_shared_verify(w);
    }
    else {
        w->err = wp_ecx_shared_sign(w);
    }

    return NULL;
}

/*
 * Create the workers, hold them at the start gate until all have parked, then
 * release them together and join. Returns non-zero if any worker failed or a
 * thread could not be created.
 */
static int wp_ecx_run_workers(wp_ecx_shared_args* workers, int count)
{
    pthread_t tids[WP_ECX_SHARED_THREADS];
    pthread_mutex_t lock;
    pthread_cond_t startCond;
    pthread_cond_t readyCond;
    int start = 0;
    int ready = 0;
    int created = 0;
    int err = 0;
    int i;

    if ((pthread_mutex_init(&lock, NULL) != 0) ||
            (pthread_cond_init(&startCond, NULL) != 0) ||
            (pthread_cond_init(&readyCond, NULL) != 0)) {
        PRINT_ERR_MSG("Failed to init start primitives");
        return 1;
    }

    for (i = 0; i < count; i++) {
        workers[i].lock = &lock;
        workers[i].startCond = &startCond;
        workers[i].readyCond = &readyCond;
        workers[i].start = &start;
        workers[i].ready = &ready;
        if (pthread_create(&tids[i], NULL, wp_ecx_shared_key_thread,
                &workers[i]) != 0) {
            PRINT_ERR_MSG("Failed to create thread %d", i);
            err = 1;
            break;
        }
        created++;
    }

    /* Wait until every worker has parked, then release them together so they
     * hit the first use at the same time. */
    pthread_mutex_lock(&lock);
    while (ready < created) {
        pthread_cond_wait(&readyCond, &lock);
    }
    start = 1;
    pthread_cond_broadcast(&startCond);
    pthread_mutex_unlock(&lock);

    for (i = 0; i < created; i++) {
        pthread_join(tids[i], NULL);
        if (workers[i].err != 0) {
            err = 1;
        }
    }

    pthread_cond_destroy(&readyCond);
    pthread_cond_destroy(&startCond);
    pthread_mutex_destroy(&lock);
    return err;
}

static int wp_ecx_shared_key_first_use(int type, const unsigned char* der,
    size_t derLen, const unsigned char* pub, size_t pubLen,
    const char* algName, size_t sigSize)
{
    int err = 0;
    int t;

    PRINT_MSG("First use of one shared private-only key from %d threads (%s)",
        WP_ECX_SHARED_THREADS, algName);

    for (t = 0; (t < WP_ECX_SHARED_TRIALS) && (err == 0); t++) {
        EVP_PKEY* key = NULL;
        EVP_PKEY* verifyKey = NULL;
        EVP_PKEY* signer = NULL;
        const unsigned char* p = der;
        const unsigned char* sp = der;
        unsigned char msg[] = WP_ECX_SHARED_MSG;
        unsigned char vsig[WP_ECX_SHARED_SIG_SIZE];
        size_t vsigLen = sizeof(vsig);
        wp_ecx_shared_args workers[WP_ECX_SHARED_THREADS];
        int i;

        /* A new key each trial: the public half is only derived on first
         * use, so a used key no longer exercises the derivation. */
        key = d2i_PrivateKey_ex(type, NULL, &p, (long)derLen, wpLibCtx, NULL);
        if (key == NULL) {
            PRINT_ERR_MSG("Failed to load %s private-only key", algName);
            return 1;
        }

        /* A shared wolfProvider public key for the concurrent verify wave,
         * plus a valid signature from an independent signer so the shared key
         * above keeps its public half underived for the first-use wave. */
        verifyKey = EVP_PKEY_new_raw_public_key_ex(wpLibCtx, algName, NULL, pub,
            pubLen);
        signer = d2i_PrivateKey_ex(type, NULL, &sp, (long)derLen, osslLibCtx,
            NULL);
        if ((verifyKey == NULL) || (signer == NULL) ||
                (test_digest_sign(signer, osslLibCtx, msg, sizeof(msg) - 1,
                    NULL, NULL, vsig, &vsigLen, 0, 0) != 0)) {
            PRINT_ERR_MSG("Failed to prepare %s verify workload", algName);
            EVP_PKEY_free(signer);
            EVP_PKEY_free(verifyKey);
            EVP_PKEY_free(key);
            return 1;
        }
        EVP_PKEY_free(signer);

        /* Wave 1: every worker first-uses the one shared private-only key, so
         * the lazy public-key derivation runs under full contention. */
        memset(workers, 0, sizeof(workers));
        for (i = 0; i < WP_ECX_SHARED_THREADS; i++) {
            workers[i].key = key;
            workers[i].pub = pub;
            workers[i].pubLen = pubLen;
            workers[i].sigLen = sigSize;
            workers[i].algName = algName;
            workers[i].mode = (i & 1) ? WP_ECX_MODE_EXPORT : WP_ECX_MODE_SIGN;
        }
        if (wp_ecx_run_workers(workers, WP_ECX_SHARED_THREADS) != 0) {
            PRINT_ERR_MSG("%s first-use wave failed", algName);
            err = 1;
        }

        /* Wave 2: every worker verifies the same signature through the one
         * shared wolfProvider public key, so the verify lock runs under
         * contention. */
        if (err == 0) {
            memset(workers, 0, sizeof(workers));
            for (i = 0; i < WP_ECX_SHARED_THREADS; i++) {
                workers[i].verifyKey = verifyKey;
                workers[i].vsig = vsig;
                workers[i].vsigLen = vsigLen;
                workers[i].algName = algName;
                workers[i].mode = WP_ECX_MODE_VERIFY;
            }
            if (wp_ecx_run_workers(workers, WP_ECX_SHARED_THREADS) != 0) {
                PRINT_ERR_MSG("%s concurrent verify wave failed", algName);
                err = 1;
            }
        }

        EVP_PKEY_free(verifyKey);
        EVP_PKEY_free(key);
    }

    return err;
}
#endif /* WP_HAVE_ECX_SHARED_KEY_TEST */

/*
 * Use one private-only EdDSA key from more than one thread at the same time.
 *
 * A seed-only PKCS#8 key has no public half until wolfProvider derives it.
 * The derivation writes into the shared key object, so it must hold the key
 * mutex. Without it, a thread signs or exports with a partly written public
 * key.
 */
int test_ecx_shared_key_first_use(void *data)
{
    (void)data;

#ifndef WP_HAVE_ECX_SHARED_KEY_TEST
    PRINT_MSG("Skipping shared key first use test (no pthreads)");
    return 0;
#else
    int err = 0;

#ifdef WP_HAVE_ED25519
    if (wp_ecx_shared_key_first_use(EVP_PKEY_ED25519, ed25519_key_der,
            sizeof(ed25519_key_der), ed25519_pub_key_raw,
            sizeof(ed25519_pub_key_raw), "ED25519",
            ED25519_SIG_SIZE) != 0) {
        err = 1;
    }
#endif
#ifdef WP_HAVE_ED448
    if (wp_ecx_shared_key_first_use(EVP_PKEY_ED448, ed448_key_der,
            sizeof(ed448_key_der), ed448_pub_key_raw,
            sizeof(ed448_pub_key_raw), "ED448", ED448_SIG_SIZE) != 0) {
        err = 1;
    }
#endif
    return err;
#endif /* WP_HAVE_ECX_SHARED_KEY_TEST */
}

/* Size the shared buffers from the EdDSA types that are built so an
 * Ed25519-only build compiles. */
#if defined(WP_HAVE_ED25519) && defined(WP_HAVE_ED448)
#define WP_ECX_STREAM_SIG_SIZE  MAX(ED25519_SIG_SIZE, ED448_SIG_SIZE)
#elif defined(WP_HAVE_ED448)
#define WP_ECX_STREAM_SIG_SIZE  ED448_SIG_SIZE
#else
#define WP_ECX_STREAM_SIG_SIZE  ED25519_SIG_SIZE
#endif

#define WP_ECX_STREAM_SPLIT     7

/*
 * Sign the message in two update calls and return the signature.
 */
static int wp_ecx_stream_sign(EVP_PKEY* pkey, const unsigned char* msg,
    size_t msgLen, unsigned char* sig, size_t* sigLen)
{
    int err;
    size_t queryLen = 0;
    EVP_MD_CTX* mdCtx = EVP_MD_CTX_new();

    err = mdCtx == NULL;
    if (err == 0) {
        err = EVP_DigestSignInit_ex(mdCtx, NULL, NULL, wpLibCtx, NULL, pkey,
            NULL) != 1;
    }
    if (err == 0) {
        err = EVP_DigestSignUpdate(mdCtx, msg, WP_ECX_STREAM_SPLIT) != 1;
    }
    if (err == 0) {
        err = EVP_DigestSignUpdate(mdCtx, msg + WP_ECX_STREAM_SPLIT,
            msgLen - WP_ECX_STREAM_SPLIT) != 1;
    }
    /* Query the length first, the way an application sizes its buffer. */
    if (err == 0) {
        err = EVP_DigestSignFinal(mdCtx, NULL, &queryLen) != 1;
    }
    if (err == 0) {
        err = queryLen > *sigLen;
    }
    if (err == 0) {
        *sigLen = queryLen;
        err = EVP_DigestSignFinal(mdCtx, sig, sigLen) != 1;
    }

    EVP_MD_CTX_free(mdCtx);
    return err;
}

/*
 * Verify the signature over the message in two update calls.
 */
static int wp_ecx_stream_verify(EVP_PKEY* pkey, const unsigned char* msg,
    size_t msgLen, const unsigned char* sig, size_t sigLen)
{
    int err;
    EVP_MD_CTX* mdCtx = EVP_MD_CTX_new();

    err = mdCtx == NULL;
    if (err == 0) {
        err = EVP_DigestVerifyInit_ex(mdCtx, NULL, NULL, wpLibCtx, NULL, pkey,
            NULL) != 1;
    }
    if (err == 0) {
        err = EVP_DigestVerifyUpdate(mdCtx, msg, WP_ECX_STREAM_SPLIT) != 1;
    }
    if (err == 0) {
        err = EVP_DigestVerifyUpdate(mdCtx, msg + WP_ECX_STREAM_SPLIT,
            msgLen - WP_ECX_STREAM_SPLIT) != 1;
    }
    if (err == 0) {
        err = EVP_DigestVerifyFinal(mdCtx, sig, sigLen) != 1;
    }

    EVP_MD_CTX_free(mdCtx);
    return err;
}

/*
 * Sign in one call, for comparison with the streamed signature.
 */
static int wp_ecx_oneshot_sign(EVP_PKEY* pkey, const unsigned char* msg,
    size_t msgLen, unsigned char* sig, size_t* sigLen)
{
    int err;
    EVP_MD_CTX* mdCtx = EVP_MD_CTX_new();

    err = mdCtx == NULL;
    if (err == 0) {
        err = EVP_DigestSignInit_ex(mdCtx, NULL, NULL, wpLibCtx, NULL, pkey,
            NULL) != 1;
    }
    if (err == 0) {
        err = EVP_DigestSign(mdCtx, NULL, sigLen, msg, msgLen) != 1;
    }
    if (err == 0) {
        err = EVP_DigestSign(mdCtx, sig, sigLen, msg, msgLen) != 1;
    }

    EVP_MD_CTX_free(mdCtx);
    return err;
}

static int wp_ecx_stream_sign_verify(int type, const unsigned char* keyDer,
    size_t keyDerLen, size_t sigSize, const char* name)
{
    int err = 0;
    const unsigned char* p = keyDer;
    EVP_PKEY* pkey = NULL;
    EVP_PKEY* pkeyOssl = NULL;
    EVP_MD_CTX* mdCtx = NULL;
    unsigned char oneShot[WP_ECX_STREAM_SIG_SIZE];
    unsigned char streamed[WP_ECX_STREAM_SIG_SIZE];
    size_t oneShotLen = sizeof(oneShot);
    size_t streamedLen = sizeof(streamed);
    static const unsigned char msg[] =
        "ECX message split over more than one update call";
    const size_t msgLen = sizeof(msg) - 1;

    PRINT_MSG("Testing ECX streaming sign/verify (%s)", name);

    pkey = d2i_PrivateKey_ex(type, NULL, &p, (long)keyDerLen, wpLibCtx, NULL);
    err = pkey == NULL;
    if (err) {
        PRINT_ERR_MSG("could not create key");
    }

    if (err == 0) {
        err = wp_ecx_oneshot_sign(pkey, msg, msgLen, oneShot, &oneShotLen);
        if (err) {
            PRINT_ERR_MSG("one-shot sign failed");
        }
    }
    if (err == 0) {
        err = wp_ecx_stream_sign(pkey, msg, msgLen, streamed, &streamedLen);
        if (err) {
            PRINT_ERR_MSG("streaming sign failed");
        }
    }
    if (err == 0) {
        err = (oneShotLen != sigSize) || (streamedLen != sigSize);
        if (err) {
            PRINT_ERR_MSG("unexpected signature length");
        }
    }
    /* EdDSA is deterministic, so both paths must produce the same bytes. */
    if (err == 0) {
        err = memcmp(oneShot, streamed, sigSize) != 0;
        if (err) {
            PRINT_ERR_MSG("streamed signature differs from one-shot");
        }
    }
    if (err == 0) {
        err = wp_ecx_stream_verify(pkey, msg, msgLen, streamed, streamedLen);
        if (err) {
            PRINT_ERR_MSG("streaming verify rejected a good signature");
        }
    }

    if (err == 0) {
        PRINT_MSG("Verify streamed signature with OpenSSL (%s)", name);
        p = keyDer;
        pkeyOssl = d2i_PrivateKey_ex(type, NULL, &p, (long)keyDerLen,
            osslLibCtx, NULL);
        err = pkeyOssl == NULL;
    }
    if (err == 0) {
        mdCtx = EVP_MD_CTX_new();
        err = mdCtx == NULL;
    }
    if (err == 0) {
        err = EVP_DigestVerifyInit_ex(mdCtx, NULL, NULL, osslLibCtx, NULL,
            pkeyOssl, NULL) != 1;
    }
    if (err == 0) {
        err = EVP_DigestVerify(mdCtx, streamed, streamedLen, msg, msgLen) != 1;
        if (err) {
            PRINT_ERR_MSG("OpenSSL rejected the streamed signature");
        }
    }

    EVP_MD_CTX_free(mdCtx);
    EVP_PKEY_free(pkeyOssl);
    EVP_PKEY_free(pkey);
    return err;
}

/*
 * EdDSA has no digest of its own, so the message is gathered by the update
 * calls and signed in final. Check that path against the one-shot one.
 */
int test_ecx_stream_sign_verify(void *data)
{
    int err = 0;

    (void)data;

#ifdef WP_HAVE_ED25519
    err = wp_ecx_stream_sign_verify(EVP_PKEY_ED25519, ed25519_key_der,
        sizeof(ed25519_key_der), ED25519_SIG_SIZE, "ed25519");
#endif
#ifdef WP_HAVE_ED448
    if (err == 0) {
        err = wp_ecx_stream_sign_verify(EVP_PKEY_ED448, ed448_key_der,
            sizeof(ed448_key_der), ED448_SIG_SIZE, "ed448");
    }
#endif

    return err;
}

#endif /* defined(WP_HAVE_ED25519) || defined(WP_HAVE_ED448) */

#if defined(WP_HAVE_X25519) || defined(WP_HAVE_X448)

/*
 * Check that the correct security bits are provided for x25519 and x448
 */
int test_ecx_x_security_bits(void *data)
{
    int err = 0;
    (void)data;

    EVP_PKEY *pkey_ossl = NULL;
    EVP_PKEY *pkey_wolf = NULL;
    EVP_PKEY_CTX *ctx_ossl = NULL;
    EVP_PKEY_CTX *ctx_wolf = NULL;

    struct {
        const char *name;
        int expectedBits;
    } types[] = {
#ifdef WP_HAVE_X25519
        { "X25519", 128 },
#endif
#ifdef WP_HAVE_X448
        { "X448", 224 },
#endif
    };

    for (unsigned i = 0; i < ARRAY_SIZE(types) && err == 0; i++) {
        if (err == 0) {
            ctx_ossl = EVP_PKEY_CTX_new_from_name(osslLibCtx, types[i].name,
                NULL);
            err = ctx_ossl == NULL;
        }
        if (err == 0) {
            ctx_wolf = EVP_PKEY_CTX_new_from_name(wpLibCtx, types[i].name,
                NULL);
            err = ctx_wolf == NULL;
        }
        if (err == 0) {
            err = EVP_PKEY_keygen_init(ctx_ossl) != 1;
        }
        if (err == 0) {
            err = EVP_PKEY_keygen_init(ctx_wolf) != 1;
        }
        if (err == 0) {
            pkey_ossl = NULL;
            err = EVP_PKEY_generate(ctx_ossl, &pkey_ossl) != 1;
        }
        if (err == 0) {
            pkey_wolf = NULL;
            err = EVP_PKEY_generate(ctx_wolf, &pkey_wolf) != 1;
        }
        if (err == 0) {
            int sec_ossl = EVP_PKEY_get_security_bits(pkey_ossl);
            int sec_wolf = EVP_PKEY_get_security_bits(pkey_wolf);
            if (sec_ossl != sec_wolf) {
                PRINT_MSG("EVP_PKEY_get_security_bits mismatch for %s:"
                    " OpenSSL %d, wolfProvider %d", types[i].name, sec_ossl,
                    sec_wolf);
                err = 1;
            }
            else if (sec_wolf != types[i].expectedBits) {
                PRINT_MSG("EVP_PKEY_get_security_bits failed for %s:"
                    " expected %d, got %d", types[i].name,
                    types[i].expectedBits, sec_wolf);
                err = 1;
            }
        }

        EVP_PKEY_free(pkey_ossl);
        EVP_PKEY_free(pkey_wolf);
        EVP_PKEY_CTX_free(ctx_ossl);
        EVP_PKEY_CTX_free(ctx_wolf);
        pkey_ossl = NULL;
        pkey_wolf = NULL;
        ctx_ossl = NULL;
        ctx_wolf = NULL;
    }

    return err;
}

#endif /* defined(WP_HAVE_X25519) || defined(WP_HAVE_X448) */

#if defined(WP_HAVE_X25519) || defined(WP_HAVE_ED25519) || \
    defined(WP_HAVE_X448) || defined(WP_HAVE_ED448)
/* OpenSSL's hybrid KEM imports a public key with DOMAIN|PRIVATE selection.
 * All ECX algorithms share this import path. */
int test_ecx_import_pub_with_priv_selection(void *data)
{
    static const char* names[] = {
#ifdef WP_HAVE_X25519
        "X25519",
#endif
#ifdef WP_HAVE_X448
        "X448",
#endif
#ifdef WP_HAVE_ED25519
        "ED25519",
#endif
#ifdef WP_HAVE_ED448
        "ED448",
#endif
    };
    const int selection = OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS |
        OSSL_KEYMGMT_SELECT_PRIVATE_KEY;
    size_t i;
    int err = 0;

    (void)data;
    for (i = 0; (err == 0) && (i < ARRAY_SIZE(names)); i++) {
        EVP_PKEY *source = EVP_PKEY_Q_keygen(osslLibCtx, NULL, names[i]);
        EVP_PKEY *imported = NULL;
        EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(wpLibCtx, names[i], NULL);
        unsigned char pub[57], out[57]; /* Ed448 has the largest public key. */
        size_t pubLen = sizeof(pub), outLen = sizeof(out);
        const OSSL_PARAM *types;
        OSSL_PARAM params[2];

        PRINT_MSG("%s public import with private-key selection", names[i]);
        err = (source == NULL) || (ctx == NULL) ||
            (EVP_PKEY_get_raw_public_key(source, pub, &pubLen) != 1);
        if (err == 0) {
            types = EVP_PKEY_fromdata_settable(ctx, selection);
            err = (OSSL_PARAM_locate_const(types, OSSL_PKEY_PARAM_PUB_KEY) ==
                NULL) || (OSSL_PARAM_locate_const(types,
                OSSL_PKEY_PARAM_PRIV_KEY) == NULL);
        }
        if (err == 0) {
            params[0] = OSSL_PARAM_construct_octet_string(
                OSSL_PKEY_PARAM_PUB_KEY, pub, pubLen);
            params[1] = OSSL_PARAM_construct_end();
            err = (EVP_PKEY_fromdata_init(ctx) != 1) ||
                (EVP_PKEY_fromdata(ctx, &imported, selection, params) != 1) ||
                (EVP_PKEY_get_raw_public_key(imported, out, &outLen) != 1) ||
                (outLen != pubLen) || (memcmp(out, pub, pubLen) != 0);
        }
        EVP_PKEY_free(imported);
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(source);
    }

    return err;
}

/* Ed keys mandate no digest (one-shot signing); X keys have no default. */
int test_ecx_default_digest(void *data)
{
    static const struct {
        const char* name;
        int isEd;
    } types[] = {
#ifdef WP_HAVE_X25519
        { "X25519", 0 },
#endif
#ifdef WP_HAVE_ED25519
        { "ED25519", 1 },
#endif
#ifdef WP_HAVE_X448
        { "X448", 0 },
#endif
#ifdef WP_HAVE_ED448
        { "ED448", 1 },
#endif
    };
    OSSL_LIB_CTX* libCtxs[2];
    int err = 0;
    size_t i, j;

    (void)data;
    libCtxs[0] = osslLibCtx;
    libCtxs[1] = wpLibCtx;

    for (i = 0; (err == 0) && (i < ARRAY_SIZE(types)); i++) {
        for (j = 0; (err == 0) && (j < ARRAY_SIZE(libCtxs)); j++) {
            char md[32] = "";
            int rv;
            int gettable;
            EVP_PKEY* pkey = EVP_PKEY_Q_keygen(libCtxs[j], NULL,
                types[i].name);

            err = (pkey == NULL);
            if (err == 0) {
                rv = EVP_PKEY_get_default_digest_name(pkey, md, sizeof(md));
                gettable = OSSL_PARAM_locate_const(
                    EVP_PKEY_gettable_params(pkey),
                    OSSL_PKEY_PARAM_MANDATORY_DIGEST) != NULL;
                if ((rv != (types[i].isEd ? 2 : -2)) ||
                        (types[i].isEd && (strcmp(md, "UNDEF") != 0)) ||
                        ((j == 1) && (gettable != types[i].isEd))) {
                    PRINT_MSG("%s default digest (%s): %d '%s' gettable %d",
                        types[i].name, (j == 0) ? "OpenSSL" : "wolfProvider",
                        rv, md, gettable);
                    err = 1;
                }
            }
            EVP_PKEY_free(pkey);
        }
    }

    return err;
}

int test_ecx_encoder_import_object(void *data)
{
    static const char* names[] = {
#ifdef WP_HAVE_X25519
        "X25519",
#endif
#ifdef WP_HAVE_ED25519
        "ED25519",
#endif
#ifdef WP_HAVE_X448
        "X448",
#endif
#ifdef WP_HAVE_ED448
        "ED448",
#endif
    };
    int err = 0;
    EVP_PKEY* pkey;
    size_t i;
#ifdef WP_HAVE_ED25519
    unsigned char badPub[ED25519_PUB_KEY_SIZE];
#endif

    (void)data;

    for (i = 0; (err == 0) && (i < ARRAY_SIZE(names)); i++) {
        pkey = EVP_PKEY_Q_keygen(osslLibCtx, NULL, names[i]);
        err = (pkey == NULL);
        if (err == 0) {
            err = test_encoder_import_object(names[i], pkey);
        }
        EVP_PKEY_free(pkey);
    }

#ifdef WP_HAVE_ED25519
    /* An ED25519 public key whose y is not below the field prime. */
    pkey = NULL;
    XMEMSET(badPub, 0xff, sizeof(badPub));
    if (err == 0) {
        pkey = EVP_PKEY_new_raw_public_key_ex(osslLibCtx, "ED25519", NULL,
            badPub, sizeof(badPub));
        err = (pkey == NULL);
    }
    if (err == 0) {
        err = test_encoder_import_object_rejected("ED25519", pkey);
    }
    EVP_PKEY_free(pkey);
#endif

    return err;
}
#endif
