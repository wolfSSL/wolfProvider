/* test_pqc_interop.c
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

/* PQC three-way interop validator.
 *
 * Three independent code paths exercised against each other:
 *   1. wolfProvider (via EVP_PKEY API)
 *   2. OpenSSL default provider (native ML-KEM / ML-DSA; wolfProvider PQC
 *      requires OpenSSL 3.6+, so this runs against the latest OpenSSL release)
 *   3. wolfSSL direct (wc_MlKemKey_* / wc_MlDsaKey_* APIs, no provider)
 *
 * For each algorithm at each NIST level, every cross-pair is tested:
 *   wolfProv enc/sign    -> default     dec/verify
 *   default  enc/sign    -> wolfProv    dec/verify
 *   wolfProv enc/sign    -> wolfssl-dir dec/verify
 *   wolfssl-dir enc/sign -> wolfProv    dec/verify
 *
 * Passing all three pairings proves the raw-key, ciphertext, and signature
 * byte encodings are standards-compliant end-to-end, not just internally
 * round-trippable.
 *
 * A final stage drives a real TLS 1.3 handshake over an in-memory BIO pair
 * with wolfProvider on one peer and the OpenSSL default provider on the other,
 * in both directions, for every PQC key-exchange group (pure ML-KEM and the
 * hybrids X25519MLKEM768 / SecP256r1MLKEM768 / SecP384r1MLKEM1024). This
 * proves the negotiated key-share bytes interoperate on the wire.
 *
 * Usage: test_pqc_interop [provider_path]
 *   provider_path defaults to ".libs" (relative to current dir).
 *   Set WOLFPROV_PATH env var to override.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef WOLFPROV_USER_SETTINGS
#include <user_settings.h>
#endif
#include <wolfssl/options.h>

#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/provider.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/encoder.h>
#include <openssl/decoder.h>
#include <openssl/ssl.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <wolfprovider/settings.h>

#if defined(WP_HAVE_MLKEM) && defined(WP_HAVE_MLDSA)
    #define WP_PQC_INTEROP_MLKEM_MLDSA
#endif
#if defined(WP_HAVE_SLHDSA) && defined(WP_HAVE_SLHDSA_PRIVATE) && \
    (defined(WP_HAVE_SLH_DSA_SHA2_128F) || \
    defined(WP_HAVE_SLH_DSA_SHA2_192F) || \
    defined(WP_HAVE_SLH_DSA_SHAKE_128F))
    #define WP_PQC_INTEROP_SLHDSA_SETS
#endif

#if defined(WP_PQC_INTEROP_MLKEM_MLDSA) || \
    defined(WP_PQC_INTEROP_SLHDSA_SETS)

#ifdef WP_PQC_INTEROP_MLKEM_MLDSA
#include <wolfssl/wolfcrypt/wc_mlkem.h>
#include <wolfssl/wolfcrypt/wc_mldsa.h>
#endif

#ifdef WP_PQC_INTEROP_SLHDSA_SETS
#include <wolfssl/wolfcrypt/wc_slhdsa.h>
#endif
#include <wolfssl/wolfcrypt/random.h>

#define WP_NAME "libwolfprov"

static OSSL_LIB_CTX* wp_ctx;
/* oss_ctx is NULL = use OpenSSL's global default library context. The global
 * ctx auto-loads the default provider on first use, so we don't have to
 * explicitly load it (which can run into per-ctx algorithm registration
 * quirks across OpenSSL builds). wolfProvider stays in its own isolated
 * wp_ctx with an explicit search path. */
#define oss_ctx ((OSSL_LIB_CTX*)NULL)
static OSSL_PROVIDER* wp_prov;
static WC_RNG g_rng;
#ifdef WP_PQC_INTEROP_MLKEM_MLDSA
/* Server identity for the TLS-handshake group interop. Loaded once on the
 * default library context (which always has PEM decoders); the key's own
 * context signs CertificateVerify, independent of the group provider under
 * test. */
static X509* g_cert;
static EVP_PKEY* g_key;
/* ML-DSA certificate + key on each context, for the TLS authentication test:
 * proves ML-DSA is registered as a TLS signature algorithm so an ML-DSA
 * certificate can sign (server) and verify (client) a TLS 1.3 handshake. */
static X509* g_wp_mldsa_cert;
static EVP_PKEY* g_wp_mldsa_key;
static X509* g_oss_mldsa_cert;
static EVP_PKEY* g_oss_mldsa_key;

static int make_mldsa_cert(OSSL_LIB_CTX* lib, X509** certOut,
    EVP_PKEY** keyOut);
#endif

#ifndef CERTS_DIR
#define CERTS_DIR "certs"
#endif

static int load_all(const char* wp_path)
{
    int ok = 1;

    wp_ctx = OSSL_LIB_CTX_new();
    if (wp_ctx == NULL) {
        return 0;
    }
    OSSL_PROVIDER_set_default_search_path(wp_ctx, wp_path);
    wp_prov = OSSL_PROVIDER_load(wp_ctx, WP_NAME);
    if (wp_prov == NULL) {
        fprintf(stderr, "Failed to load wolfProvider\n");
        ERR_print_errors_fp(stderr);
        ok = 0;
    }
    /* The global default provider must advertise PQC for cross-validation. */
    if (ok && !OSSL_PROVIDER_available(NULL, "default")) {
        fprintf(stderr, "OpenSSL default provider unavailable in global "
            "context\n");
        ok = 0;
    }
    if (ok && wc_InitRng(&g_rng) != 0) {
        fprintf(stderr, "wc_InitRng failed\n");
        ok = 0;
    }
#ifdef WP_PQC_INTEROP_MLKEM_MLDSA
    if (ok) {
        BIO* bio = BIO_new_file(CERTS_DIR "/server-cert.pem", "r");
        if (bio != NULL) {
            g_cert = PEM_read_bio_X509(bio, NULL, NULL, NULL);
            BIO_free(bio);
        }
        bio = BIO_new_file(CERTS_DIR "/server-key.pem", "r");
        if (bio != NULL) {
            g_key = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
            BIO_free(bio);
        }
        if ((g_cert == NULL) || (g_key == NULL)) {
            fprintf(stderr, "Failed to load TLS server cert/key from %s\n",
                CERTS_DIR);
            ok = 0;
        }
    }
    if (ok && !make_mldsa_cert(wp_ctx, &g_wp_mldsa_cert, &g_wp_mldsa_key)) {
        fprintf(stderr, "Failed to build wolfProvider ML-DSA certificate\n");
        ok = 0;
    }
    if (ok && !make_mldsa_cert(oss_ctx, &g_oss_mldsa_cert, &g_oss_mldsa_key)) {
        fprintf(stderr, "Failed to build default-provider ML-DSA certificate\n");
        ok = 0;
    }
#endif
    if (!ok) {
        if (wp_prov != NULL) {
            OSSL_PROVIDER_unload(wp_prov);
            wp_prov = NULL;
        }
        OSSL_LIB_CTX_free(wp_ctx);
        wp_ctx = NULL;
    }
    return ok;
}

static void unload_all(void)
{
    wc_FreeRng(&g_rng);
#ifdef WP_PQC_INTEROP_MLKEM_MLDSA
    if (g_wp_mldsa_key) EVP_PKEY_free(g_wp_mldsa_key);
    if (g_wp_mldsa_cert) X509_free(g_wp_mldsa_cert);
    if (g_oss_mldsa_key) EVP_PKEY_free(g_oss_mldsa_key);
    if (g_oss_mldsa_cert) X509_free(g_oss_mldsa_cert);
    if (g_key) EVP_PKEY_free(g_key);
    if (g_cert) X509_free(g_cert);
#endif
    if (wp_prov) OSSL_PROVIDER_unload(wp_prov);
    if (wp_ctx) OSSL_LIB_CTX_free(wp_ctx);
}

#ifdef WP_PQC_INTEROP_MLKEM_MLDSA
/* Map "ML-KEM-512/768/1024" to wolfSSL type enum. */
static int mlkem_name_to_type(const char* alg)
{
    if (strcmp(alg, "ML-KEM-512") == 0)  return WC_ML_KEM_512;
    if (strcmp(alg, "ML-KEM-768") == 0)  return WC_ML_KEM_768;
    if (strcmp(alg, "ML-KEM-1024") == 0) return WC_ML_KEM_1024;
    return -1;
}

/* Map "ML-DSA-44/65/87" to wolfSSL level byte. */
static byte mldsa_name_to_level(const char* alg)
{
    if (strcmp(alg, "ML-DSA-44") == 0) return WC_ML_DSA_44;
    if (strcmp(alg, "ML-DSA-65") == 0) return WC_ML_DSA_65;
    if (strcmp(alg, "ML-DSA-87") == 0) return WC_ML_DSA_87;
    return 0;
}
#endif

/* Pull raw pub/priv bytes out of an EVP_PKEY. priv is optional. */
static int evp_pkey_export_raw(EVP_PKEY* src, unsigned char** pub,
    size_t* pubLen, unsigned char** priv, size_t* privLen)
{
    *pub = NULL; *pubLen = 0;
    if (priv != NULL) { *priv = NULL; *privLen = 0; }

    if (EVP_PKEY_get_octet_string_param(src, OSSL_PKEY_PARAM_PUB_KEY, NULL, 0,
            pubLen) != 1) {
        return 0;
    }
    *pub = OPENSSL_malloc(*pubLen);
    if (*pub == NULL) {
        return 0;
    }
    if (EVP_PKEY_get_octet_string_param(src, OSSL_PKEY_PARAM_PUB_KEY, *pub,
            *pubLen, pubLen) != 1) {
        OPENSSL_free(*pub); *pub = NULL; *pubLen = 0;
        return 0;
    }
    if (priv != NULL) {
        if (EVP_PKEY_get_octet_string_param(src, OSSL_PKEY_PARAM_PRIV_KEY,
                NULL, 0, privLen) == 1) {
            *priv = OPENSSL_malloc(*privLen);
            if (*priv == NULL) {
                OPENSSL_free(*pub); *pub = NULL; *pubLen = 0;
                *privLen = 0;
                return 0;
            }
            if (EVP_PKEY_get_octet_string_param(src, OSSL_PKEY_PARAM_PRIV_KEY,
                    *priv, *privLen, privLen) != 1) {
                OPENSSL_free(*priv); *priv = NULL; *privLen = 0;
            }
        }
    }
    return 1;
}

/* Build an EVP_PKEY from raw pub (and optional priv) on the given lib ctx. */
static EVP_PKEY* evp_pkey_import_raw(OSSL_LIB_CTX* lib, const char* alg,
    const unsigned char* pub, size_t pubLen,
    const unsigned char* priv, size_t privLen)
{
    EVP_PKEY* dst = NULL;
    EVP_PKEY_CTX* dctx = NULL;
    OSSL_PARAM params[3];
    int n = 0;

    dctx = EVP_PKEY_CTX_new_from_name(lib, alg, NULL);
    if (dctx == NULL) return NULL;
    if (EVP_PKEY_fromdata_init(dctx) != 1) goto end;

    if (pub != NULL) {
        params[n++] = OSSL_PARAM_construct_octet_string(
            OSSL_PKEY_PARAM_PUB_KEY, (void*)pub, pubLen);
    }
    if (priv != NULL) {
        params[n++] = OSSL_PARAM_construct_octet_string(
            OSSL_PKEY_PARAM_PRIV_KEY, (void*)priv, privLen);
    }
    params[n] = OSSL_PARAM_construct_end();

    if (EVP_PKEY_fromdata(dctx, &dst, EVP_PKEY_KEYPAIR, params) != 1) {
        dst = NULL;
    }

end:
    if (dst == NULL) ERR_print_errors_fp(stderr);
    EVP_PKEY_CTX_free(dctx);
    return dst;
}

/*
 * ML-KEM helpers
 */

#ifdef WP_PQC_INTEROP_MLKEM_MLDSA
/* wolfProvider keygen for ML-KEM, returns EVP_PKEY in wp_ctx. */
static EVP_PKEY* mlkem_wp_keygen(const char* alg)
{
    EVP_PKEY* k = NULL;
    EVP_PKEY_CTX* g = EVP_PKEY_CTX_new_from_name(wp_ctx, alg, NULL);
    if (g && EVP_PKEY_keygen_init(g) == 1) EVP_PKEY_keygen(g, &k);
    EVP_PKEY_CTX_free(g);
    return k;
}

/* EVP encapsulate (lib determines which provider runs). */
static int evp_encap(OSSL_LIB_CTX* lib, EVP_PKEY* k, unsigned char** ct,
    size_t* ctLen, unsigned char* ss, size_t* ssLen)
{
    int ok = 0;
    EVP_PKEY_CTX* e = EVP_PKEY_CTX_new_from_pkey(lib, k, NULL);
    if (!e || EVP_PKEY_encapsulate_init(e, NULL) != 1) goto end;
    if (EVP_PKEY_encapsulate(e, NULL, ctLen, NULL, ssLen) != 1) goto end;
    *ct = OPENSSL_malloc(*ctLen);
    if (*ct == NULL) goto end;
    ok = (EVP_PKEY_encapsulate(e, *ct, ctLen, ss, ssLen) == 1);
    if (!ok) {
        OPENSSL_free(*ct);
        *ct = NULL;
    }
end:
    EVP_PKEY_CTX_free(e);
    return ok;
}

/* EVP decapsulate. */
static int evp_decap(OSSL_LIB_CTX* lib, EVP_PKEY* k, unsigned char* ss,
    size_t* ssLen, const unsigned char* ct, size_t ctLen)
{
    int ok = 0;
    EVP_PKEY_CTX* d = EVP_PKEY_CTX_new_from_pkey(lib, k, NULL);
    if (!d || EVP_PKEY_decapsulate_init(d, NULL) != 1) goto end;
    ok = (EVP_PKEY_decapsulate(d, ss, ssLen, ct, ctLen) == 1);
end:
    EVP_PKEY_CTX_free(d);
    return ok;
}

/* wolfSSL-direct encapsulate using wc_* APIs (no provider involved).
 * Pub bytes loaded from raw, ct + ss returned. */
static int wc_mlkem_encap_direct(const char* alg, const unsigned char* pub,
    size_t pubLen, unsigned char** ct, size_t* ctLen,
    unsigned char* ss, size_t ssCap)
{
    MlKemKey key;
    int rc;
    word32 ctSize = 0;
    int type = mlkem_name_to_type(alg);

    if (wc_MlKemKey_Init(&key, type, NULL, INVALID_DEVID) != 0) return 0;
    rc = wc_MlKemKey_DecodePublicKey(&key, pub, (word32)pubLen);
    if (rc != 0) { wc_MlKemKey_Free(&key); return 0; }
    rc = wc_MlKemKey_CipherTextSize(&key, &ctSize);
    if (rc != 0) { wc_MlKemKey_Free(&key); return 0; }
    if (ssCap < WC_ML_KEM_SS_SZ) { wc_MlKemKey_Free(&key); return 0; }
    *ct = OPENSSL_malloc(ctSize);
    if (*ct == NULL) { wc_MlKemKey_Free(&key); return 0; }
    *ctLen = ctSize;
    rc = wc_MlKemKey_Encapsulate(&key, *ct, ss, &g_rng);
    wc_MlKemKey_Free(&key);
    if (rc != 0) {
        OPENSSL_free(*ct);
        *ct = NULL;
        return 0;
    }
    return 1;
}

/* wolfSSL-direct decapsulate. */
static int wc_mlkem_decap_direct(const char* alg, const unsigned char* priv,
    size_t privLen, const unsigned char* ct, size_t ctLen,
    unsigned char* ss, size_t ssCap)
{
    MlKemKey key;
    int rc;
    int type = mlkem_name_to_type(alg);

    if (wc_MlKemKey_Init(&key, type, NULL, INVALID_DEVID) != 0) return 0;
    PRIVATE_KEY_UNLOCK();
    rc = wc_MlKemKey_DecodePrivateKey(&key, priv, (word32)privLen);
    PRIVATE_KEY_LOCK();
    if (rc != 0) { wc_MlKemKey_Free(&key); return 0; }
    if (ssCap < WC_ML_KEM_SS_SZ) { wc_MlKemKey_Free(&key); return 0; }
    PRIVATE_KEY_UNLOCK();
    rc = wc_MlKemKey_Decapsulate(&key, ss, ct, (word32)ctLen);
    PRIVATE_KEY_LOCK();
    wc_MlKemKey_Free(&key);
    return rc == 0;
}

/*
 * ML-DSA helpers
 */

static EVP_PKEY* mldsa_wp_keygen(const char* alg)
{
    EVP_PKEY* k = NULL;
    EVP_PKEY_CTX* g = EVP_PKEY_CTX_new_from_name(wp_ctx, alg, NULL);
    if (g && EVP_PKEY_keygen_init(g) == 1) EVP_PKEY_keygen(g, &k);
    EVP_PKEY_CTX_free(g);
    return k;
}
#endif

static int evp_sign(OSSL_LIB_CTX* lib, EVP_PKEY* k, const unsigned char* msg,
    size_t msgLen, unsigned char** sig, size_t* sigLen)
{
    int ok = 0;
    EVP_MD_CTX* s = EVP_MD_CTX_new();
    if (s == NULL) return 0;
    if (EVP_DigestSignInit_ex(s, NULL, NULL, lib, NULL, k, NULL) != 1) goto end;
    if (EVP_DigestSign(s, NULL, sigLen, msg, msgLen) != 1) goto end;
    *sig = OPENSSL_malloc(*sigLen);
    if (*sig == NULL) goto end;
    ok = (EVP_DigestSign(s, *sig, sigLen, msg, msgLen) == 1);
    if (!ok) {
        OPENSSL_free(*sig);
        *sig = NULL;
    }
end:
    EVP_MD_CTX_free(s);
    return ok;
}

static int evp_verify(OSSL_LIB_CTX* lib, EVP_PKEY* k, const unsigned char* msg,
    size_t msgLen, const unsigned char* sig, size_t sigLen)
{
    int ok = 0;
    EVP_MD_CTX* v = EVP_MD_CTX_new();
    if (v == NULL) return 0;
    if (EVP_DigestVerifyInit_ex(v, NULL, NULL, lib, NULL, k, NULL) != 1)
        goto end;
    ok = (EVP_DigestVerify(v, sig, sigLen, msg, msgLen) == 1);
end:
    EVP_MD_CTX_free(v);
    return ok;
}

#ifdef WP_PQC_INTEROP_MLKEM_MLDSA
/* wolfSSL-direct sign using wc_MlDsaKey_SignCtx with empty context
 * (FIPS 204 pure ML-DSA). */
static int wc_mldsa_sign_direct(const char* alg, const unsigned char* priv,
    size_t privLen, const unsigned char* msg, size_t msgLen,
    unsigned char** sig, size_t* sigLen)
{
    wc_MlDsaKey key;
    int rc;
    word32 outLen;
    int sigSz;
    byte level = mldsa_name_to_level(alg);

    if (wc_MlDsaKey_Init(&key, NULL, INVALID_DEVID) != 0) return 0;
    if (wc_MlDsaKey_SetParams(&key, level) != 0) {
        wc_MlDsaKey_Free(&key); return 0;
    }
    PRIVATE_KEY_UNLOCK();
    rc = wc_MlDsaKey_ImportPrivRaw(&key, priv, (word32)privLen);
    PRIVATE_KEY_LOCK();
    if (rc != 0) { wc_MlDsaKey_Free(&key); return 0; }
    sigSz = wc_MlDsaKey_SigSize(&key);
    if (sigSz <= 0) { wc_MlDsaKey_Free(&key); return 0; }
    *sig = OPENSSL_malloc(sigSz);
    if (*sig == NULL) { wc_MlDsaKey_Free(&key); return 0; }
    outLen = (word32)sigSz;
    PRIVATE_KEY_UNLOCK();
    rc = wc_MlDsaKey_SignCtx(&key, NULL, 0, *sig, &outLen, msg, (word32)msgLen,
        &g_rng);
    PRIVATE_KEY_LOCK();
    wc_MlDsaKey_Free(&key);
    if (rc != 0) { OPENSSL_free(*sig); *sig = NULL; return 0; }
    *sigLen = outLen;
    return 1;
}

/* wolfSSL-direct verify. */
static int wc_mldsa_verify_direct(const char* alg, const unsigned char* pub,
    size_t pubLen, const unsigned char* msg, size_t msgLen,
    const unsigned char* sig, size_t sigLen)
{
    wc_MlDsaKey key;
    int rc;
    int res = 0;
    byte level = mldsa_name_to_level(alg);

    if (wc_MlDsaKey_Init(&key, NULL, INVALID_DEVID) != 0) return 0;
    if (wc_MlDsaKey_SetParams(&key, level) != 0) {
        wc_MlDsaKey_Free(&key); return 0;
    }
    rc = wc_MlDsaKey_ImportPubRaw(&key, pub, (word32)pubLen);
    if (rc != 0) { wc_MlDsaKey_Free(&key); return 0; }
    rc = wc_MlDsaKey_VerifyCtx(&key, sig, (word32)sigLen, NULL, 0, msg,
        (word32)msgLen, &res);
    wc_MlDsaKey_Free(&key);
    return rc == 0 && res == 1;
}

/*
 * Test cases - each is one cross-pair.
 */

/* wolfProvider encap -> partner decap (partner=default OR direct). */
static int test_mlkem_pair_wp_to(const char* alg, const char* partner)
{
    int ok = 0;
    EVP_PKEY* wp_key = mlkem_wp_keygen(alg);
    EVP_PKEY* part_key = NULL;
    unsigned char* pub = NULL;
    unsigned char* priv = NULL;
    unsigned char* ct = NULL;
    unsigned char ss1[32], ss2[32];
    size_t pubLen = 0, privLen = 0, ctLen = 0;
    size_t ss1Len = sizeof(ss1), ss2Len = sizeof(ss2);

    if (!wp_key) goto end;
    if (!evp_pkey_export_raw(wp_key, &pub, &pubLen, &priv, &privLen)) goto end;

    /* wolfProvider encapsulates. */
    if (!evp_encap(wp_ctx, wp_key, &ct, &ctLen, ss1, &ss1Len)) goto end;

    if (strcmp(partner, "default") == 0) {
        part_key = evp_pkey_import_raw(oss_ctx, alg, pub, pubLen, priv,
            privLen);
        if (!part_key) goto end;
        if (!evp_decap(oss_ctx, part_key, ss2, &ss2Len, ct, ctLen)) goto end;
    }
    else { /* direct */
        if (!wc_mlkem_decap_direct(alg, priv, privLen, ct, ctLen, ss2,
                sizeof(ss2))) goto end;
        ss2Len = WC_ML_KEM_SS_SZ;
    }
    ok = (ss1Len == ss2Len) && memcmp(ss1, ss2, ss1Len) == 0;

end:
    if (!ok) ERR_print_errors_fp(stderr);
    printf("  %-12s wolfProv enc -> %-7s dec : %s\n", alg, partner,
        ok ? "PASS" : "FAIL");
    OPENSSL_free(pub);
    OPENSSL_clear_free(priv, privLen);
    OPENSSL_free(ct);
    EVP_PKEY_free(wp_key);
    EVP_PKEY_free(part_key);
    return ok;
}

/* partner encap -> wolfProvider decap. */
static int test_mlkem_pair_to_wp(const char* alg, const char* partner)
{
    int ok = 0;
    EVP_PKEY* wp_key = mlkem_wp_keygen(alg);
    EVP_PKEY* part_key = NULL;
    unsigned char* pub = NULL;
    unsigned char* priv = NULL;
    unsigned char* ct = NULL;
    unsigned char ss1[32], ss2[32];
    size_t pubLen = 0, privLen = 0, ctLen = 0;
    size_t ss1Len = sizeof(ss1), ss2Len = sizeof(ss2);

    if (!wp_key) goto end;
    if (!evp_pkey_export_raw(wp_key, &pub, &pubLen, &priv, &privLen)) goto end;

    if (strcmp(partner, "default") == 0) {
        part_key = evp_pkey_import_raw(oss_ctx, alg, pub, pubLen, NULL, 0);
        if (!part_key) goto end;
        if (!evp_encap(oss_ctx, part_key, &ct, &ctLen, ss1, &ss1Len)) goto end;
    }
    else { /* direct */
        if (!wc_mlkem_encap_direct(alg, pub, pubLen, &ct, &ctLen, ss1,
                sizeof(ss1))) goto end;
        ss1Len = WC_ML_KEM_SS_SZ;
    }

    if (!evp_decap(wp_ctx, wp_key, ss2, &ss2Len, ct, ctLen)) goto end;
    ok = (ss1Len == ss2Len) && memcmp(ss1, ss2, ss1Len) == 0;

end:
    if (!ok) ERR_print_errors_fp(stderr);
    printf("  %-12s %-7s enc  -> wolfProv dec : %s\n", alg, partner,
        ok ? "PASS" : "FAIL");
    OPENSSL_free(pub);
    OPENSSL_clear_free(priv, privLen);
    OPENSSL_free(ct);
    EVP_PKEY_free(wp_key);
    EVP_PKEY_free(part_key);
    return ok;
}

static const char* mldsa_msg =
    "wolfProvider three-way ML-DSA interop validation message";

/* wolfProvider sign -> partner verify. */
static int test_mldsa_pair_wp_to(const char* alg, const char* partner)
{
    int ok = 0;
    EVP_PKEY* wp_key = mldsa_wp_keygen(alg);
    EVP_PKEY* part_key = NULL;
    unsigned char* pub = NULL;
    unsigned char* priv = NULL;
    unsigned char* sig = NULL;
    size_t pubLen = 0, privLen = 0, sigLen = 0;
    size_t msgLen = strlen(mldsa_msg);

    if (!wp_key) goto end;
    if (!evp_pkey_export_raw(wp_key, &pub, &pubLen, &priv, &privLen)) goto end;

    if (!evp_sign(wp_ctx, wp_key, (const unsigned char*)mldsa_msg, msgLen,
            &sig, &sigLen)) goto end;

    if (strcmp(partner, "default") == 0) {
        part_key = evp_pkey_import_raw(oss_ctx, alg, pub, pubLen, NULL, 0);
        if (!part_key) goto end;
        ok = evp_verify(oss_ctx, part_key, (const unsigned char*)mldsa_msg,
            msgLen, sig, sigLen);
    }
    else { /* direct */
        ok = wc_mldsa_verify_direct(alg, pub, pubLen,
            (const unsigned char*)mldsa_msg, msgLen, sig, sigLen);
    }

end:
    if (!ok) ERR_print_errors_fp(stderr);
    printf("  %-12s wolfProv sign -> %-7s vrfy: %s\n", alg, partner,
        ok ? "PASS" : "FAIL");
    OPENSSL_free(pub);
    OPENSSL_clear_free(priv, privLen);
    OPENSSL_free(sig);
    EVP_PKEY_free(wp_key);
    EVP_PKEY_free(part_key);
    return ok;
}

/* partner sign -> wolfProvider verify. */
static int test_mldsa_pair_to_wp(const char* alg, const char* partner)
{
    int ok = 0;
    EVP_PKEY* wp_key = mldsa_wp_keygen(alg);
    EVP_PKEY* part_key = NULL;
    unsigned char* pub = NULL;
    unsigned char* priv = NULL;
    unsigned char* sig = NULL;
    size_t pubLen = 0, privLen = 0, sigLen = 0;
    size_t msgLen = strlen(mldsa_msg);

    if (!wp_key) goto end;
    if (!evp_pkey_export_raw(wp_key, &pub, &pubLen, &priv, &privLen)) goto end;

    if (strcmp(partner, "default") == 0) {
        part_key = evp_pkey_import_raw(oss_ctx, alg, pub, pubLen, priv,
            privLen);
        if (!part_key) goto end;
        if (!evp_sign(oss_ctx, part_key, (const unsigned char*)mldsa_msg,
                msgLen, &sig, &sigLen)) goto end;
    }
    else { /* direct */
        if (!wc_mldsa_sign_direct(alg, priv, privLen,
                (const unsigned char*)mldsa_msg, msgLen, &sig, &sigLen))
            goto end;
    }

    ok = evp_verify(wp_ctx, wp_key, (const unsigned char*)mldsa_msg, msgLen,
        sig, sigLen);

end:
    if (!ok) ERR_print_errors_fp(stderr);
    printf("  %-12s %-7s sign  -> wolfProv vrfy: %s\n", alg, partner,
        ok ? "PASS" : "FAIL");
    OPENSSL_free(pub);
    OPENSSL_clear_free(priv, privLen);
    OPENSSL_free(sig);
    EVP_PKEY_free(wp_key);
    EVP_PKEY_free(part_key);
    return ok;
}
#endif


#ifdef WP_PQC_INTEROP_SLHDSA_SETS

static const char* slhdsa_msg =
    "SLH-DSA three-way interop message (FIPS 205).";

/* Map a registered SLH-DSA name to its wolfCrypt parameter set. */
static int slhdsa_name_to_param(const char* alg, enum SlhDsaParam* param)
{
    static const struct {
        const char* name;
        enum SlhDsaParam param;
    } map[] = {
#ifdef WP_HAVE_SLH_DSA_SHA2_128F
        { "SLH-DSA-SHA2-128f",  SLHDSA_SHA2_128F  },
#endif
#ifdef WP_HAVE_SLH_DSA_SHA2_192F
        { "SLH-DSA-SHA2-192f",  SLHDSA_SHA2_192F  },
#endif
#ifdef WP_HAVE_SLH_DSA_SHAKE_128F
        { "SLH-DSA-SHAKE-128f", SLHDSA_SHAKE128F  },
#endif
    };
    size_t i;

    for (i = 0; i < sizeof(map) / sizeof(map[0]); i++) {
        if (strcmp(alg, map[i].name) == 0) {
            *param = map[i].param;
            return 1;
        }
    }
    return 0;
}

static EVP_PKEY* slhdsa_wp_keygen(const char* alg)
{
    EVP_PKEY* k = NULL;
    EVP_PKEY_CTX* g = EVP_PKEY_CTX_new_from_name(wp_ctx, alg, NULL);
    if (g && EVP_PKEY_keygen_init(g) == 1) EVP_PKEY_keygen(g, &k);
    EVP_PKEY_CTX_free(g);
    return k;
}

/* wolfSSL-direct sign with an empty context string (FIPS 205 pure SLH-DSA). */
static int wc_slhdsa_sign_direct(const char* alg, const unsigned char* priv,
    size_t privLen, const unsigned char* msg, size_t msgLen,
    unsigned char** sig, size_t* sigLen)
{
    SlhDsaKey key;
    enum SlhDsaParam param;
    int rc;
    int sigSz;
    word32 outLen;

    if (!slhdsa_name_to_param(alg, &param)) return 0;
    if (wc_SlhDsaKey_Init(&key, param, NULL, INVALID_DEVID) != 0) return 0;
    rc = wc_SlhDsaKey_ImportPrivate(&key, priv, (word32)privLen);
    if (rc != 0) { wc_SlhDsaKey_Free(&key); return 0; }
    sigSz = wc_SlhDsaKey_SigSize(&key);
    if (sigSz <= 0) { wc_SlhDsaKey_Free(&key); return 0; }
    *sig = OPENSSL_malloc(sigSz);
    if (*sig == NULL) { wc_SlhDsaKey_Free(&key); return 0; }
    outLen = (word32)sigSz;
    rc = wc_SlhDsaKey_Sign(&key, NULL, 0, msg, (word32)msgLen, *sig, &outLen,
        &g_rng);
    wc_SlhDsaKey_Free(&key);
    if (rc != 0) { OPENSSL_free(*sig); *sig = NULL; return 0; }
    *sigLen = outLen;
    return 1;
}

/* wolfSSL-direct verify. */
static int wc_slhdsa_verify_direct(const char* alg, const unsigned char* pub,
    size_t pubLen, const unsigned char* msg, size_t msgLen,
    const unsigned char* sig, size_t sigLen)
{
    SlhDsaKey key;
    enum SlhDsaParam param;
    int rc;

    if (!slhdsa_name_to_param(alg, &param)) return 0;
    if (wc_SlhDsaKey_Init(&key, param, NULL, INVALID_DEVID) != 0) return 0;
    rc = wc_SlhDsaKey_ImportPublic(&key, pub, (word32)pubLen);
    if (rc != 0) { wc_SlhDsaKey_Free(&key); return 0; }
    rc = wc_SlhDsaKey_Verify(&key, NULL, 0, msg, (word32)msgLen, sig,
        (word32)sigLen);
    wc_SlhDsaKey_Free(&key);
    return rc == 0;
}

/* wolfProvider sign -> partner verify (partner=default OR direct). */
static int test_slhdsa_pair_wp_to(const char* alg, const char* partner)
{
    int ok = 0;
    EVP_PKEY* wp_key = slhdsa_wp_keygen(alg);
    EVP_PKEY* part_key = NULL;
    unsigned char* pub = NULL;
    unsigned char* priv = NULL;
    unsigned char* sig = NULL;
    size_t pubLen = 0, privLen = 0, sigLen = 0;
    size_t msgLen = strlen(slhdsa_msg);

    if (!wp_key) goto end;
    if (!evp_pkey_export_raw(wp_key, &pub, &pubLen, &priv, &privLen)) goto end;

    if (!evp_sign(wp_ctx, wp_key, (const unsigned char*)slhdsa_msg, msgLen,
            &sig, &sigLen)) goto end;

    if (strcmp(partner, "default") == 0) {
        part_key = evp_pkey_import_raw(oss_ctx, alg, pub, pubLen, NULL, 0);
        if (!part_key) goto end;
        ok = evp_verify(oss_ctx, part_key, (const unsigned char*)slhdsa_msg,
            msgLen, sig, sigLen);
    }
    else { /* direct */
        ok = wc_slhdsa_verify_direct(alg, pub, pubLen,
            (const unsigned char*)slhdsa_msg, msgLen, sig, sigLen);
    }

end:
    if (!ok) ERR_print_errors_fp(stderr);
    printf("  %-18s wolfProv sign -> %-7s vrfy: %s\n", alg, partner,
        ok ? "PASS" : "FAIL");
    OPENSSL_free(pub);
    OPENSSL_clear_free(priv, privLen);
    OPENSSL_free(sig);
    EVP_PKEY_free(wp_key);
    EVP_PKEY_free(part_key);
    return ok;
}

/* partner sign -> wolfProvider verify. */
static int test_slhdsa_pair_to_wp(const char* alg, const char* partner)
{
    int ok = 0;
    EVP_PKEY* wp_key = slhdsa_wp_keygen(alg);
    EVP_PKEY* part_key = NULL;
    unsigned char* pub = NULL;
    unsigned char* priv = NULL;
    unsigned char* sig = NULL;
    size_t pubLen = 0, privLen = 0, sigLen = 0;
    size_t msgLen = strlen(slhdsa_msg);

    if (!wp_key) goto end;
    if (!evp_pkey_export_raw(wp_key, &pub, &pubLen, &priv, &privLen)) goto end;

    if (strcmp(partner, "default") == 0) {
        part_key = evp_pkey_import_raw(oss_ctx, alg, pub, pubLen, priv,
            privLen);
        if (!part_key) goto end;
        if (!evp_sign(oss_ctx, part_key, (const unsigned char*)slhdsa_msg,
                msgLen, &sig, &sigLen)) goto end;
    }
    else { /* direct */
        if (!wc_slhdsa_sign_direct(alg, priv, privLen,
                (const unsigned char*)slhdsa_msg, msgLen, &sig, &sigLen))
            goto end;
    }

    ok = evp_verify(wp_ctx, wp_key, (const unsigned char*)slhdsa_msg, msgLen,
        sig, sigLen);

end:
    if (!ok) ERR_print_errors_fp(stderr);
    printf("  %-18s %-7s sign  -> wolfProv vrfy: %s\n", alg, partner,
        ok ? "PASS" : "FAIL");
    OPENSSL_free(pub);
    OPENSSL_clear_free(priv, privLen);
    OPENSSL_free(sig);
    EVP_PKEY_free(wp_key);
    EVP_PKEY_free(part_key);
    return ok;
}

static EVP_PKEY* slhdsa_encode_decode(EVP_PKEY* source, const char* alg,
    int selection, const char* format, const char* structure,
    const char* encProp, OSSL_LIB_CTX* decLib, const char* decProp)
{
    EVP_PKEY* decoded = NULL;
    OSSL_ENCODER_CTX* ectx = NULL;
    OSSL_DECODER_CTX* dctx = NULL;
    BIO* bio = NULL;
    FILE* file = NULL;

    file = tmpfile();
    if (file == NULL) {
        goto end;
    }
    bio = BIO_new_fp(file, BIO_NOCLOSE);
    if (bio == NULL) {
        goto end;
    }
    ectx = OSSL_ENCODER_CTX_new_for_pkey(source, selection, format, structure,
        encProp);
    if ((ectx == NULL) ||
            (OSSL_ENCODER_to_bio(ectx, bio) != 1) ||
            (BIO_flush(bio) != 1) || (fseek(file, 0, SEEK_SET) != 0)) {
        goto end;
    }
    dctx = OSSL_DECODER_CTX_new_for_pkey(&decoded, format, structure, alg,
        selection, decLib, decProp);
    if ((dctx == NULL) || (OSSL_DECODER_from_bio(dctx, bio) != 1)) {
        EVP_PKEY_free(decoded);
        decoded = NULL;
    }

end:
    OSSL_DECODER_CTX_free(dctx);
    OSSL_ENCODER_CTX_free(ectx);
    BIO_free(bio);
    if (file != NULL) {
        fclose(file);
    }
    return decoded;
}

static int test_slhdsa_format_direction(const char* alg, const char* format,
    EVP_PKEY* source, const char* encProp, OSSL_LIB_CTX* decLib,
    const char* decProp, const char* direction)
{
    int ok = 0;
    EVP_PKEY* privateKey = NULL;
    EVP_PKEY* publicKey = NULL;
    unsigned char* sourcePub = NULL;
    unsigned char* sourcePriv = NULL;
    unsigned char* decodedPub = NULL;
    unsigned char* decodedPriv = NULL;
    unsigned char* publicOnly = NULL;
    unsigned char* sig = NULL;
    size_t sourcePubLen = 0;
    size_t sourcePrivLen = 0;
    size_t decodedPubLen = 0;
    size_t decodedPrivLen = 0;
    size_t publicOnlyLen = 0;
    size_t sigLen = 0;

    privateKey = slhdsa_encode_decode(source, alg,
        OSSL_KEYMGMT_SELECT_KEYPAIR, format, "PrivateKeyInfo", encProp,
        decLib, decProp);
    publicKey = slhdsa_encode_decode(source, alg,
        OSSL_KEYMGMT_SELECT_PUBLIC_KEY, format, "SubjectPublicKeyInfo",
        encProp, decLib, decProp);
    if ((privateKey == NULL) || (publicKey == NULL)) goto end;
    if (!evp_pkey_export_raw(source, &sourcePub, &sourcePubLen, &sourcePriv,
            &sourcePrivLen)) goto end;
    if (!evp_pkey_export_raw(privateKey, &decodedPub, &decodedPubLen,
            &decodedPriv, &decodedPrivLen)) goto end;
    if (!evp_pkey_export_raw(publicKey, &publicOnly, &publicOnlyLen, NULL,
            NULL)) goto end;
    if ((sourcePubLen != decodedPubLen) ||
            (memcmp(sourcePub, decodedPub, sourcePubLen) != 0) ||
            (sourcePrivLen != decodedPrivLen) ||
            (memcmp(sourcePriv, decodedPriv, sourcePrivLen) != 0) ||
            (sourcePubLen != publicOnlyLen) ||
            (memcmp(sourcePub, publicOnly, sourcePubLen) != 0)) goto end;
    if (!evp_sign(decLib, privateKey, (const unsigned char*)slhdsa_msg,
            strlen(slhdsa_msg), &sig, &sigLen)) goto end;
    ok = evp_verify(decLib, publicKey, (const unsigned char*)slhdsa_msg,
        strlen(slhdsa_msg), sig, sigLen);

end:
    if (!ok) ERR_print_errors_fp(stderr);
    printf("  %-4s %-19s %s: %s\n", format, alg, direction,
        ok ? "PASS" : "FAIL");
    OPENSSL_free(sig);
    OPENSSL_free(publicOnly);
    OPENSSL_clear_free(decodedPriv, decodedPrivLen);
    OPENSSL_free(decodedPub);
    OPENSSL_clear_free(sourcePriv, sourcePrivLen);
    OPENSSL_free(sourcePub);
    EVP_PKEY_free(publicKey);
    EVP_PKEY_free(privateKey);
    return ok;
}

static int test_slhdsa_format_interop(const char* alg)
{
    int ok = 1;
    EVP_PKEY* wpKey = NULL;
    EVP_PKEY* osslKey = NULL;
    unsigned char* pub = NULL;
    unsigned char* priv = NULL;
    size_t pubLen = 0;
    size_t privLen = 0;
    const char* formats[] = { "DER", "PEM" };
    size_t i;

    wpKey = slhdsa_wp_keygen(alg);
    if ((wpKey == NULL) ||
            !evp_pkey_export_raw(wpKey, &pub, &pubLen, &priv, &privLen)) {
        ok = 0;
        goto end;
    }
    osslKey = evp_pkey_import_raw(oss_ctx, alg, pub, pubLen, priv, privLen);
    if (osslKey == NULL) {
        ok = 0;
        goto end;
    }
    for (i = 0; (i < sizeof(formats) / sizeof(formats[0])) && ok; i++) {
        ok = test_slhdsa_format_direction(alg, formats[i], wpKey,
            "provider=libwolfprov", oss_ctx, "provider=default",
            "wolfProv -> default");
        if (ok) {
            ok = test_slhdsa_format_direction(alg, formats[i], osslKey,
                "provider=default", wp_ctx, NULL,
                "default -> wolfProv");
        }
    }

end:
    OPENSSL_clear_free(priv, privLen);
    OPENSSL_free(pub);
    EVP_PKEY_free(osslKey);
    EVP_PKEY_free(wpKey);
    return ok;
}

#endif /* WP_PQC_INTEROP_SLHDSA_SETS */

#ifdef WP_PQC_INTEROP_MLKEM_MLDSA
/*
 * TLS 1.3 group interop - drives a real handshake over an in-memory BIO pair
 * with one peer on wolfProvider's library context and the other on OpenSSL's
 * default context, proving the key-exchange byte format (ML-KEM ciphertext /
 * shared secret, and the classical share for hybrids) interoperates both ways.
 */

/* Run the handshake to completion over a BIO pair. Returns 1 on success. */
static int tls_drive_handshake(SSL* client, SSL* server)
{
    int ok = 0;
    int i;
    int cdone = 0;
    int sdone = 0;
    int rc;
    int err;

    for (i = 0; i < 64; i++) {
        if (!cdone) {
            rc = SSL_do_handshake(client);
            if (rc == 1) {
                cdone = 1;
            }
            else {
                err = SSL_get_error(client, rc);
                if ((err != SSL_ERROR_WANT_READ) &&
                        (err != SSL_ERROR_WANT_WRITE)) {
                    break;
                }
            }
        }
        if (!sdone) {
            rc = SSL_do_handshake(server);
            if (rc == 1) {
                sdone = 1;
            }
            else {
                err = SSL_get_error(server, rc);
                if ((err != SSL_ERROR_WANT_READ) &&
                        (err != SSL_ERROR_WANT_WRITE)) {
                    break;
                }
            }
        }
        if (cdone && sdone) {
            ok = 1;
            break;
        }
    }
    return ok;
}

/* Build a self-signed ML-DSA-65 certificate on the given library context. The
 * X509 signature drives the provider's ML-DSA signing AlgorithmIdentifier. */
static int make_mldsa_cert(OSSL_LIB_CTX* lib, X509** certOut, EVP_PKEY** keyOut)
{
    int ok = 0;
    EVP_PKEY* key = NULL;
    EVP_PKEY_CTX* g = NULL;
    X509* cert = NULL;
    X509_NAME* name = NULL;
    EVP_MD_CTX* mctx = NULL;

    g = EVP_PKEY_CTX_new_from_name(lib, "ML-DSA-65", NULL);
    if ((g == NULL) || (EVP_PKEY_keygen_init(g) != 1) ||
            (EVP_PKEY_keygen(g, &key) != 1)) {
        goto end;
    }
    cert = X509_new();
    if (cert == NULL) {
        goto end;
    }
    if ((X509_set_version(cert, X509_VERSION_3) != 1) ||
            !ASN1_INTEGER_set(X509_get_serialNumber(cert), 1) ||
            (X509_gmtime_adj(X509_getm_notBefore(cert), 0) == NULL) ||
            (X509_gmtime_adj(X509_getm_notAfter(cert), 3600) == NULL) ||
            (X509_set_pubkey(cert, key) != 1)) {
        goto end;
    }
    name = X509_get_subject_name(cert);
    if ((X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
            (const unsigned char*)"mldsa-tls", -1, -1, 0) != 1) ||
            (X509_set_issuer_name(cert, name) != 1)) {
        goto end;
    }
    mctx = EVP_MD_CTX_new();
    if ((mctx == NULL) ||
            (EVP_DigestSignInit_ex(mctx, NULL, NULL, lib, NULL, key,
                NULL) != 1) ||
            (X509_sign_ctx(cert, mctx) <= 0)) {
        goto end;
    }
    ok = 1;

end:
    if (!ok) {
        ERR_print_errors_fp(stderr);
    }
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_CTX_free(g);
    if (ok) {
        *certOut = cert;
        *keyOut = key;
    }
    else {
        X509_free(cert);
        EVP_PKEY_free(key);
    }
    return ok;
}

/* One TLS 1.3 handshake for a group with the given certificate. wpServer != 0
 * puts wolfProvider on the server side and the default provider on the client;
 * 0 swaps them. certName labels the output. */
static int test_tls_group(const char* group, int wpServer, X509* cert,
    EVP_PKEY* key, const char* certName)
{
    int ok = 0;
    OSSL_LIB_CTX* serverLib = wpServer ? wp_ctx : oss_ctx;
    OSSL_LIB_CTX* clientLib = wpServer ? oss_ctx : wp_ctx;
    SSL_CTX* sctx = NULL;
    SSL_CTX* cctx = NULL;
    SSL* server = NULL;
    SSL* client = NULL;
    BIO* sbio = NULL;
    BIO* cbio = NULL;
    const char* neg = NULL;

    sctx = SSL_CTX_new_ex(serverLib, NULL, TLS_server_method());
    cctx = SSL_CTX_new_ex(clientLib, NULL, TLS_client_method());
    if ((sctx == NULL) || (cctx == NULL)) {
        goto end;
    }
    if (SSL_CTX_use_certificate(sctx, cert) != 1) {
        goto end;
    }
    if (SSL_CTX_use_PrivateKey(sctx, key) != 1) {
        goto end;
    }
    SSL_CTX_set_verify(cctx, SSL_VERIFY_NONE, NULL);
    if ((SSL_CTX_set_min_proto_version(sctx, TLS1_3_VERSION) != 1) ||
            (SSL_CTX_set_max_proto_version(sctx, TLS1_3_VERSION) != 1) ||
            (SSL_CTX_set_min_proto_version(cctx, TLS1_3_VERSION) != 1) ||
            (SSL_CTX_set_max_proto_version(cctx, TLS1_3_VERSION) != 1)) {
        goto end;
    }
    if ((SSL_CTX_set1_groups_list(sctx, group) != 1) ||
            (SSL_CTX_set1_groups_list(cctx, group) != 1)) {
        goto end;
    }

    server = SSL_new(sctx);
    client = SSL_new(cctx);
    if ((server == NULL) || (client == NULL)) {
        goto end;
    }
    if (BIO_new_bio_pair(&cbio, 0, &sbio, 0) != 1) {
        goto end;
    }
    SSL_set_bio(client, cbio, cbio);
    SSL_set_bio(server, sbio, sbio);
    SSL_set_connect_state(client);
    SSL_set_accept_state(server);

    if (!tls_drive_handshake(client, server)) {
        goto end;
    }
    neg = SSL_get0_group_name(client);
    ok = (neg != NULL) && (OPENSSL_strcasecmp(neg, group) == 0);

end:
    if (!ok) {
        ERR_print_errors_fp(stderr);
    }
    printf("  %-20s [%-6s cert] %-9s server -> %-9s client : %s\n", group,
        certName, wpServer ? "wolfProv" : "default",
        wpServer ? "default" : "wolfProv", ok ? "PASS" : "FAIL");
    if (server != NULL) SSL_free(server);
    if (client != NULL) SSL_free(client);
    if (sctx != NULL) SSL_CTX_free(sctx);
    if (cctx != NULL) SSL_CTX_free(cctx);
    return ok;
}
#endif

int main(int argc, char* argv[])
{
    int fail = 0;
#ifdef WP_PQC_INTEROP_MLKEM_MLDSA
    const char* groups[] = {
        "MLKEM512", "MLKEM768", "MLKEM1024",
    #ifdef WP_HAVE_X25519
        "X25519MLKEM768",
    #endif
        "SecP256r1MLKEM768", "SecP384r1MLKEM1024"
    };
    const char* mlkem[] = { "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024" };
    const char* mldsa[] = { "ML-DSA-44", "ML-DSA-65", "ML-DSA-87" };
#endif
#ifdef WP_PQC_INTEROP_SLHDSA_SETS
    const char* slhdsa[] = {
#ifdef WP_HAVE_SLH_DSA_SHA2_128F
        "SLH-DSA-SHA2-128f",
#endif
#ifdef WP_HAVE_SLH_DSA_SHA2_192F
        "SLH-DSA-SHA2-192f",
#endif
#ifdef WP_HAVE_SLH_DSA_SHAKE_128F
        "SLH-DSA-SHAKE-128f",
#endif
    };
#endif
    const char* wp_path = ".libs";
    const char* env_path;
    size_t i;

    if (argc > 1) {
        wp_path = argv[1];
    }
    else {
        env_path = getenv("WOLFPROV_PATH");
        if (env_path != NULL) {
            wp_path = env_path;
        }
    }

    if (!load_all(wp_path)) return 1;

#ifdef WP_PQC_INTEROP_MLKEM_MLDSA
    printf("ML-KEM three-way interop:\n");
    printf("  (wolfProvider) <-> (OpenSSL default) and <-> (wolfSSL direct)\n");
    for (i = 0; i < 3; i++) {
        if (!test_mlkem_pair_wp_to(mlkem[i], "default")) fail++;
        if (!test_mlkem_pair_to_wp(mlkem[i], "default")) fail++;
        if (!test_mlkem_pair_wp_to(mlkem[i], "direct"))  fail++;
        if (!test_mlkem_pair_to_wp(mlkem[i], "direct"))  fail++;
    }

    printf("\nML-DSA three-way interop:\n");
    printf("  (wolfProvider) <-> (OpenSSL default) and <-> (wolfSSL direct)\n");
    for (i = 0; i < 3; i++) {
        if (!test_mldsa_pair_wp_to(mldsa[i], "default")) fail++;
        if (!test_mldsa_pair_to_wp(mldsa[i], "default")) fail++;
        if (!test_mldsa_pair_wp_to(mldsa[i], "direct"))  fail++;
        if (!test_mldsa_pair_to_wp(mldsa[i], "direct"))  fail++;
    }
#endif

#ifdef WP_PQC_INTEROP_SLHDSA_SETS
    /* Only the fast ('f') parameter sets: the small ('s') variants sign
     * orders of magnitude slower and would dominate CI runtime. */
    printf("\nSLH-DSA three-way interop:\n");
    printf("  (wolfProvider) <-> (OpenSSL default) and <-> (wolfSSL direct)\n");
    for (i = 0; i < sizeof(slhdsa) / sizeof(slhdsa[0]); i++) {
        if (!test_slhdsa_pair_wp_to(slhdsa[i], "default")) fail++;
        if (!test_slhdsa_pair_to_wp(slhdsa[i], "default")) fail++;
        if (!test_slhdsa_pair_wp_to(slhdsa[i], "direct"))  fail++;
        if (!test_slhdsa_pair_to_wp(slhdsa[i], "direct"))  fail++;
    }
    printf("\nSLH-DSA PEM/DER key interop:\n");
    if (!test_slhdsa_format_interop(slhdsa[0])) fail++;
#endif

#ifdef WP_PQC_INTEROP_MLKEM_MLDSA
    printf("\nTLS 1.3 group interop (handshake over BIO pair):\n");
    printf("  (wolfProvider) <-> (OpenSSL default), both directions\n");
    for (i = 0; i < sizeof(groups) / sizeof(groups[0]); i++) {
        if (!test_tls_group(groups[i], 1, g_cert, g_key, "RSA")) fail++;
        if (!test_tls_group(groups[i], 0, g_cert, g_key, "RSA")) fail++;
    }

    printf("\nTLS 1.3 ML-DSA certificate authentication (TLS signature alg):\n");
    printf("  ML-DSA cert signs (server) and verifies (client) per group\n");
    for (i = 0; i < sizeof(groups) / sizeof(groups[0]); i++) {
        /* wolfProvider server signs CertificateVerify with its ML-DSA cert;
         * default client verifies. Then default server signs; wolfProvider
         * client verifies. Both require ML-DSA as a registered TLS sigalg. */
        if (!test_tls_group(groups[i], 1, g_wp_mldsa_cert, g_wp_mldsa_key,
                "ML-DSA")) fail++;
        if (!test_tls_group(groups[i], 0, g_oss_mldsa_cert, g_oss_mldsa_key,
                "ML-DSA")) fail++;
    }
#endif

    unload_all();
    printf("\n%s: %d failure(s)\n", fail == 0 ? "ALL PASS" : "FAILED", fail);
    return fail ? 1 : 0;
}

#else

int main(void)
{
    printf("PQC interop test skipped: no supported PQC algorithms enabled.\n");
    return 0;
}

#endif
