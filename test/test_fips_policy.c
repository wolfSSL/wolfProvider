/* test_fips_policy.c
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
#include <openssl/decoder.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/pkcs12.h>
#include <openssl/proverr.h>

#if defined(HAVE_FIPS) && FIPS_VERSION_GE(7,0)

static void test_fips_v7_fill(unsigned char* buf, size_t len)
{
    size_t i;

    for (i = 0; i < len; i++) {
        buf[i] = (unsigned char)(i + 1);
    }
}

#ifdef WP_HAVE_PBE
static int test_fips_v7_pbkdf2(size_t saltLen, uint64_t iterations)
{
    EVP_KDF* kdf = EVP_KDF_fetch(wpLibCtx, "PBKDF2", "provider=wolfprov");
    EVP_KDF_CTX* ctx = NULL;
    OSSL_PARAM params[5];
    char digest[] = "SHA256";
    unsigned char password[16], salt[16], out[32];
    int res = -1;

    test_fips_v7_fill(password, sizeof(password));
    test_fips_v7_fill(salt, sizeof(salt));
    if (kdf != NULL) {
        ctx = EVP_KDF_CTX_new(kdf);
    }
    if (ctx != NULL) {
        params[0] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST,
            digest, 0);
        params[1] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD,
            password, sizeof(password));
        params[2] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT,
            salt, saltLen);
        params[3] = OSSL_PARAM_construct_uint64(OSSL_KDF_PARAM_ITER,
            &iterations);
        params[4] = OSSL_PARAM_construct_end();
        if (EVP_KDF_CTX_set_params(ctx, params) == 1) {
            res = EVP_KDF_derive(ctx, out, sizeof(out), NULL) == 1;
        }
    }

    EVP_KDF_CTX_free(ctx);
    EVP_KDF_free(kdf);
    return res;
}
#endif

#ifdef WC_HAVE_FIPS_INDICATOR

/* Operations a FIPS v7 module completes but reports as not approved. */
enum {
    FIPS_V7_GCM_ENCRYPT,
    FIPS_V7_GCM_DECRYPT,
    FIPS_V7_GMAC,
    FIPS_V7_HKDF_EXPAND,
    FIPS_V7_TLS13_KDF_EXPAND,
    FIPS_V7_PBKDF2,
    FIPS_V7_ECDH
};

typedef struct FipsV7Row {
    const char* name;
    size_t refused;
    size_t approved;
    int op;
} FipsV7Row;

#ifdef WP_HAVE_AESGCM
/* Returns 1 when wolfProvider completed the operation and 0 when it refused
 * it. Returns -1 for anything else, such as a failed setup or wrong output. */
static int test_fips_v7_aes_gcm(int enc, size_t ivLen)
{
    EVP_CIPHER* oCipher = EVP_CIPHER_fetch(osslLibCtx, "AES-256-GCM", NULL);
    EVP_CIPHER* wCipher = EVP_CIPHER_fetch(wpLibCtx, "AES-256-GCM",
        "provider=wolfprov");
    EVP_CIPHER_CTX* oCtx = EVP_CIPHER_CTX_new();
    EVP_CIPHER_CTX* wCtx = EVP_CIPHER_CTX_new();
    unsigned char key[32], iv[12], msg[16], ct[16], tag[16], out[32];
    int len = 0, fin = 0, res = -1;

    test_fips_v7_fill(key, sizeof(key));
    test_fips_v7_fill(iv, sizeof(iv));
    test_fips_v7_fill(msg, sizeof(msg));
    if ((oCipher != NULL) && (wCipher != NULL) && (oCtx != NULL) &&
            (wCtx != NULL) &&
            (EVP_EncryptInit_ex2(oCtx, oCipher, NULL, NULL, NULL) == 1) &&
            (EVP_CIPHER_CTX_ctrl(oCtx, EVP_CTRL_AEAD_SET_IVLEN, (int)ivLen,
                NULL) == 1) &&
            (EVP_EncryptInit_ex2(oCtx, NULL, key, iv, NULL) == 1) &&
            (EVP_EncryptUpdate(oCtx, ct, &len, msg, sizeof(msg)) == 1) &&
            (EVP_EncryptFinal_ex(oCtx, ct + len, &fin) == 1) &&
            (EVP_CIPHER_CTX_ctrl(oCtx, EVP_CTRL_AEAD_GET_TAG, sizeof(tag),
                tag) == 1) &&
            (EVP_CipherInit_ex2(wCtx, wCipher, NULL, NULL, enc, NULL) == 1) &&
            (EVP_CIPHER_CTX_ctrl(wCtx, EVP_CTRL_AEAD_SET_IVLEN, (int)ivLen,
                NULL) == 1) &&
            (enc || (EVP_CIPHER_CTX_ctrl(wCtx, EVP_CTRL_AEAD_SET_TAG,
                sizeof(tag), tag) == 1))) {
        res = (EVP_CipherInit_ex2(wCtx, NULL, key, iv, enc, NULL) == 1) &&
            (EVP_CipherUpdate(wCtx, out, &len, enc ? msg : ct,
                sizeof(msg)) == 1) &&
            (EVP_CipherFinal_ex(wCtx, out + len, &fin) == 1);
        if ((res == 1) && (memcmp(out, enc ? ct : msg, sizeof(msg)) != 0)) {
            res = -1;
        }
    }

    EVP_CIPHER_CTX_free(wCtx);
    EVP_CIPHER_CTX_free(oCtx);
    EVP_CIPHER_free(wCipher);
    EVP_CIPHER_free(oCipher);
    return res;
}
#endif

#ifdef WP_HAVE_GMAC
static int test_fips_v7_gmac(size_t ivLen)
{
    EVP_MAC* mac = EVP_MAC_fetch(wpLibCtx, "GMAC", "provider=wolfprov");
    EVP_MAC_CTX* ctx = NULL;
    OSSL_PARAM params[3];
    char cipher[] = "AES-256-GCM";
    unsigned char key[32], iv[12], msg[16], tag[16];
    size_t tagLen = 0;
    int res = -1;

    test_fips_v7_fill(key, sizeof(key));
    test_fips_v7_fill(iv, sizeof(iv));
    test_fips_v7_fill(msg, sizeof(msg));
    if (mac != NULL) {
        ctx = EVP_MAC_CTX_new(mac);
    }
    if (ctx != NULL) {
        params[0] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_CIPHER,
            cipher, 0);
        params[1] = OSSL_PARAM_construct_octet_string(OSSL_MAC_PARAM_IV, iv,
            ivLen);
        params[2] = OSSL_PARAM_construct_end();
        if ((EVP_MAC_init(ctx, key, sizeof(key), params) == 1) &&
                (EVP_MAC_update(ctx, msg, sizeof(msg)) == 1)) {
            res = EVP_MAC_final(ctx, tag, &tagLen, sizeof(tag)) == 1;
        }
    }

    EVP_MAC_CTX_free(ctx);
    EVP_MAC_free(mac);
    return res;
}
#endif

#ifdef WP_HAVE_HKDF
/* Expand only. TLS13-KDF takes a prefix, label and data in place of info. */
static int test_fips_v7_hkdf_expand(int tls13, size_t keyLen)
{
    EVP_KDF* kdf = EVP_KDF_fetch(wpLibCtx, tls13 ? "TLS13-KDF" : "HKDF",
        "provider=wolfprov");
    EVP_KDF_CTX* ctx = NULL;
    OSSL_PARAM params[7];
    size_t n = 0;
    char mode[] = "EXPAND_ONLY";
    char digest[] = "SHA256";
    unsigned char prefix[] = "tls13 ";
    unsigned char label[] = "derived";
    unsigned char key[32], data[32], out[32];
    int res = -1;

    test_fips_v7_fill(key, sizeof(key));
    test_fips_v7_fill(data, sizeof(data));
    if (kdf != NULL) {
        ctx = EVP_KDF_CTX_new(kdf);
    }
    if (ctx != NULL) {
        params[n++] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_MODE,
            mode, 0);
        params[n++] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST,
            digest, 0);
        params[n++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY,
            key, keyLen);
        if (tls13) {
            params[n++] = OSSL_PARAM_construct_octet_string(
                OSSL_KDF_PARAM_PREFIX, prefix, sizeof(prefix) - 1);
            params[n++] = OSSL_PARAM_construct_octet_string(
                OSSL_KDF_PARAM_LABEL, label, sizeof(label) - 1);
            params[n++] = OSSL_PARAM_construct_octet_string(
                OSSL_KDF_PARAM_DATA, data, sizeof(data));
        }
        else {
            params[n++] = OSSL_PARAM_construct_octet_string(
                OSSL_KDF_PARAM_INFO, data, sizeof(data));
        }
        params[n] = OSSL_PARAM_construct_end();
        if (EVP_KDF_CTX_set_params(ctx, params) == 1) {
            res = EVP_KDF_derive(ctx, out, sizeof(out), NULL) == 1;
        }
    }

    EVP_KDF_CTX_free(ctx);
    EVP_KDF_free(kdf);
    return res;
}
#endif

#if defined(WP_HAVE_ECDH) && defined(WP_HAVE_EC_P256) && defined(HAVE_X963_KDF)
#define TEST_FIPS_V7_ECDH_X963
/* Only the derive is judged: the KDF settings must be taken first. */
static int test_fips_v7_ecdh(int x963)
{
    EVP_PKEY* key = EVP_PKEY_Q_keygen(wpLibCtx, NULL, "EC", "P-256");
    EVP_PKEY* peer = EVP_PKEY_Q_keygen(wpLibCtx, NULL, "EC", "P-256");
    EVP_PKEY_CTX* ctx = NULL;
    unsigned char out[32];
    size_t outLen = sizeof(out);
    int res = -1;

    if ((key != NULL) && (peer != NULL)) {
        ctx = EVP_PKEY_CTX_new_from_pkey(wpLibCtx, key, NULL);
    }
    if ((ctx != NULL) && (EVP_PKEY_derive_init(ctx) == 1) &&
            (EVP_PKEY_derive_set_peer(ctx, peer) == 1) &&
            (!x963 || ((EVP_PKEY_CTX_set_ecdh_kdf_type(ctx,
                EVP_PKEY_ECDH_KDF_X9_63) == 1) &&
            (EVP_PKEY_CTX_set_ecdh_kdf_md(ctx, EVP_sha256()) == 1) &&
            (EVP_PKEY_CTX_set_ecdh_kdf_outlen(ctx,
                (int)sizeof(out)) == 1)))) {
        res = EVP_PKEY_derive(ctx, out, &outLen) == 1;
    }

    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(peer);
    EVP_PKEY_free(key);
    return res;
}
#endif

static int test_fips_v7_run(int op, size_t arg)
{
    int res = -1;

    switch (op) {
#ifdef WP_HAVE_AESGCM
        case FIPS_V7_GCM_ENCRYPT:
            res = test_fips_v7_aes_gcm(1, arg);
            break;
        case FIPS_V7_GCM_DECRYPT:
            res = test_fips_v7_aes_gcm(0, arg);
            break;
#endif
#ifdef WP_HAVE_GMAC
        case FIPS_V7_GMAC:
            res = test_fips_v7_gmac(arg);
            break;
#endif
#ifdef WP_HAVE_HKDF
        case FIPS_V7_HKDF_EXPAND:
            res = test_fips_v7_hkdf_expand(0, arg);
            break;
        case FIPS_V7_TLS13_KDF_EXPAND:
            res = test_fips_v7_hkdf_expand(1, arg);
            break;
#endif
#ifdef WP_HAVE_PBE
        case FIPS_V7_PBKDF2:
            res = test_fips_v7_pbkdf2(arg, 1000);
            break;
#endif
#ifdef TEST_FIPS_V7_ECDH_X963
        case FIPS_V7_ECDH:
            res = test_fips_v7_ecdh((int)arg);
            break;
#endif
        default:
            break;
    }

    return res;
}

/* Each row must fail with the first value and work with the second. Nothing
 * in wolfProvider refuses these: the not approved result is the failure. */
int test_fips_v7_rejections(void* data)
{
    static const FipsV7Row rows[] = {
#ifdef WP_HAVE_AESGCM
        { "AES-GCM encryption with a 64-bit IV", 8, 12, FIPS_V7_GCM_ENCRYPT },
        { "AES-GCM decryption with a 64-bit IV", 8, 12, FIPS_V7_GCM_DECRYPT },
#endif
#ifdef WP_HAVE_GMAC
        { "GMAC with a 64-bit IV", 8, 12, FIPS_V7_GMAC },
#endif
#ifdef WP_HAVE_HKDF
        { "HKDF expand with a 104-bit key", 13, 14, FIPS_V7_HKDF_EXPAND },
        { "TLS13-KDF expand with a 104-bit key", 13, 14,
          FIPS_V7_TLS13_KDF_EXPAND },
#endif
#ifdef WP_HAVE_PBE
        { "PBKDF2 with a 120-bit salt", 15, 16, FIPS_V7_PBKDF2 },
#endif
#ifdef TEST_FIPS_V7_ECDH_X963
        { "ECDH with the X9.63 KDF", 1, 0, FIPS_V7_ECDH },
#endif
        { NULL, 0, 0, 0 }
    };
    size_t i;
    int err = 0;

    (void)data;
    for (i = 0; rows[i].name != NULL; i++) {
        if (test_fips_v7_run(rows[i].op, rows[i].approved) != 1) {
            PRINT_ERR_MSG("FIPS v7 approved form failed for: %s",
                rows[i].name);
            err = 1;
        }
        if (test_fips_v7_run(rows[i].op, rows[i].refused) != 0) {
            PRINT_ERR_MSG("FIPS v7 did not refuse: %s", rows[i].name);
            err = 1;
        }
        ERR_clear_error();
    }

    return err;
}

#endif /* WC_HAVE_FIPS_INDICATOR */
#ifdef WP_HAVE_PBE
/* wolfProvider owns the iteration floor, so WP_ALLOW_NON_FIPS lifts it. */
int test_fips_v7_pbkdf2_iterations(void* data)
{
    int err = 0;
#ifdef WP_ALLOW_NON_FIPS
    const int low = 1;
#else
    const int low = 0;
#endif

    (void)data;

    if (test_fips_v7_pbkdf2(16, 1000) != 1) {
        PRINT_ERR_MSG("PBKDF2 with 1000 iterations failed");
        err = 1;
    }
    if ((err == 0) && (test_fips_v7_pbkdf2(16, 999) != low)) {
        PRINT_ERR_MSG("PBKDF2 with 999 iterations did not give %d", low);
        err = 1;
    }
    ERR_clear_error();

    return err;
}
#endif

#if defined(WP_HAVE_RSA) && defined(WP_HAVE_PKCS8_ENC)
/* Encrypt a key with OpenSSL and import it with wolfProvider. Returns 1 when
 * it imports, 0 when it is refused for the given reason and -1 otherwise. */
static int test_fips_v7_epki_import(EVP_PKEY* key, PKCS8_PRIV_KEY_INFO* p8,
    int saltLen, int iterations, int reason)
{
    static const char pass[] = "wolfprov-test-pass";
    unsigned char salt[16];
    unsigned char* der = NULL;
    const unsigned char* p = NULL;
    EVP_CIPHER* cipher = EVP_CIPHER_fetch(osslLibCtx, "AES-256-CBC", NULL);
    X509_ALGOR* alg = NULL;
    X509_SIG* epki = NULL;
    OSSL_DECODER_CTX* ctx = NULL;
    EVP_PKEY* decoded = NULL;
    unsigned long code;
    size_t len = 0;
    int derLen = 0;
    int seen = 0;
    int res = -1;

    test_fips_v7_fill(salt, sizeof(salt));
    if (cipher != NULL) {
        alg = PKCS5_pbe2_set_iv_ex(cipher, iterations, salt, saltLen, NULL,
            NID_hmacWithSHA256, osslLibCtx);
    }
    if (alg != NULL) {
        epki = PKCS8_set0_pbe_ex(pass, (int)(sizeof(pass) - 1), p8, alg,
            osslLibCtx, NULL);
        if (epki == NULL) {
            X509_ALGOR_free(alg);
        }
    }
    if (epki != NULL) {
        derLen = i2d_X509_SIG(epki, &der);
    }
    if (derLen > 0) {
        ctx = OSSL_DECODER_CTX_new_for_pkey(&decoded, "DER", NULL, "RSA",
            EVP_PKEY_KEYPAIR, wpLibCtx, "provider=wolfprov");
    }
    if ((ctx != NULL) && (OSSL_DECODER_CTX_set_passphrase(ctx,
            (const unsigned char*)pass, sizeof(pass) - 1) == 1)) {
        ERR_clear_error();
        p = der;
        len = (size_t)derLen;
        if (OSSL_DECODER_from_data(ctx, &p, &len) == 1) {
            if ((decoded != NULL) && (EVP_PKEY_eq(key, decoded) == 1)) {
                res = 1;
            }
        }
        else {
            while ((code = ERR_get_error()) != 0) {
                seen |= (ERR_GET_LIB(code) == ERR_LIB_PROV) &&
                    (ERR_GET_REASON(code) == reason);
            }
            if ((decoded == NULL) && seen) {
                res = 0;
            }
        }
    }
    ERR_clear_error();
    OSSL_DECODER_CTX_free(ctx);
    EVP_PKEY_free(decoded);
    OPENSSL_free(der);
    X509_SIG_free(epki);
    EVP_CIPHER_free(cipher);

    return res;
}

/* wolfCrypt decrypts these keys, so the refusal is wolfProvider's own and
 * WP_ALLOW_NON_FIPS lifts it. */
int test_fips_v7_key_import_pbkdf2(void* data)
{
    static const struct {
        int saltLen;
        int iterations;
        int reason;
    } rows[] = {
        { 16, 1000, 0 },
        { 16, 2048, 0 },
        {  8, 2048, PROV_R_INVALID_SALT_LENGTH },
        { 15, 2048, PROV_R_INVALID_SALT_LENGTH },
        { 16,  999, PROV_R_INVALID_ITERATION_COUNT },
        {  8,  999, PROV_R_INVALID_SALT_LENGTH }
    };
#ifdef WP_ALLOW_NON_FIPS
    const int lifted = 1;
#else
    const int lifted = 0;
#endif
    BIO* input = BIO_new_file(CERTS_DIR "/server-key.pem", "r");
    EVP_PKEY* key = NULL;
    PKCS8_PRIV_KEY_INFO* p8 = NULL;
    size_t i;
    int expected;
    int res;
    int err;

    (void)data;

    if (input != NULL) {
        key = PEM_read_bio_PrivateKey_ex(input, NULL, NULL, NULL, osslLibCtx,
            NULL);
    }
    if (key != NULL) {
        p8 = EVP_PKEY2PKCS8(key);
    }
    err = (p8 == NULL);
    for (i = 0; (!err) && (i < (sizeof(rows) / sizeof(rows[0]))); i++) {
        expected = lifted || (rows[i].reason == 0);
        res = test_fips_v7_epki_import(key, p8, rows[i].saltLen,
            rows[i].iterations, rows[i].reason);
        if (res != expected) {
            PRINT_ERR_MSG("Key with a %d byte salt and %d iterations gave %d, "
                "expected %d", rows[i].saltLen, rows[i].iterations, res,
                expected);
            err = 1;
        }
    }
    PKCS8_PRIV_KEY_INFO_free(p8);
    EVP_PKEY_free(key);
    BIO_free(input);

    return err;
}
#endif

#endif /* HAVE_FIPS >= 7.0 */

#ifdef WP_FIPS_DENY_LEGACY

/* Run first: a successful fetch must not leave errors from other algorithms
 * being constructed, and denial methods must survive NO_MD5/NO_DES3 builds. */
int test_fips_legacy_algorithms(void* data)
{
    static const char* digests[] = {
        "MD5", "SSL3-MD5", "1.2.840.113549.2.5", "MD5-SHA1"
    };
    static const char* ciphers[] = {
        "DES-EDE3-CBC", "DES3", "1.2.840.113549.3.7"
    };
    EVP_MD* md;
    EVP_CIPHER* cipher;
    unsigned char out[EVP_MAX_MD_SIZE], key[24], iv[8] = {0};
    unsigned int outLen;
    size_t i;
    int enc, err = 0;

    (void)data;
    ERR_clear_error();
    md = EVP_MD_fetch(wpLibCtx, "SHA256", "provider=wolfprov");
    if ((md == NULL) || (ERR_peek_error() != 0)) {
        PRINT_ERR_MSG("FIPS digest discovery left an error");
        err = 1;
    }
    EVP_MD_free(md);
#ifdef WP_HAVE_AESCBC
    cipher = EVP_CIPHER_fetch(wpLibCtx, "AES-128-CBC", "provider=wolfprov");
    if ((cipher == NULL) || (ERR_peek_error() != 0)) {
        PRINT_ERR_MSG("FIPS cipher discovery left an error");
        err = 1;
    }
    EVP_CIPHER_free(cipher);
#endif

    for (i = 0; !err && (i < sizeof(digests) / sizeof(digests[0])); i++) {
        EVP_MD_CTX* ctx = EVP_MD_CTX_new();
        md = EVP_MD_fetch(wpLibCtx, digests[i], "provider=wolfprov");
        if ((ctx == NULL) || (md == NULL) || (ERR_peek_error() != 0) ||
            (EVP_MD_get0_provider(md) != wpProv) ||
            (EVP_MD_get_block_size(md) != 64) ||
            (EVP_MD_get_size(md) != ((i == 3) ? 36 : 16)) ||
            (EVP_MD_gettable_params(md) == NULL)) {
            PRINT_ERR_MSG("Invalid denial metadata: %s", digests[i]);
            err = 1;
        }
        if (!err && ((EVP_DigestInit_ex2(ctx, md, NULL) != 0) ||
                (ERR_peek_error() == 0))) {
            PRINT_ERR_MSG("FIPS digest initialization was not rejected: %s",
                digests[i]);
            err = 1;
        }
        ERR_clear_error();
        if (!err && ((EVP_Digest("abc", 3, out, &outLen, md, NULL) != 0) ||
                (ERR_peek_error() == 0))) {
            PRINT_ERR_MSG("FIPS digest operation was not rejected: %s",
                digests[i]);
            err = 1;
        }
        ERR_clear_error();
        EVP_MD_CTX_free(ctx);
        EVP_MD_free(md);
    }

    for (i = 0; i < sizeof(key); i++) {
        key[i] = (unsigned char)(i + 1);
    }
    for (i = 0; !err && (i < sizeof(ciphers) / sizeof(ciphers[0])); i++) {
        cipher = EVP_CIPHER_fetch(wpLibCtx, ciphers[i], "provider=wolfprov");
        if ((cipher == NULL) || (ERR_peek_error() != 0) ||
            (EVP_CIPHER_get0_provider(cipher) != wpProv) ||
            (EVP_CIPHER_get_key_length(cipher) != 24) ||
            (EVP_CIPHER_get_iv_length(cipher) != 8) ||
            (EVP_CIPHER_get_block_size(cipher) != 8) ||
            (EVP_CIPHER_gettable_params(cipher) == NULL)) {
            PRINT_ERR_MSG("Invalid denial metadata: %s", ciphers[i]);
            err = 1;
        }
        for (enc = 0; !err && (enc <= 1); enc++) {
            EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
            if ((ctx == NULL) ||
                (EVP_CipherInit_ex2(ctx, cipher, key, iv, enc, NULL) != 0) ||
                (ERR_peek_error() == 0)) {
                PRINT_ERR_MSG("FIPS cipher initialization was not rejected: %s",
                    ciphers[i]);
                err = 1;
            }
            ERR_clear_error();
            EVP_CIPHER_CTX_free(ctx);
        }
        EVP_CIPHER_free(cipher);
    }
    ERR_clear_error();
    return err;
}

#if defined(WP_HAVE_HKDF) || defined(WP_HAVE_PBE) || defined(WP_HAVE_TLS1_PRF)
/* These KDFs call wolfCrypt directly after resolving a digest name. A denial
 * method's successful fetch must never enable the underlying MD5 operation. */
static int test_fips_kdf_digest(const char* name, const char* deniedDigest)
{
    EVP_KDF* kdf = EVP_KDF_fetch(wpLibCtx, name, "provider=wolfprov");
    const char* digests[] = { "SHA256", NULL };
    char properties[] = "provider=wolfprov";
    unsigned char key[64] = {0}, salt[16] = {0}, out[32];
    uint64_t iterations = 1000;
    int i, err = 0;

    digests[1] = deniedDigest;
    if ((kdf == NULL) || (EVP_KDF_get0_provider(kdf) != wpProv)) {
        PRINT_ERR_MSG("Failed to fetch FIPS KDF: %s", name);
        err = 1;
    }
    for (i = 0; !err && (i < 2); i++) {
        EVP_KDF_CTX* ctx = EVP_KDF_CTX_new(kdf);
        OSSL_PARAM params[6];
        size_t n = 0;
        params[n++] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST,
            (char*)digests[i], 0);
        params[n++] = OSSL_PARAM_construct_utf8_string(
            OSSL_KDF_PARAM_PROPERTIES, properties, 0);
        if (strcmp(name, "PBKDF2") == 0) {
            params[n++] = OSSL_PARAM_construct_octet_string(
                OSSL_KDF_PARAM_PASSWORD, key, sizeof(key));
            params[n++] = OSSL_PARAM_construct_uint64(OSSL_KDF_PARAM_ITER,
                &iterations);
        }
        else {
            params[n++] = OSSL_PARAM_construct_octet_string(
                (strcmp(name, "TLS1-PRF") == 0) ? OSSL_KDF_PARAM_SECRET :
                OSSL_KDF_PARAM_KEY, key, sizeof(key));
        }
        params[n++] = OSSL_PARAM_construct_octet_string(
            (strcmp(name, "TLS1-PRF") == 0) ? OSSL_KDF_PARAM_SEED :
            OSSL_KDF_PARAM_SALT, salt, sizeof(salt));
        params[n] = OSSL_PARAM_construct_end();
        ERR_clear_error();
        if ((ctx == NULL) ||
            (EVP_KDF_derive(ctx, out, sizeof(out), params) != (i == 0)) ||
            ((i == 1) && (ERR_peek_error() == 0))) {
            PRINT_ERR_MSG("Incorrect FIPS KDF policy: %s / %s", name,
                digests[i]);
            err = 1;
        }
        ERR_clear_error();
        EVP_KDF_CTX_free(ctx);
    }
    EVP_KDF_free(kdf);
    return err;
}
#endif

int test_fips_legacy_kdfs(void* data)
{
    int err = 0;
    (void)data;
#ifdef WP_HAVE_HKDF
    err = test_fips_kdf_digest("HKDF", "MD5");
#endif
#ifdef WP_HAVE_PBE
    if (!err) {
        err = test_fips_kdf_digest("PBKDF2", "MD5");
    }
#endif
#ifdef WP_HAVE_TLS1_PRF
    if (!err) {
        err = test_fips_kdf_digest("TLS1-PRF", "MD5-SHA1");
    }
#endif
    return err;
}

/* Use real encrypted keys to exercise the cipher, PRF and PEM restrictions. */
int test_fips_legacy_key_decrypt(void* data)
{
    int err = 0;
#ifdef WP_HAVE_RSA
    static const struct {
        const char* cipher;
        int pbe, prf, allowed, traditional;
    } cases[] = {
        { "AES-128-CBC", -1, NID_hmacWithSHA256, 1, 0 },
        { "AES-192-CBC", -1, NID_hmacWithSHA256, 1, 0 },
        { "AES-256-CBC", -1, NID_hmacWithSHA256, 1, 0 },
        /* SHA1 is the default PBKDF2 PRF and is omitted from the DER. */
        { "AES-256-CBC", -1, NID_hmacWithSHA1, 1, 0 },
#ifndef OPENSSL_NO_MD5
        { "AES-256-CBC", -1, NID_hmacWithMD5, 0, 0 },
        { "AES-256-CBC", -1, NID_undef, 0, 1 },
#endif
#ifndef OPENSSL_NO_DES
        { "DES-EDE3-CBC", -1, NID_hmacWithSHA256, 0, 0 },
        { "DES-EDE3-CBC", NID_pbe_WithSHA1And3_Key_TripleDES_CBC,
            NID_undef, 0, 0 },
#endif
    };
    BIO* input = BIO_new_file(CERTS_DIR "/server-key.pem", "r");
    EVP_PKEY* key = NULL;
    PKCS8_PRIV_KEY_INFO* p8 = NULL;
    const char* pass = "wolfprov-test-pass";
    unsigned char salt[16] = {0};
    int scheme, format;

    if (input != NULL) {
        key = PEM_read_bio_PrivateKey_ex(input, NULL, NULL, NULL,
            osslLibCtx, NULL);
    }
    if (key != NULL) {
        p8 = EVP_PKEY2PKCS8(key);
    }
    err = (p8 == NULL);
    for (scheme = 0; !err &&
            (scheme < (int)(sizeof(cases) / sizeof(cases[0]))); scheme++) {
        EVP_CIPHER* cipher = EVP_CIPHER_fetch(osslLibCtx,
            cases[scheme].cipher, NULL);
        X509_SIG* epki = NULL;
#ifndef WP_HAVE_PKCS8_ENC
        /* Keep rejection coverage when this build cannot import AES keys. */
        if (cases[scheme].allowed) {
            EVP_CIPHER_free(cipher);
            continue;
        }
#endif
        err = (cipher == NULL);
        if (!err && !cases[scheme].traditional) {
            if (cases[scheme].pbe == -1) {
                X509_ALGOR* alg = PKCS5_pbe2_set_iv_ex(cipher, 2048, salt,
                    sizeof(salt), NULL, cases[scheme].prf, osslLibCtx);
                if (alg != NULL) {
                    epki = PKCS8_set0_pbe_ex(pass, (int)XSTRLEN(pass), p8,
                        alg, osslLibCtx, NULL);
                    if (epki == NULL) {
                        X509_ALGOR_free(alg);
                    }
                }
            }
            else {
                epki = PKCS8_encrypt_ex(cases[scheme].pbe, cipher,
                    pass, (int)XSTRLEN(pass), salt, sizeof(salt), 2048, p8,
                    osslLibCtx, NULL);
            }
            err = (epki == NULL);
        }
        for (format = cases[scheme].traditional; !err && (format < 2);
                format++) {
            BIO* encoded = BIO_new(BIO_s_mem());
            EVP_PKEY* decoded = NULL;
            OSSL_DECODER_CTX* ctx = NULL;
            char* bytes = NULL;
            unsigned long code;
            int rc = 0, denied = 0;

            if (encoded != NULL) {
                if (cases[scheme].traditional) {
                    /* This writer has no libctx argument. Create the legacy
                     * fixture with OpenSSL, even under a global FIPS config. */
                    OSSL_LIB_CTX* saved = OSSL_LIB_CTX_set0_default(osslLibCtx);
                    if (saved != NULL) {
                        rc = PEM_write_bio_PrivateKey_traditional(encoded, key,
                            cipher, (const unsigned char*)pass,
                            (int)XSTRLEN(pass), NULL, NULL);
                        OSSL_LIB_CTX_set0_default(saved);
                    }
                }
                else {
                    rc = (format == 0) ? i2d_PKCS8_bio(encoded, epki) :
                        PEM_write_bio_PKCS8(encoded, epki);
                }
            }
            err = (rc != 1);
            if (!err) {
                ctx = OSSL_DECODER_CTX_new_for_pkey(&decoded,
                    (format == 0) ? "DER" : "PEM", NULL, "RSA",
                    EVP_PKEY_KEYPAIR, wpLibCtx, "provider=wolfprov");
                err = (ctx == NULL) ||
                    (OSSL_DECODER_CTX_set_passphrase(ctx,
                        (const unsigned char*)pass, XSTRLEN(pass)) != 1);
            }
            ERR_clear_error();
            if (!err) {
                size_t len = (size_t)BIO_get_mem_data(encoded, &bytes);
                const unsigned char* p = (const unsigned char*)bytes;
                rc = OSSL_DECODER_from_data(ctx, &p, &len);
                while ((code = ERR_get_error()) != 0) {
                    denied |= (ERR_GET_LIB(code) == ERR_LIB_PROV) &&
                        (ERR_GET_REASON(code) == PROV_R_NOT_SUPPORTED);
                }
                /* Some bundles lack AES-192 PKCS#8 support. The policy must
                 * allow it; verify the key when the decoder supports it. */
                if (cases[scheme].allowed && (rc == 0) &&
                        (strcmp(cases[scheme].cipher, "AES-192-CBC") == 0)) {
                    err = denied || (decoded != NULL);
                }
                else if (cases[scheme].allowed) {
                    err = (rc != 1) || (decoded == NULL) ||
                        (EVP_PKEY_eq(key, decoded) != 1);
                }
                else {
                    err = (rc != 0) || (decoded != NULL) || !denied;
                }
            }
            if (err) {
                PRINT_ERR_MSG("Incorrect FIPS encrypted-key policy: %d / %d",
                    scheme, format);
            }
            OSSL_DECODER_CTX_free(ctx);
            EVP_PKEY_free(decoded);
            BIO_free(encoded);
        }
        X509_SIG_free(epki);
        EVP_CIPHER_free(cipher);
    }
    PKCS8_PRIV_KEY_INFO_free(p8);
    EVP_PKEY_free(key);
    BIO_free(input);
#endif
    (void)data;
    ERR_clear_error();
    return err;
}

#if defined(HAVE_FIPS) && FIPS_VERSION_GE(7,0)

/* Returns 1 when the errors queued since the last clear name a refusal. */
static int test_fips_v7_not_supported(void)
{
    unsigned long code;
    int found = 0;

    while ((code = ERR_get_error()) != 0) {
        found |= (ERR_GET_LIB(code) == ERR_LIB_PROV) &&
            (ERR_GET_REASON(code) == PROV_R_NOT_SUPPORTED);
    }

    return found;
}

static int test_fips_v7_kdf_services(void)
{
    static const char* const names[] = {
#ifdef WP_HAVE_KBKDF
        "KBKDF",
#endif
#ifdef WP_HAVE_KRB5KDF
        "KRB5KDF",
#endif
#ifdef WP_HAVE_PBE
        "PKCS12KDF",
#endif
        NULL
    };
    EVP_KDF* kdf;
    EVP_KDF_CTX* ctx;
    size_t i;
    int err = 0;

    for (i = 0; names[i] != NULL; i++) {
        kdf = EVP_KDF_fetch(wpLibCtx, names[i], "provider=wolfprov");
        if (kdf == NULL) {
            PRINT_ERR_MSG("FIPS v7 build does not claim: %s", names[i]);
            err = 1;
        }
        else {
            ERR_clear_error();
            ctx = EVP_KDF_CTX_new(kdf);
            if ((ctx != NULL) || !test_fips_v7_not_supported()) {
                PRINT_ERR_MSG("FIPS v7 did not refuse: %s", names[i]);
                err = 1;
            }
            EVP_KDF_CTX_free(ctx);
        }
        EVP_KDF_free(kdf);
    }

    return err;
}

#ifdef WP_HAVE_AESCTS
/* A caller that ignores the failed init must be refused at every later step. */
static int test_fips_v7_cts_services(void)
{
    static const char* const names[] = {
        "AES-128-CBC-CTS", "AES-192-CBC-CTS", "AES-256-CBC-CTS"
    };
    EVP_CIPHER* cipher;
    EVP_CIPHER_CTX* ctx;
    unsigned char key[32], iv[16], in[32], out[48];
    size_t i;
    int enc, len, err = 0;

    test_fips_v7_fill(key, sizeof(key));
    test_fips_v7_fill(iv, sizeof(iv));
    test_fips_v7_fill(in, sizeof(in));
    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        cipher = EVP_CIPHER_fetch(wpLibCtx, names[i], "provider=wolfprov");
        if (cipher == NULL) {
            PRINT_ERR_MSG("FIPS v7 build does not claim: %s", names[i]);
            err = 1;
        }
        for (enc = 0; (cipher != NULL) && (enc <= 1); enc++) {
            ctx = EVP_CIPHER_CTX_new();
            ERR_clear_error();
            if ((ctx == NULL) ||
                    (EVP_CipherInit_ex2(ctx, cipher, key, iv, enc,
                        NULL) != 0) ||
                    !test_fips_v7_not_supported() ||
                    (EVP_CipherUpdate(ctx, out, &len, in,
                        (int)sizeof(in)) != 0) ||
                    !test_fips_v7_not_supported() ||
                    (EVP_CipherFinal_ex(ctx, out, &len) != 0) ||
                    !test_fips_v7_not_supported()) {
                PRINT_ERR_MSG("FIPS v7 did not refuse: %s", names[i]);
                err = 1;
            }
            EVP_CIPHER_CTX_free(ctx);
        }
        EVP_CIPHER_free(cipher);
    }

    return err;
}
#endif

#ifdef WP_HAVE_RSA
static int test_fips_v7_rsa_paddings(void)
{
    static const struct {
        int pad;
        int allowed;
    } pads[] = {
        { RSA_PKCS1_PADDING, 1 },
        { RSA_NO_PADDING, 0 },
        { RSA_X931_PADDING, 0 }
    };
    EVP_PKEY* key = EVP_PKEY_Q_keygen(wpLibCtx, NULL, "RSA", (size_t)2048);
    EVP_PKEY_CTX* ctx;
    size_t i;
    int op, ok, err = (key == NULL);

    for (op = 0; !err && (op < 3); op++) {
        for (i = 0; i < sizeof(pads) / sizeof(pads[0]); i++) {
            ctx = EVP_PKEY_CTX_new_from_pkey(wpLibCtx, key,
                "provider=wolfprov");
            if (op == 0) {
                ok = EVP_PKEY_sign_init(ctx);
            }
            else if (op == 1) {
                ok = EVP_PKEY_verify_init(ctx);
            }
            else {
                ok = EVP_PKEY_verify_recover_init(ctx);
            }
            ERR_clear_error();
            if ((ok != 1) || ((EVP_PKEY_CTX_set_rsa_padding(ctx,
                    pads[i].pad) > 0) != pads[i].allowed) ||
                    (test_fips_v7_not_supported() == pads[i].allowed)) {
                PRINT_ERR_MSG("Wrong FIPS v7 RSA padding policy: %d / %d", op,
                    pads[i].pad);
                err = 1;
            }
            EVP_PKEY_CTX_free(ctx);
        }
    }

    EVP_PKEY_free(key);
    return err;
}
#endif

static int test_fips_v7_tls_group(const OSSL_PARAM params[], void* arg)
{
    const OSSL_PARAM* p = OSSL_PARAM_locate_const(params,
        OSSL_CAPABILITY_TLS_GROUP_NAME);
    const char* name = NULL;

    (void)arg;
    return (p != NULL) && OSSL_PARAM_get_utf8_string_ptr(p, &name) &&
        (strcmp(name, "x448") != 0) && (strncmp(name, "ffdhe", 5) != 0);
}

/* The module has none of these services. DH and X448 are not offered, so TLS
 * does not choose them; the rest are claimed and refused. */
int test_fips_v7_services(void* data)
{
    static const char* const absent[] = { "DH", "DHX", "X448" };
    EVP_KEYMGMT* keymgmt;
    size_t i;
    int err;

    (void)data;
    err = test_fips_v7_kdf_services();
#ifdef WP_HAVE_AESCTS
    err |= test_fips_v7_cts_services();
#endif
#ifdef WP_HAVE_RSA
    err |= test_fips_v7_rsa_paddings();
#endif
    for (i = 0; i < sizeof(absent) / sizeof(absent[0]); i++) {
        keymgmt = EVP_KEYMGMT_fetch(wpLibCtx, absent[i], "provider=wolfprov");
        if (keymgmt != NULL) {
            PRINT_ERR_MSG("FIPS v7 build offers: %s", absent[i]);
            err = 1;
        }
        EVP_KEYMGMT_free(keymgmt);
    }
    if (OSSL_PROVIDER_get_capabilities(wpProv, "TLS-GROUP",
            test_fips_v7_tls_group, NULL) != 1) {
        PRINT_ERR_MSG("FIPS v7 build advertises a DH or X448 TLS group");
        err = 1;
    }
    ERR_clear_error();

    return err;
}
#endif /* HAVE_FIPS >= 7.0 */
#endif /* WP_FIPS_DENY_LEGACY */
