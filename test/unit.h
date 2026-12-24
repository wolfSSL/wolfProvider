/* unit.h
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


#ifndef UNIT_H
#define UNIT_H

/* OpenSSL 3.0.0 has deprecated the ENGINE API. */
#define OPENSSL_API_COMPAT      10101

#include <string.h>

#ifdef WOLFPROV_USER_SETTINGS
#include <user_settings.h>
#endif
#ifndef WOLFSSL_USER_SETTINGS
#include <wolfssl/options.h>
#endif
#include <wolfssl/wolfcrypt/wc_port.h>

#include <openssl/provider.h>
#include <openssl/evp.h>
#include <openssl/ec.h>
#include <openssl/ssl.h>
#include <openssl/rand.h>
#include <openssl/kdf.h>
#include <openssl/core_names.h>

#include <wolfprovider/settings.h>
#include <wolfprovider/wp_logging.h>

/* Parse wolfSSL's AES_BLOCK_SIZE enum before the fallback macro can shadow it. */
#include <wolfssl/wolfcrypt/aes.h>
#ifdef HAVE_FIPS
    #include <wolfssl/wolfcrypt/fips.h>
#endif
#ifndef AES_BLOCK_SIZE
    #define AES_BLOCK_SIZE 16
#endif

/* Match the capability the encoders gate on. Keying this off
 * WOLFSSL_ENCRYPTED_KEYS compiled the tests out of FIPS builds, where the
 * encrypted-key code is still live. */
#ifdef WP_HAVE_PKCS8_ENC
    #define WP_HAVE_EPKI_TEST
#endif

/* test_slhdsa.c selects a representative set and falls back to any enabled
 * set when a custom wolfSSL build enables only one parameter set. */
#if defined(WP_HAVE_SLH_DSA_SHA2_128F) || \
    defined(WP_HAVE_SLH_DSA_SHA2_128S) || \
    defined(WP_HAVE_SLH_DSA_SHA2_192F) || \
    defined(WP_HAVE_SLH_DSA_SHA2_192S) || \
    defined(WP_HAVE_SLH_DSA_SHA2_256F) || \
    defined(WP_HAVE_SLH_DSA_SHA2_256S) || \
    defined(WP_HAVE_SLH_DSA_SHAKE_128F) || \
    defined(WP_HAVE_SLH_DSA_SHAKE_128S) || \
    defined(WP_HAVE_SLH_DSA_SHAKE_192F) || \
    defined(WP_HAVE_SLH_DSA_SHAKE_192S) || \
    defined(WP_HAVE_SLH_DSA_SHAKE_256F) || \
    defined(WP_HAVE_SLH_DSA_SHAKE_256S)
    #define WP_SLHDSA_TEST_SETS
#endif


#ifdef TEST_MULTITHREADED
#define PRINT_MSG(...)
#define PRINT_ERR_MSG(...)
#else
#define PRINT_MSG(str, ...)     printf("MSG: " str "\n", ##__VA_ARGS__)
#define PRINT_ERR_MSG(str, ...) printf("ERR: " str "\n", ##__VA_ARGS__)
#endif
#ifdef WOLFPROV_DEBUG
void print_buffer(const char *desc, const unsigned char *buffer, size_t len);
#define PRINT_BUFFER(d, b, l)  print_buffer(d, b, l)
#else
#define PRINT_BUFFER(d, b, l)
#endif
#ifdef TEST_MULTITHREADED
#define TEST_DECL(func, data)        { #func, func, data, 0, 0, 0, 0, 0, 0 }
#else
#define TEST_DECL(func, data)        { #func, func, data, 0, 0, 0 }
#endif

/* A FIPS build refuses an HMAC key under 112 bits unless it opts out. */
#if defined(HAVE_FIPS) && !defined(WP_ALLOW_NON_FIPS)
    #define TEST_HMAC_SHORT_KEY_REFUSED
#endif

#ifndef CERTS_DIR
#define CERTS_DIR "./certs"
#endif

typedef int (*TEST_FUNC)(void *data);
typedef struct TEST_CASE {
    const char   *name;
    TEST_FUNC     func;
    void         *data;
    int           err;
    unsigned int  run:1;
    unsigned int  done:1;
#ifdef TEST_MULTITHREADED
    unsigned int  attempted:1;
    pthread_t     thread;
    int           cnt;
#endif
} TEST_CASE;

#if defined(HAVE_PTHREAD) && !defined(WP_SINGLE_THREADED)
#include <pthread.h>

/* Holds worker threads until all have arrived, so they start together. */
typedef struct TEST_GATE {
    pthread_mutex_t lock;
    pthread_cond_t  cond;
    int             waiting;
    int             open;
} TEST_GATE;

#define TEST_GATE_INIT \
    { PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, 0, 0 }

void test_gate_wait(TEST_GATE* gate);
void test_gate_open(TEST_GATE* gate, int count);
#endif

int test_logging(void *data);
int test_fips_v7_services(void *data);
int test_ct_masks(void *data);
int test_fips_v7_rejections(void *data);
int test_fips_v7_pbkdf2_iterations(void *data);
int test_fips_v7_key_import_pbkdf2(void *data);
int test_fips_legacy_algorithms(void *data);
int test_fips_legacy_kdfs(void *data);
int test_fips_legacy_key_decrypt(void *data);

#define WP_VALGRIND_TEST 0x1


extern OSSL_LIB_CTX* wpLibCtx;
extern OSSL_LIB_CTX* osslLibCtx;
extern OSSL_PROVIDER* wpProv;
extern int noKeyLimits;

#if defined(WP_HAVE_SEED_SRC) && defined(WP_HAVE_RANDOM)
/*
 * Provider location for the SEED-SRC tests, from --dir/--provider (and forwarded
 * to re-exec'd helpers so a fresh helper loads the same provider).
 */
extern const char *wpUnitProviderDir;
extern const char *wpUnitProviderName;
/*
 * Fresh-process worker for the SEED-SRC teardown -> reload test, re-exec'd by
 * test_seed_src_reload() so the refcount starts from zero.
 */
int test_seed_src_reload_helper(void);
#endif

#if defined(WP_TEST_SECCOMP_SANDBOX) && defined(WP_HAVE_SEED_SRC) && \
    defined(WP_HAVE_RANDOM)
int test_seccomp_sandbox_helper(const char *mode, const char *providerDir,
    const char *providerName);
#endif


#ifdef WP_HAVE_DIGEST

int test_digest_op(const EVP_MD *md, unsigned char *msg,
                   size_t len, unsigned char *prev,
                   unsigned int *prevLen);
int test_sha(void *data);
int test_sha224(void *data);
int test_sha256(void *data);
int test_sha384(void *data);
int test_sha512(void *data);
int test_sha512_224(void *data);
int test_sha512_256(void *data);
int test_sha3_224(void *data);
int test_sha3_256(void *data);
int test_sha3_384(void *data);
int test_sha3_512(void *data);
#ifdef WP_HAVE_SHAKE_128
int test_shake_128(void *data);
#endif
#ifdef WP_HAVE_SHAKE_256
int test_shake_256(void *data);
#endif
int test_digest_dupctx(void *data);

#endif /* WP_HAVE_DIGEST */

int test_digest_multi_update(void *data);

#ifdef WP_HAVE_HMAC
int test_hmac_create(void *data);
int test_hmac_key_no_digest(void *data);
int test_hmac_short_key(void *data);
int test_hmac_multi_update(void *data);
int test_hmac_reinit(void *data);
int test_hmac_dup(void *data);
int test_hmac_size_query(void *data);
int test_hmac_tls_data_size(void *data);
int test_hmac_tls_dummy_blocks(void *data);
int test_mac_key_match(void *data);
int test_mac_sig_dup(void *data);
#endif /* WP_HAVE_HMAC */

#ifdef WP_HAVE_CMAC
int test_cmac_create(void *data);
int test_cmac_multi_update(void *data);
int test_cmac_reinit(void *data);
int test_cmac_dup(void *data);
int test_cmac_size_query(void *data);
int test_cmac_large_buffer(void *data);
#endif /* WP_HAVE_CMAC */

#ifdef WP_HAVE_GMAC
int test_gmac_create(void *data);
int test_gmac_reinit(void *data);
int test_gmac_dup(void *data);
int test_gmac_large_buffer(void *data);
#endif /* WP_HAVE_GMAC */

#ifdef WP_HAVE_TLS1_PRF
int test_tls1_prf(void *data);
int test_tls1_prf_dup(void *data);
#endif

#ifdef WP_HAVE_HKDF
int test_hkdf(void *data);
int test_hkdf_dup(void *data);
#endif

#ifdef WP_HAVE_KBKDF
int test_kbkdf(void *data);
int test_kbkdf_hmac_key_len(void *data);
#endif
#ifdef WP_HAVE_KRB5KDF
int test_krb5kdf(void *data);
#endif
#ifdef WP_HAVE_SSHKDF
int test_sshkdf(void *data);
#endif

#ifdef WP_HAVE_DES3CBC
int test_des3_cbc(void *data);
int test_des3_cbc_reinit(void *data);
int test_des3_cbc_stream(void *data);
int test_des3_cbc_bad_pad(void *data);
int test_des3_cbc_large_update(void *data);
int test_des3_tls_cbc(void *data);
#endif

#ifdef HAVE_AES_KEYWRAP
int test_aes_wrap_custom_icv(void *data);
int test_aes_wrap_size_query(void *data);
int test_aes_wrap_roundtrip(void *data);
#endif

#ifdef WP_HAVE_AESECB

int test_aes128_ecb(void *data);
int test_aes192_ecb(void *data);
int test_aes256_ecb(void *data);
int test_aes128_ecb_stream(void *data);
int test_aes192_ecb_stream(void *data);
int test_aes256_ecb_stream(void *data);

#endif

#ifdef WP_HAVE_AESCBC

int test_aes128_cbc(void *data);
int test_aes192_cbc(void *data);
int test_aes256_cbc(void *data);
int test_aes128_cbc_stream(void *data);
int test_aes192_cbc_stream(void *data);
int test_aes256_cbc_stream(void *data);
int test_aes256_cbc_multiple(void *data);
int test_aes256_cbc_bad_pad(void *data);
int test_aes_cbc_large_update(void *data);

#endif

#ifdef WP_HAVE_AESCTR

int test_aes128_ctr_stream(void *data);
int test_aes192_ctr_stream(void *data);
int test_aes256_ctr_stream(void *data);
int test_aes_ctr_large_update(void *data);

#endif

#ifdef WP_HAVE_AESCFB

int test_aes128_cfb_stream(void *data);
int test_aes192_cfb_stream(void *data);
int test_aes256_cfb_stream(void *data);
int test_aes128_cfb_reinit(void *data);
int test_aes_cfb_large_update(void *data);

#endif

int test_cipher_null_zero(void *data);

#ifdef WP_HAVE_AESGCM

int test_aes128_gcm(void *data);
int test_aes192_gcm(void *data);
int test_aes256_gcm(void *data);
int test_aes128_gcm_fixed(void *data);
int test_aes128_gcm_tls(void *data);
int test_aes_gcm_tls_multi_record(void *data);
int test_aes_gcm_iv_gen_multi(void *data);
int test_aes_gcm_iv_gen_reuse(void *data);
int test_aes128_gcm_set_iv_inv(void *data);
int test_aes128_gcm_key_then_iv(void *data);
int test_aes_gcm_bad_tag(void *data);
int test_aes_gcm_decrypt_ctx_reuse(void *data);
int test_aes_gcm_iv_gen_short(void *data);
int test_aes_gcm_set_iv_inv_short(void *data);
int test_aes_gcm_reuse_tag_bypass(void *data);
int test_aes_gcm_encrypt_reuse_no_iv(void *data);
int test_aes_gcm_encrypt_partial_reuse_no_iv(void *data);
int test_aes_gcm_tls_iv_fixed_oversized(void *data);
int test_aes_gcm_tag_len_undersized(void *data);
int test_aes_gcm_key_no_iv(void *data);
int test_aes_gcm_stream_key_no_iv(void *data);
int test_aes_gcm_final_no_update_no_iv(void *data);
#ifndef WOLFSSL_AESGCM_STREAM
int test_aes_gcm_iv_gen_single_update(void *data);
int test_aes_gcm_single_update(void *data);
#endif
#endif /* WP_HAVE_AESGCM */

#if defined(WP_HAVE_AESGCM) || defined(WP_HAVE_AESCCM)
int test_aes_aead_ctx_copy(void *data);
#endif

#ifdef WP_HAVE_AESCCM

int test_aes128_ccm(void *data);
int test_aes192_ccm(void *data);
int test_aes256_ccm(void *data);
int test_aes128_ccm_tls(void *data);
int test_aes_ccm_bad_tag(void *data);
int test_aes_ccm_ctx_reuse(void *data);
int test_aes_ccm_oneshot_encrypt(void *data);
int test_aes_ccm_iv_reuse(void *data);
int test_aes_ccm_tag_len_undersized(void *data);
int test_aes_ccm_key_no_iv(void *data);

#endif /* WP_HAVE_AESCCM */

#ifdef WP_HAVE_AESCTS

int test_aes128_cts(void *data);
int test_aes256_cts(void *data);
int test_aes_cts_modes(void *data);
int test_aes128_cts_one_block(void *data);
int test_aes128_cts_split_init(void *data);
int test_aes128_cts_one_block_split_init(void *data);

#endif

#ifdef WP_HAVE_AESXTS

int test_aes_xts(void *data);
int test_aes_xts_limits(void *data);
int test_aes_xts_ctx(void *data);
int test_aes_xts_params(void *data);

#endif

#ifdef WP_HAVE_RANDOM

int test_random(void *data);
int test_drbg_parent_locking(void *data);

#endif

/* DRBG SEED-SRC hierarchy tests */
int test_rand_seed(void *data);
int test_drbg_reseed(void *data);
int test_seed_src_refcount(void *data);
int test_seed_src_reload(void *data);

/* Seccomp sandbox test - mimics OpenSSH fork+sandbox behavior */
int test_seccomp_sandbox(void *data);

int test_digest_sign(EVP_PKEY *pkey, OSSL_LIB_CTX* libCtx, unsigned char *data,
    size_t len, const char *md, const EVP_MD *mgf1Md, unsigned char *sig,
    size_t *sigLen, int padMode, int saltlen);

int test_digest_verify(EVP_PKEY *pkey, OSSL_LIB_CTX* libCtx,
    unsigned char *data, size_t len, const char *md, const EVP_MD *mgf1Md,
    unsigned char *sig, size_t sigLen, int padMode, int saltlen);

int test_pkey_sign(EVP_PKEY *pkey, OSSL_LIB_CTX* libCtx, unsigned char *hash,
    size_t hashLen, unsigned char *sig, size_t *sigLen, int padMode,
    const EVP_MD *rsaMd, const EVP_MD *rsaMgf1Md);
int test_pkey_verify(EVP_PKEY *pkey, OSSL_LIB_CTX* libCtx, unsigned char *hash,
    size_t hashLen, unsigned char *sig, size_t sigLen, int padMode,
    const EVP_MD *rsaMd, const EVP_MD *rsaMgf1Md);
int test_pkey_verify_recover(EVP_PKEY *pkey, OSSL_LIB_CTX* libCtx, unsigned char *hash,
    size_t hashLen, unsigned char *sig, size_t sigLen, int padMode);
int test_verify_named_md(EVP_PKEY *pkey, int padMode, const EVP_MD *md,
    const EVP_MD *mgf1Md, int preHashed);
#define TEST_VERIFY_OK              1
#define TEST_VERIFY_MD_REFUSED      0
#define TEST_VERIFY_MGF1_REFUSED    2
#define TEST_VERIFY_ERROR           (-1)

/* A FIPS v7 or later module does not approve SHA-1 for verifying either. */
#if defined(HAVE_FIPS) && FIPS_VERSION_GE(7,0) && \
    !defined(WP_ALLOW_NON_FIPS)
    #define TEST_SHA1_SIG_VERIFIES 0
#else
    #define TEST_SHA1_SIG_VERIFIES 1
#endif

int test_pkey_enc(EVP_PKEY *pkey, OSSL_LIB_CTX* libCtx, unsigned char *msg,
    size_t msgLen, unsigned char *ciphertext, size_t cipherLen, int padMode,
    const EVP_MD *rsaMd, const EVP_MD *rsaMgf1Md);
int test_pkey_dec(EVP_PKEY *pkey, OSSL_LIB_CTX* libCtx, unsigned char *msg,
    size_t msgLen, unsigned char *ciphertext, size_t cipherLen, int padMode,
    const EVP_MD *rsaMd, const EVP_MD *rsaMgf1Md);

/* Key-format helpers, used by every algorithm's tests. */
int test_pki_cipher_encrypts(EVP_PKEY* pkey, const char* fmt,
    const char* encProp, OSSL_LIB_CTX* decLibCtx, int cmpKey);
int test_epki_encode_decode(EVP_PKEY* pkey, const char* fmt,
                  const char* encProp, OSSL_LIB_CTX* decLibCtx);
int test_epki_from_openssl(EVP_PKEY* pkey, const char* fmt);
int test_encoder_import_object(const char* algName, EVP_PKEY* pkey);
int test_encoder_import_object_rejected(const char* algName, EVP_PKEY* pkey);
int test_pkey_keygen_params(OSSL_LIB_CTX* libCtx, const char* name,
                  const OSSL_PARAM params[], EVP_PKEY** pkey);

#ifdef WP_HAVE_RSA
int test_pkey_enc_rsa(EVP_PKEY *pkey, unsigned char *msg, size_t msgLen,
                  unsigned char *ciphertext, size_t cipherLen, int padMode,
                  const EVP_MD *rsaMd, const EVP_MD *rsaMgf1Md);
int test_pkey_dec_rsa(EVP_PKEY *pkey, unsigned char *msg, size_t msgLen,
                  unsigned char *ciphertext, size_t cipherLen, int padMode,
                  const EVP_MD *rsaMd, const EVP_MD *rsaMgf1Md);
int test_rsa_sign_sha1(void *data);
#if defined(WP_HAVE_SHA1) && defined(WP_HAVE_SHA256)
int test_rsa_verify_sha1(void *data);
#endif
#ifdef WP_HAVE_SHA256
int test_rsa_pss_mgf1_reject_atomic(void *data);
#endif
int test_rsa_sign_verify_pkcs1(void *data);
int test_rsa_sign_verify_recover_pkcs1(void *data);
int test_rsa_verify_recover(void *data);
int test_rsa_sign_verify_pss(void *data);
int test_rsa_sign_verify_x931(void *data);
int test_rsa_verify_short_sig(void *data);
#ifdef WP_HAVE_SHA256
int test_rsa_verify_md_len_mismatch(void *data);
#endif
int test_rsa_enc_dec_pkcs1(void *data);
int test_rsa_enc_dec_oaep(void *data);
int test_rsa_enc_dec_nopad(void *data);
int test_rsa_pkey_keygen(void *data);
int test_rsa_pkey_invalid_key_size(void *data);
int test_rsa_get_params(void *data);
int test_rsa_sig_alg_id(void *data);
int test_rsa_sha512_224_dupctx(void *data);
int test_rsa_sha512_256_dupctx(void *data);
int test_rsa_pss_salt(void *date);
int test_rsa_pss_restrictions(void *data);
int test_rsa_pss_no_params(void *data);

int test_rsa_load_key(void* data);
int test_rsa_load_cert(void* data);
int test_rsa_load_key_prop_query(void* data);
int test_rsa_fromdata(void* data);
int test_rsa_fromdata_oversize(void* data);
int test_rsa_decode_pkcs8(void* data);
int test_rsa_encode_pkcs8(void* data);
#ifdef WP_HAVE_EPKI_TEST
int test_rsa_encode_epki(void* data);
#endif
int test_rsa_null_init(void* data);
int test_rsa_param_prefix_match(void* data);
int test_rsa_kem_prefix_match(void* data);
int test_rsa_pss_mgf1_get_params(void *data);
int test_rsa_kem(void *data);
int test_rsa_kem_modulus_sizes(void *data);
int test_rsa_key_integrity(void* data);
int test_rsa_concurrent_ops(void *data);
int test_rsa_encoder_import_object(void *data);
#endif /* WP_HAVE_RSA */

#ifdef WP_HAVE_DH
int test_dh_pgen_pkey(void *data);
int test_dh_pkey(void *data);
int test_dh_invalid_kdf_strings(void *data);
#if defined(WOLFSSL_DH_EXTRA) && defined(WP_HAVE_EPKI_TEST) && \
    !defined(HAVE_FIPS)
int test_dh_encode_epki(void *data);
#endif
int test_dh_decode(void *data);
int test_dh_decode_big_g(void *data);
int test_dh_get_params(void *data);
int test_dh_encoder_import_object(void *data);
int test_dh_krb5_keygen(void *data);
int test_dh_pad(void *data);
int test_dh_derive_small_buffer(void *data);
int test_dh_fromdata_oversize(void *data);
int test_dh_param_check_explicit(void *data);
int test_dh_import_group_no_nul(void *data);
int test_dh_pgen_min_bits(void *data);
int test_dh_small_subgroup_peer(void *data);
int test_dh_weak_group_rejected(void *data);
int test_dh_param_check_q(void *data);
int test_dh_pgen_controls(void *data);
int test_dh_export_named_group_params(void *data);
#elif defined(HAVE_FIPS)
int test_dh_disabled(void *data);
#endif /* WP_HAVE_DH */

#ifdef WP_HAVE_ECC

#ifdef WP_HAVE_ECKEYGEN

int test_eckeygen_name(void *data);

#ifdef WP_HAVE_EC_P192
int test_eckeygen_p192(void *data);
#endif /* WP_HAVE_EC_P192 */

#ifdef WP_HAVE_EC_P224
int test_eckeygen_p224(void *data);
#endif /* WP_HAVE_EC_P224 */

#ifdef WP_HAVE_EC_P256
int test_eckeygen_p256(void *data);
int test_ecc_p256_get_params_stale_ret(void *data);
int test_ecc_get_order(void *data);
#endif /* WP_HAVE_EC_P256 */

#ifdef WP_HAVE_EC_P384
int test_eckeygen_p384(void *data);
#endif /* WP_HAVE_EC_P384 */

#ifdef WP_HAVE_EC_P521
int test_eckeygen_p521(void *data);
#endif /* WP_HAVE_EC_P521 */

#ifdef WP_HAVE_X25519
int test_eckeygen_x25519(void *data);
#endif /* WP_HAVE_X25519 */

#ifdef WP_HAVE_X448
int test_eckeygen_x448(void *data);
#endif /* WP_HAVE_X448 */

#endif /* WP_HAVE_ECKEYGEN */

#ifdef WP_HAVE_EC_P256
int test_ecc_encode_short_write_bio(void *data);
#endif /* WP_HAVE_EC_P256 */

#ifdef WP_HAVE_ECDH

#ifdef WP_HAVE_ECKEYGEN

#ifdef WP_HAVE_EC_P192
int test_ecdh_p192_keygen(void *data);
#endif /* WP_HAVE_EC_P192 */
#ifdef WP_HAVE_EC_P224
int test_ecdh_p224_keygen(void *data);
#endif /* WP_HAVE_EC_P224 */
#ifdef WP_HAVE_EC_P256
int test_ecdh_p256_keygen(void *data);
#endif /* WP_HAVE_EC_P256 */
#ifdef WP_HAVE_EC_P384
int test_ecdh_p384_keygen(void *data);
#endif /* WP_HAVE_EC_P384 */
#ifdef WP_HAVE_EC_P521
int test_ecdh_p521_keygen(void *data);
#endif /* WP_HAVE_EC_P521 */
#ifdef WP_HAVE_X25519
int test_ecdh_x25519_keygen(void *data);
#endif /* WP_HAVE_X25519 */
#ifdef WP_HAVE_X448
int test_ecdh_x448_keygen(void *data);
#endif /* WP_HAVE_X448 */

#endif /* WP_HAVE_ECKEYGEN */

#ifdef WP_HAVE_X25519
int test_ecdh_x25519_vector(void *data);
#endif /* WP_HAVE_X25519 */
#ifdef WP_HAVE_X448
int test_ecdh_x448_vector(void *data);
#endif /* WP_HAVE_X448 */

#ifdef WP_HAVE_EC_P192
int test_ecdh_p192(void *data);
#endif /* WP_HAVE_EC_P192 */
#ifdef WP_HAVE_EC_P224
int test_ecdh_p224(void *data);
#endif /* WP_HAVE_EC_P224 */
#ifdef WP_HAVE_EC_P256
int test_ecdh_invalid_kdf_strings(void *data);
#ifdef USE_ECC_B_PARAM
int test_ecdh_invalid_curve_peer(void *data);
#endif
#ifdef WP_HAVE_EPKI_TEST
int test_ecc_encode_epki(void *data);
#endif
int test_ecdh_p256(void *data);
#if defined(HAVE_X963_KDF) && defined(WP_HAVE_SHA256)
int test_ecdh_x963_kdf(void *data);
#endif
#if defined(HAVE_X963_KDF) && defined(HAVE_AES_KEYWRAP) && \
    defined(WP_HAVE_AESCBC) && defined(WP_HAVE_SHA1) && !defined(OPENSSL_NO_CMS)
int test_ecdh_cms_kari(void *data);
#endif
#endif /* WP_HAVE_EC_P256 */
#ifdef WP_HAVE_EC_P384
int test_ecdh_p384(void *data);
#endif /* WP_HAVE_EC_P384 */
#ifdef WP_HAVE_EC_P521
int test_ecdh_p521(void *data);
#endif /* WP_HAVE_EC_P521 */

#endif /* WP_HAVE_ECDH */

#ifdef WP_HAVE_ECDSA

#ifdef WP_HAVE_EC_P192
int test_ecdsa_p192_pkey(void *data);
int test_ecdsa_p192(void *data);
#endif /* WP_HAVE_EC_P192 */

#ifdef WP_HAVE_EC_P224
int test_ecdsa_p224_pkey(void *data);
int test_ecdsa_p224(void *data);
#endif /* WP_HAVE_EC_P224 */

#ifdef WP_HAVE_EC_P521
int test_ecdsa_p521_pkey(void *data);
#endif /* WP_HAVE_EC_P521 */

#ifdef WP_HAVE_EC_P256
int test_ecdsa_p256_pkey(void *data);
int test_ecdsa_p256(void *data);
int test_ecdsa_verify_undersized_hash(void *data);
int test_ecdsa_verify_md_len_mismatch(void *data);
#if defined(WP_HAVE_SHA1) && defined(WP_HAVE_SHA256)
int test_ecdsa_verify_sha1(void *data);
#endif
int test_ecdsa_setup_md_reject_atomic(void *data);
#endif /* WP_HAVE_EC_P256 */

#ifdef WP_HAVE_EC_P384
int test_ecdsa_p384_pkey(void *data);
int test_ecdsa_p384(void *data);
#endif /* WP_HAVE_EC_P384 */

#ifdef WP_HAVE_EC_P521
int test_ecdsa_p521(void *data);
#endif /* WP_HAVE_EC_P521 */

int test_ec_load_key(void* data);
int test_ec_load_cert(void* data);
#endif /* WP_HAVE_ECDSA */

int test_ec_decode(void* data);
int test_ec_decode_short_pem(void* data);
int test_ec_import(void* data);
int test_ec_auto_derive_pubkey(void* data);
int test_ec_null_init(void* data);
int test_ec_tls_group_p192(void* data);
#ifdef WP_HAVE_EC_P256
int test_ec_print_public(void* data);
int test_ec_fromdata_oversize(void* data);
int test_ecc_encoder_import_object(void *data);
#endif

#endif /* WP_HAVE_ECC */

#ifdef WP_HAVE_PBE
int test_pbe(void *data);
#if defined(WP_HAVE_SHA256)
int test_pbkdf2(void *data);
#endif
#endif /* WP_HAVE_PBE */

#if defined(WP_HAVE_ED25519) || defined(WP_HAVE_ED448)
#if defined(WP_HAVE_ED25519) && defined(WP_HAVE_EPKI_TEST)
int test_ecx_encode_epki(void *data);
#endif
int test_ecx_sign_verify(void *data);
int test_ecx_sign_buffer_sizes(void *data);
int test_ecx_sign_verify_raw_priv(void *data);
int test_ecx_sign_verify_raw_pub(void *data);
int test_ecx_misc(void *data);
int test_ecx_null_init(void *data);
int test_ecx_instance_params(void *data);
#ifdef WP_HAVE_X25519
int test_ecx_x25519_raw_priv_roundtrip(void *data);
int test_ecx_x25519_get_params_stale_ret(void *data);
int test_ecx_import_zero_priv(void *data);
int test_ecx_import_short_pub(void *data);
#endif /* WP_HAVE_X25519 */
int test_ecx_dup(void *data);
int test_ecx_shared_key_first_use(void *data);
int test_ecx_verify_priv_only(void *data);
#endif

#if defined(WP_HAVE_X25519) || defined(WP_HAVE_X448)
int test_ecx_x_security_bits(void *data);
#endif

#if defined(WP_HAVE_X25519) || defined(WP_HAVE_ED25519) || \
    defined(WP_HAVE_X448) || defined(WP_HAVE_ED448)
int test_ecx_import_pub_with_priv_selection(void *data);
int test_ecx_default_digest(void *data);
int test_ecx_encoder_import_object(void *data);
#endif

int test_pkcs7_x509_sign_verify(void *data);
int test_x509_cert(void *data);

#if defined(WP_HAVE_AESCBC) && defined(WP_HAVE_RSA) && \
    defined(WP_HAVE_ECDH) && defined(WP_HAVE_SHA384)
int test_tls12_cbc(void *data);
int test_tls12_cbc_ossl(void *data);
int test_tls10_cbc(void *data);
int test_dtls12_cbc(void *data);
int test_aes_tls_cbc_bad_pad(void *data);
int test_aes_tls_cbc_split(void *data);
#endif

#ifdef WP_HAVE_DES3CBC
#if !defined(HAVE_FIPS) || defined(WP_ALLOW_NON_FIPS)
int test_des3_tls_cbc_bad_pad(void *data);
int test_des3_tls_cbc_dec(void *data);
#endif
#endif

#ifdef WP_HAVE_LMS
int test_lms_import_export(void *data);
int test_lms_verify(void *data);
int test_lms_decode(void *data);
int test_lms_provider_ab(void *data);
int test_lms_unsupported_operations(void *data);
#endif

#ifdef WP_HAVE_MLKEM
int test_mlkem_keygen(void *data);
int test_mlkem_import_export_roundtrip(void *data);
int test_mlkem_encap_decap(void *data);
int test_mlkem_mixed_null(void *data);
int test_mlkem_decap_tampered_ct(void *data);
int test_mlkem_decap_wrong_key(void *data);
int test_mlkem_dup(void *data);
int test_mlkem_match(void *data);
int test_mlkem_cross_provider_raw(void *data);
int test_mlkem_decap_size_query(void *data);
int test_mlkem_get_params(void *data);
int test_mlkem_import_mismatched_pubpriv(void *data);
int test_mlx_encap_decap(void *data);
int test_mlx_dup(void *data);
int test_mlx_match(void *data);
int test_mlkem_concurrent_ops(void *data);
int test_mlkem_concurrent_first_use(void *data);
#endif

#ifdef WP_HAVE_MLDSA
#ifdef WP_HAVE_EPKI_TEST
int test_mldsa_encode_epki(void *data);
#endif
int test_mldsa_keygen(void *data);
int test_mldsa_import_export_roundtrip(void *data);
int test_mldsa_sign_verify(void *data);
int test_mldsa_verify_tampered_sig(void *data);
int test_mldsa_verify_tampered_msg(void *data);
int test_mldsa_verify_wrong_key(void *data);
int test_mldsa_dup(void *data);
int test_mldsa_match(void *data);
int test_mldsa_dupctx(void *data);
int test_mldsa_oneshot_sign_verify(void *data);
int test_mldsa_get_params(void *data);
int test_mldsa_digest_sign_prehash(void *data);
int test_mldsa_pubonly_sign_fails(void *data);
int test_mldsa_import_mismatched_pubpriv(void *data);
int test_mldsa_empty_message(void *data);
int test_mldsa_reinit_null_key(void *data);
int test_mldsa_encode_decode(void *data);
int test_mldsa_x509_sign_verify(void *data);
int test_mldsa_encoder_import_object(void *data);
int test_mldsa_cross_provider_raw(void *data);
int test_mldsa_concurrent_ops(void *data);
int test_mldsa_concurrent_first_use(void *data);
#endif

#if defined(WP_HAVE_SLHDSA) && defined(WP_SLHDSA_TEST_SETS)
int test_slhdsa_public_keymgmt(void *data);
#ifdef WP_HAVE_SLHDSA_PRIVATE
#ifdef WP_HAVE_EPKI_TEST
int test_slhdsa_encode_epki(void *data);
#endif
int test_slhdsa_keygen(void *data);
int test_slhdsa_all_set_metadata(void *data);
int test_slhdsa_provider_ab(void *data);
int test_slhdsa_validate_keypair(void *data);
int test_slhdsa_import_export_roundtrip(void *data);
int test_slhdsa_sign_verify(void *data);
int test_slhdsa_verify_tampered_sig(void *data);
int test_slhdsa_verify_tampered_msg(void *data);
int test_slhdsa_verify_wrong_key(void *data);
int test_slhdsa_dup(void *data);
int test_slhdsa_match(void *data);
int test_slhdsa_dupctx(void *data);
int test_slhdsa_oneshot_sign_verify(void *data);
int test_slhdsa_message_api(void *data);
int test_slhdsa_reject_digest(void *data);
int test_slhdsa_get_params(void *data);
int test_slhdsa_pubonly_sign_fails(void *data);
int test_slhdsa_import_mismatched_pubpriv(void *data);
int test_slhdsa_empty_message(void *data);
int test_slhdsa_reinit_null_key(void *data);
int test_slhdsa_encode_decode(void *data);
int test_slhdsa_sig_params(void *data);
int test_slhdsa_undersized_sig(void *data);
int test_slhdsa_midstream_params(void *data);
int test_slhdsa_keygen_seed(void *data);
int test_slhdsa_x509_sign_verify(void *data);
#endif
#endif

#endif /* UNIT_H */
