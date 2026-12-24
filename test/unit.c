/* unit.c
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

#ifdef TEST_MULTITHREADED
#include <unistd.h>
#endif

#include <wolfprovider/wp_wolfprov.h>
#include <openssl/err.h>

#include "unit.h"

OSSL_LIB_CTX* wpLibCtx = NULL;
OSSL_LIB_CTX* osslLibCtx = NULL;
OSSL_PROVIDER* wpProv = NULL;
int noKeyLimits = 0;
#if defined(WP_HAVE_SEED_SRC) && defined(WP_HAVE_RANDOM)
/*
 * Provider dir/name from the command line, so tests that load wolfProvider into
 * their own library contexts (SEED-SRC refcount, seccomp helpers) pick up the
 * same --dir/--provider location as the main suite.
 */
const char *wpUnitProviderDir = ".libs";
const char *wpUnitProviderName = NULL;
#endif

#if defined(HAVE_PTHREAD) && !defined(WP_SINGLE_THREADED)
void test_gate_wait(TEST_GATE* gate)
{
    pthread_mutex_lock(&gate->lock);
    gate->waiting++;
    pthread_cond_broadcast(&gate->cond);
    while (!gate->open) {
        pthread_cond_wait(&gate->cond, &gate->lock);
    }
    pthread_mutex_unlock(&gate->lock);
}

void test_gate_open(TEST_GATE* gate, int count)
{
    pthread_mutex_lock(&gate->lock);
    while (gate->waiting < count) {
        pthread_cond_wait(&gate->cond, &gate->lock);
    }
    gate->open = 1;
    pthread_cond_broadcast(&gate->cond);
    pthread_mutex_unlock(&gate->lock);
}
#endif

#ifdef WOLFPROV_DEBUG
void print_buffer(const char *desc, const unsigned char *buffer, size_t len)
{
    size_t i;

    printf("%s:\n", desc);
    for (i = 0; i < len; i++) {
        printf("%02x ", buffer[i]);
        if ((i % 16) == 15) {
            printf("\n");
        }
    }
    if ((i % 16) != 0) {
        printf("\n");
    }
}
#endif

#ifdef WOLFPROV_REPLACE_DEFAULT_UNIT_TEST

#include <openssl/crypto.h>

/* Forward declarations for OpenSSL internal DSO functions. */
typedef struct dso_st DSO;
DSO *DSO_dsobyaddr(void *addr, int flags);
void *DSO_bind_func(DSO *dso, const char *symname);
int DSO_free(DSO *dso);

/* Forward declarations for OpenSSL internal provider functions.
 * These are not part of the public API but are needed to manually
 * construct and register a provider with a specific init function. */
OSSL_PROVIDER *ossl_provider_new(OSSL_LIB_CTX *libctx, const char *name,
                                  OSSL_provider_init_fn *init_fn,
                                  int no_config);
int ossl_provider_activate(OSSL_PROVIDER *prov, int retain_fallbacks,
                            int upcalls);
int ossl_provider_deactivate(OSSL_PROVIDER *prov, int removechildren);
int ossl_provider_add_to_store(OSSL_PROVIDER *prov, OSSL_PROVIDER **actualprov,
                                int retain_fallbacks);
void ossl_provider_free(OSSL_PROVIDER *prov);

/*
 * Get the ossl_default_provider_init function pointer from OpenSSL's
 * libcrypto. This allows us to directly initialize the real OpenSSL default
 * provider, bypassing the name-based lookup that would trigger replace-default
 * behavior in patched OpenSSL builds.
 *
 * @return  Function pointer to ossl_default_provider_init on success.
 * @return  NULL on failure.
 */
static OSSL_provider_init_fn* wp_get_default_provider_init_sym(void)
{
    DSO *dso = NULL;
    OSSL_provider_init_fn* init_fn = NULL;

    /* Get a DSO handle for the library containing OPENSSL_init_crypto.*/
    dso = DSO_dsobyaddr((void *)&OPENSSL_init_crypto, 0);
    if (dso == NULL) {
        PRINT_ERR_MSG("DSO_dsobyaddr() failed to get handle to libcrypto");
        return NULL;
    }

    /* Directly get the init function of the default provider */
    init_fn = (OSSL_provider_init_fn*)DSO_bind_func(dso, "ossl_default_provider_init");
    if (init_fn == NULL) {
        PRINT_ERR_MSG("Failed to find ossl_default_provider_init symbol via DSO API");
        DSO_free(dso);
        return NULL;
    }

    /* Don't free the DSO - we need the symbol to remain valid */
    return init_fn;
}

/*
 * Load the real OpenSSL default provider directly, bypassing the name-based
 * lookup that would trigger replace-default behavior in patched OpenSSL builds.
 *
 * This function replicates the logic from OpenSSL's OSSL_PROVIDER_try_load_ex(),
 * but instead of loading a provider by name, it directly uses the
 * ossl_default_provider_init function obtained via wp_get_default_provider_init_sym().
 *
 * @param [in] libctx  Library context to load the provider into.
 * @return  Provider handle on success.
 * @return  NULL on failure.
 */
static OSSL_PROVIDER* wp_load_default_provider_direct(OSSL_LIB_CTX* libctx)
{
    OSSL_provider_init_fn* init_fn = NULL;
    OSSL_PROVIDER* prov = NULL;
    OSSL_PROVIDER* actual = NULL;

    /* Get the real default provider init function */
    init_fn = wp_get_default_provider_init_sym();
    if (init_fn == NULL) {
        PRINT_ERR_MSG("Failed to get default provider init function");
        return NULL;
    }

    /* Create a new provider structure with the name "real-default" */
    prov = ossl_provider_new(libctx, "real-default", init_fn, 0);
    if (prov == NULL) {
        PRINT_ERR_MSG("ossl_provider_new() failed");
        return NULL;
    }

    /* Activate the provider */
    if (!ossl_provider_activate(prov, 1, 0)) {
        PRINT_ERR_MSG("ossl_provider_activate() failed");
        ossl_provider_free(prov);
        return NULL;
    }

    /* Add provider to the store */
    actual = prov;
    if (!ossl_provider_add_to_store(prov, &actual, 0)) {
        PRINT_ERR_MSG("ossl_provider_add_to_store() failed");
        ossl_provider_deactivate(prov, 1);
        ossl_provider_free(prov);
        return NULL;
    }

    if (actual != prov) {
        if (!ossl_provider_activate(actual, 1, 0)) {
            PRINT_ERR_MSG("ossl_provider_activate() failed");
            ossl_provider_free(actual);
            return NULL;
        }
    }

    return actual;
}

#endif /* ifdef WOLFPROV_REPLACE_DEFAULT_UNIT_TEST */

static int debug = 1;
static unsigned long flags = 0;

TEST_CASE test_case[] = {
#ifdef WP_FIPS_DENY_LEGACY
    /* Exercise the first fetch before another test constructs the methods. */
    TEST_DECL(test_fips_legacy_algorithms, NULL),
    TEST_DECL(test_fips_legacy_kdfs, NULL),
    TEST_DECL(test_fips_legacy_key_decrypt, NULL),
#if defined(HAVE_FIPS) && FIPS_VERSION_GE(7,0)
    TEST_DECL(test_fips_v7_services, NULL),
#endif
#endif
    TEST_DECL(test_logging, &debug),
    TEST_DECL(test_ct_masks, NULL),
#ifdef WC_HAVE_FIPS_INDICATOR
    TEST_DECL(test_fips_v7_rejections, NULL),
#endif
#if defined(HAVE_FIPS) && FIPS_VERSION_GE(7,0)
    #ifdef WP_HAVE_PBE
    TEST_DECL(test_fips_v7_pbkdf2_iterations, NULL),
    #endif
    #if defined(WP_HAVE_RSA) && defined(WP_HAVE_PKCS8_ENC)
    TEST_DECL(test_fips_v7_key_import_pbkdf2, NULL),
    #endif
#endif
#ifdef WP_HAVE_SHA1
    TEST_DECL(test_sha, NULL),
#endif
#ifdef WP_HAVE_SHA224
    TEST_DECL(test_sha224, NULL),
#endif
#ifdef WP_HAVE_SHA256
    TEST_DECL(test_sha256, NULL),
#endif
#ifdef WP_HAVE_SHA384
    TEST_DECL(test_sha384, NULL),
#endif
#ifdef WP_HAVE_SHA512
    TEST_DECL(test_sha512, NULL),
#endif
#ifdef WP_HAVE_SHA512_224
    TEST_DECL(test_sha512_224, NULL),
#endif
#ifdef WP_HAVE_SHA512_256
    TEST_DECL(test_sha512_256, NULL),
#endif
#ifdef WP_HAVE_SHA3_224
    TEST_DECL(test_sha3_224, NULL),
#endif
#ifdef WP_HAVE_SHA3_256
    TEST_DECL(test_sha3_256, NULL),
#endif
#ifdef WP_HAVE_SHA3_384
    TEST_DECL(test_sha3_384, NULL),
#endif
#ifdef WP_HAVE_SHA3_512
    TEST_DECL(test_sha3_512, NULL),
#endif
#ifdef WP_HAVE_SHAKE_128
    TEST_DECL(test_shake_128, NULL),
#endif
#ifdef WP_HAVE_SHAKE_256
    TEST_DECL(test_shake_256, NULL),
#endif
#ifdef WP_HAVE_DIGEST
    TEST_DECL(test_digest_dupctx, NULL),
#endif
    TEST_DECL(test_digest_multi_update, NULL),
#ifdef WP_HAVE_HMAC
    TEST_DECL(test_hmac_create, NULL),
    TEST_DECL(test_hmac_key_no_digest, NULL),
    TEST_DECL(test_hmac_short_key, NULL),
    TEST_DECL(test_hmac_multi_update, NULL),
    TEST_DECL(test_hmac_reinit, NULL),
    TEST_DECL(test_hmac_dup, NULL),
    TEST_DECL(test_hmac_size_query, NULL),
    TEST_DECL(test_hmac_tls_data_size, NULL),
    TEST_DECL(test_hmac_tls_dummy_blocks, NULL),
    TEST_DECL(test_mac_key_match, NULL),
    TEST_DECL(test_mac_sig_dup, NULL),
#endif
#ifdef WP_HAVE_CMAC
    TEST_DECL(test_cmac_create, &flags),
    TEST_DECL(test_cmac_multi_update, &flags),
    TEST_DECL(test_cmac_reinit, &flags),
    TEST_DECL(test_cmac_dup, &flags),
    TEST_DECL(test_cmac_size_query, &flags),
    TEST_DECL(test_cmac_large_buffer, &flags),
#endif
#ifdef WP_HAVE_GMAC
    TEST_DECL(test_gmac_create, &flags),
    TEST_DECL(test_gmac_reinit, &flags),
    TEST_DECL(test_gmac_dup, &flags),
    TEST_DECL(test_gmac_large_buffer, &flags),
#endif
#ifdef WP_HAVE_TLS1_PRF
    TEST_DECL(test_tls1_prf, NULL),
    TEST_DECL(test_tls1_prf_dup, NULL),
#endif
#ifdef WP_HAVE_HKDF
    TEST_DECL(test_hkdf, NULL),
    TEST_DECL(test_hkdf_dup, NULL),
#endif
#if defined(WP_HAVE_KBKDF) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION_LT(7,0) || \
     defined(WP_ALLOW_NON_FIPS))
    TEST_DECL(test_kbkdf, NULL),
    TEST_DECL(test_kbkdf_hmac_key_len, NULL),
#endif
#if defined(WP_HAVE_KRB5KDF) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION_LT(7,0) || \
     defined(WP_ALLOW_NON_FIPS))
    TEST_DECL(test_krb5kdf, NULL),
#endif
#ifdef WP_HAVE_SSHKDF
    TEST_DECL(test_sshkdf, NULL),
#endif
#ifdef WP_HAVE_DES3CBC
    #if !defined(HAVE_FIPS) || defined(WP_ALLOW_NON_FIPS)
        TEST_DECL(test_des3_cbc, NULL),
        TEST_DECL(test_des3_cbc_reinit, NULL),
        TEST_DECL(test_des3_cbc_stream, NULL),
        TEST_DECL(test_des3_cbc_bad_pad, NULL),
        TEST_DECL(test_des3_cbc_large_update, NULL),
        TEST_DECL(test_des3_tls_cbc, NULL),
    #endif
#endif
#ifdef WP_HAVE_AESECB
    TEST_DECL(test_aes128_ecb, NULL),
    TEST_DECL(test_aes192_ecb, NULL),
    TEST_DECL(test_aes256_ecb, NULL),
    TEST_DECL(test_aes128_ecb_stream, NULL),
    TEST_DECL(test_aes192_ecb_stream, NULL),
    TEST_DECL(test_aes256_ecb_stream, NULL),
#endif
#ifdef WP_HAVE_AESCBC
    TEST_DECL(test_aes128_cbc, NULL),
    TEST_DECL(test_aes192_cbc, NULL),
    TEST_DECL(test_aes256_cbc, NULL),
    TEST_DECL(test_aes128_cbc_stream, NULL),
    TEST_DECL(test_aes192_cbc_stream, NULL),
    TEST_DECL(test_aes256_cbc_stream, NULL),
    TEST_DECL(test_aes256_cbc_multiple, NULL),
    TEST_DECL(test_aes256_cbc_bad_pad, NULL),
    TEST_DECL(test_aes_cbc_large_update, NULL),
#endif
#ifdef WP_HAVE_AESCTR
    TEST_DECL(test_aes128_ctr_stream, NULL),
    TEST_DECL(test_aes192_ctr_stream, NULL),
    TEST_DECL(test_aes256_ctr_stream, NULL),
    TEST_DECL(test_aes_ctr_large_update, NULL),
#endif
#ifdef WP_HAVE_AESCFB
    TEST_DECL(test_aes128_cfb_stream, NULL),
    TEST_DECL(test_aes192_cfb_stream, NULL),
    TEST_DECL(test_aes256_cfb_stream, NULL),
    TEST_DECL(test_aes128_cfb_reinit, NULL),
    TEST_DECL(test_aes_cfb_large_update, NULL),
#endif
#if defined(WP_HAVE_AESCTS) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION_LT(7,0) || \
     defined(WP_ALLOW_NON_FIPS))
    TEST_DECL(test_aes128_cts, NULL),
    TEST_DECL(test_aes256_cts, NULL),
    TEST_DECL(test_aes_cts_modes, NULL),
    TEST_DECL(test_aes128_cts_one_block, NULL),
    TEST_DECL(test_aes128_cts_split_init, NULL),
    TEST_DECL(test_aes128_cts_one_block_split_init, NULL),
#endif
#ifdef WP_HAVE_AESXTS
    TEST_DECL(test_aes_xts, NULL),
    TEST_DECL(test_aes_xts_limits, NULL),
    TEST_DECL(test_aes_xts_ctx, NULL),
    TEST_DECL(test_aes_xts_params, NULL),
#endif
#ifdef HAVE_AES_KEYWRAP
    TEST_DECL(test_aes_wrap_custom_icv, NULL),
    TEST_DECL(test_aes_wrap_size_query, NULL),
    TEST_DECL(test_aes_wrap_roundtrip, NULL),
#endif
    TEST_DECL(test_cipher_null_zero, NULL),
#ifdef WP_HAVE_AESGCM
    TEST_DECL(test_aes128_gcm, NULL),
    TEST_DECL(test_aes192_gcm, NULL),
    TEST_DECL(test_aes256_gcm, NULL),
    TEST_DECL(test_aes128_gcm_fixed, NULL),
    TEST_DECL(test_aes128_gcm_tls, NULL),
    TEST_DECL(test_aes_gcm_tls_multi_record, NULL),
    TEST_DECL(test_aes_gcm_iv_gen_multi, NULL),
    TEST_DECL(test_aes_gcm_iv_gen_reuse, NULL),
    TEST_DECL(test_aes128_gcm_set_iv_inv, NULL),
    TEST_DECL(test_aes128_gcm_key_then_iv, NULL),
    TEST_DECL(test_aes_gcm_bad_tag, NULL),
    TEST_DECL(test_aes_gcm_decrypt_ctx_reuse, NULL),
    TEST_DECL(test_aes_gcm_iv_gen_short, NULL),
    TEST_DECL(test_aes_gcm_set_iv_inv_short, NULL),
    TEST_DECL(test_aes_gcm_reuse_tag_bypass, NULL),
    TEST_DECL(test_aes_gcm_encrypt_reuse_no_iv, NULL),
    TEST_DECL(test_aes_gcm_encrypt_partial_reuse_no_iv, NULL),
    TEST_DECL(test_aes_gcm_tls_iv_fixed_oversized, NULL),
    TEST_DECL(test_aes_gcm_tag_len_undersized, NULL),
    TEST_DECL(test_aes_gcm_key_no_iv, NULL),
    TEST_DECL(test_aes_gcm_stream_key_no_iv, NULL),
    TEST_DECL(test_aes_gcm_final_no_update_no_iv, NULL),
#ifndef WOLFSSL_AESGCM_STREAM
    TEST_DECL(test_aes_gcm_iv_gen_single_update, NULL),
    TEST_DECL(test_aes_gcm_single_update, NULL),
#endif
#endif
#if defined(WP_HAVE_AESGCM) || defined(WP_HAVE_AESCCM)
    TEST_DECL(test_aes_aead_ctx_copy, NULL),
#endif
#ifdef WP_HAVE_AESCCM
    TEST_DECL(test_aes128_ccm, NULL),
    TEST_DECL(test_aes192_ccm, NULL),
    TEST_DECL(test_aes256_ccm, NULL),
#if OPENSSL_VERSION_NUMBER >= 0x10100000L
    TEST_DECL(test_aes128_ccm_tls, NULL),
    TEST_DECL(test_aes_ccm_bad_tag, NULL),
    TEST_DECL(test_aes_ccm_ctx_reuse, NULL),
    TEST_DECL(test_aes_ccm_oneshot_encrypt, NULL),
    TEST_DECL(test_aes_ccm_iv_reuse, NULL),
    TEST_DECL(test_aes_ccm_tag_len_undersized, NULL),
    TEST_DECL(test_aes_ccm_key_no_iv, NULL),
#endif
#endif
#ifdef WP_HAVE_RANDOM
    TEST_DECL(test_random, NULL),
    TEST_DECL(test_drbg_parent_locking, NULL),
#endif
    TEST_DECL(test_rand_seed, NULL),
    TEST_DECL(test_drbg_reseed, NULL),
    TEST_DECL(test_seed_src_refcount, NULL),
    TEST_DECL(test_seed_src_reload, NULL),
    TEST_DECL(test_seccomp_sandbox, NULL),
#ifdef WP_HAVE_DH
    TEST_DECL(test_dh_pgen_pkey, NULL),
    TEST_DECL(test_dh_pkey, NULL),
    TEST_DECL(test_dh_invalid_kdf_strings, NULL),
#if defined(WOLFSSL_DH_EXTRA) && defined(WP_HAVE_EPKI_TEST) && \
    !defined(HAVE_FIPS)
    TEST_DECL(test_dh_encode_epki, NULL),
#endif
    TEST_DECL(test_dh_decode, NULL),
    TEST_DECL(test_dh_decode_big_g, NULL),
    TEST_DECL(test_dh_krb5_keygen, NULL),
    TEST_DECL(test_dh_pad, NULL),
    TEST_DECL(test_dh_derive_small_buffer, NULL),
    TEST_DECL(test_dh_fromdata_oversize, NULL),
    TEST_DECL(test_dh_param_check_explicit, NULL),
    TEST_DECL(test_dh_import_group_no_nul, NULL),
    TEST_DECL(test_dh_pgen_min_bits, NULL),
    TEST_DECL(test_dh_small_subgroup_peer, NULL),
    TEST_DECL(test_dh_weak_group_rejected, NULL),
    TEST_DECL(test_dh_param_check_q, NULL),
    TEST_DECL(test_dh_pgen_controls, NULL),
    TEST_DECL(test_dh_export_named_group_params, NULL),
    TEST_DECL(test_dh_encoder_import_object, NULL),
#ifndef WOLFPROV_QUICKTEST
    TEST_DECL(test_dh_get_params, NULL),
#endif
#elif defined(HAVE_FIPS)
    TEST_DECL(test_dh_disabled, NULL),
#endif /* WP_HAVE_DH */
#ifdef WP_HAVE_RSA
    TEST_DECL(test_rsa_sign_sha1, NULL),
    #if defined(WP_HAVE_SHA1) && defined(WP_HAVE_SHA256)
    TEST_DECL(test_rsa_verify_sha1, NULL),
    #endif
    #ifdef WP_HAVE_SHA256
    TEST_DECL(test_rsa_pss_mgf1_reject_atomic, NULL),
    #endif
    TEST_DECL(test_rsa_sign_verify_pkcs1, NULL),
    TEST_DECL(test_rsa_sign_verify_recover_pkcs1, NULL),
    TEST_DECL(test_rsa_verify_recover, NULL),
    TEST_DECL(test_rsa_sign_verify_pss, NULL),
#if !defined(HAVE_FIPS) || FIPS_VERSION_LT(7,0) || \
    defined(WP_ALLOW_NON_FIPS)
    TEST_DECL(test_rsa_sign_verify_x931, NULL),
#endif
    TEST_DECL(test_rsa_verify_short_sig, NULL),
    #ifdef WP_HAVE_SHA256
    TEST_DECL(test_rsa_verify_md_len_mismatch, NULL),
    #endif
    TEST_DECL(test_rsa_enc_dec_pkcs1, NULL),
    TEST_DECL(test_rsa_enc_dec_oaep, NULL),
    TEST_DECL(test_rsa_enc_dec_nopad, NULL),
    TEST_DECL(test_rsa_pkey_keygen, NULL),
    TEST_DECL(test_rsa_pkey_invalid_key_size, NULL),
#ifndef WOLFPROV_QUICKTEST
    TEST_DECL(test_rsa_get_params, NULL),
#endif
    TEST_DECL(test_rsa_sig_alg_id, NULL),
#ifdef WP_HAVE_SHA512_224
    TEST_DECL(test_rsa_sha512_224_dupctx, NULL),
#endif
#ifdef WP_HAVE_SHA512_256
    TEST_DECL(test_rsa_sha512_256_dupctx, NULL),
#endif
    TEST_DECL(test_rsa_pss_salt, NULL),
    TEST_DECL(test_rsa_pss_restrictions, NULL),
    TEST_DECL(test_rsa_pss_no_params, NULL),
    TEST_DECL(test_rsa_load_key, NULL),
    TEST_DECL(test_rsa_load_cert, NULL),
    TEST_DECL(test_rsa_load_key_prop_query, NULL),
    TEST_DECL(test_rsa_fromdata, NULL),
    TEST_DECL(test_rsa_fromdata_oversize, NULL),
    TEST_DECL(test_rsa_decode_pkcs8, NULL),
    TEST_DECL(test_rsa_encode_pkcs8, NULL),
#ifdef WP_HAVE_EPKI_TEST
    TEST_DECL(test_rsa_encode_epki, NULL),
#endif
    TEST_DECL(test_rsa_null_init, NULL),
    TEST_DECL(test_rsa_param_prefix_match, NULL),
    TEST_DECL(test_rsa_kem_prefix_match, NULL),
    TEST_DECL(test_rsa_pss_mgf1_get_params, NULL),
    TEST_DECL(test_rsa_kem, NULL),
    TEST_DECL(test_rsa_kem_modulus_sizes, NULL),
    TEST_DECL(test_rsa_key_integrity, NULL),
    TEST_DECL(test_rsa_concurrent_ops, NULL),
    TEST_DECL(test_rsa_encoder_import_object, NULL),
#endif /* WP_HAVE_RSA */
#ifdef WP_HAVE_EC_P192
    #ifdef WP_HAVE_ECKEYGEN
        TEST_DECL(test_eckeygen_p192, NULL),
    #endif
    #ifdef WP_HAVE_ECDH
    #ifdef WP_HAVE_ECKEYGEN
        TEST_DECL(test_ecdh_p192_keygen, NULL),
    #endif
        TEST_DECL(test_ecdh_p192, NULL),
    #endif
    #ifdef WP_HAVE_ECDSA
        TEST_DECL(test_ecdsa_p192_pkey, NULL),
        TEST_DECL(test_ecdsa_p192, NULL),
    #endif
#endif
#ifdef WP_HAVE_EC_P224
    #ifdef WP_HAVE_ECKEYGEN
        TEST_DECL(test_eckeygen_p224, NULL),
    #endif
    #ifdef WP_HAVE_ECDH
    #ifdef WP_HAVE_ECKEYGEN
        TEST_DECL(test_ecdh_p224_keygen, NULL),
    #endif
        TEST_DECL(test_ecdh_p224, NULL),
    #endif
    #ifdef WP_HAVE_ECDSA
        TEST_DECL(test_ecdsa_p224_pkey, NULL),
        TEST_DECL(test_ecdsa_p224, NULL),
    #endif
#endif
#ifdef WP_HAVE_EC_P256
    TEST_DECL(test_ecc_encode_short_write_bio, NULL),
    #ifdef WP_HAVE_EPKI_TEST
        TEST_DECL(test_ecc_encode_epki, NULL),
    #endif
    #ifdef WP_HAVE_ECKEYGEN
        TEST_DECL(test_eckeygen_p256, NULL),
        TEST_DECL(test_ecc_p256_get_params_stale_ret, NULL),
        TEST_DECL(test_ecc_get_order, NULL),
    #endif
    #ifdef WP_HAVE_ECDH
    #ifdef WP_HAVE_ECKEYGEN
        TEST_DECL(test_ecdh_p256_keygen, NULL),
    #endif
        TEST_DECL(test_ecdh_invalid_kdf_strings, NULL),
        #ifdef USE_ECC_B_PARAM
        TEST_DECL(test_ecdh_invalid_curve_peer, NULL),
        #endif
        TEST_DECL(test_ecdh_p256, NULL),
        /* A FIPS v7 module refuses the X9.63 KDF: test_fips_v7_rejections. */
        #if defined(HAVE_X963_KDF) && defined(WP_HAVE_SHA256) && \
            !defined(WC_HAVE_FIPS_INDICATOR)
        TEST_DECL(test_ecdh_x963_kdf, NULL),
        #endif
        #if defined(HAVE_X963_KDF) && defined(HAVE_AES_KEYWRAP) && \
            defined(WP_HAVE_AESCBC) && defined(WP_HAVE_SHA1) && \
            !defined(OPENSSL_NO_CMS) && \
            !defined(WC_HAVE_FIPS_INDICATOR)
        TEST_DECL(test_ecdh_cms_kari, NULL),
        #endif
    #endif
    #ifdef WP_HAVE_ECDSA
        TEST_DECL(test_ecdsa_p256_pkey, NULL),
        TEST_DECL(test_ecdsa_p256, NULL),
        TEST_DECL(test_ecdsa_verify_undersized_hash, NULL),
        TEST_DECL(test_ecdsa_verify_md_len_mismatch, NULL),
        #if defined(WP_HAVE_SHA1) && defined(WP_HAVE_SHA256)
        TEST_DECL(test_ecdsa_verify_sha1, NULL),
        #endif
        TEST_DECL(test_ecdsa_setup_md_reject_atomic, NULL),
    #endif
    TEST_DECL(test_ec_decode, NULL),
    TEST_DECL(test_ec_decode_short_pem, NULL),
    TEST_DECL(test_ec_import, NULL),
    TEST_DECL(test_ec_auto_derive_pubkey, NULL),
    TEST_DECL(test_ec_null_init, NULL),
    TEST_DECL(test_ec_print_public, NULL),
    TEST_DECL(test_ec_fromdata_oversize, NULL),
#endif
#ifdef WP_HAVE_EC_P384
    #ifdef WP_HAVE_ECKEYGEN
        TEST_DECL(test_eckeygen_p384, NULL),
    #endif
    #ifdef WP_HAVE_ECDH
    #ifdef WP_HAVE_ECKEYGEN
        TEST_DECL(test_ecdh_p384_keygen, NULL),
    #endif
        TEST_DECL(test_ecdh_p384, NULL),
    #endif
    #ifdef WP_HAVE_ECDSA
        TEST_DECL(test_ecdsa_p384_pkey, NULL),
        TEST_DECL(test_ecdsa_p384, NULL),
    #endif
#endif
#ifdef WP_HAVE_EC_P521
    #ifdef WP_HAVE_ECKEYGEN
        TEST_DECL(test_eckeygen_p521, NULL),
    #endif
    #ifdef WP_HAVE_ECDH
    #ifdef WP_HAVE_ECKEYGEN
        TEST_DECL(test_ecdh_p521_keygen, NULL),
    #endif
        TEST_DECL(test_ecdh_p521, NULL),
    #endif
    #ifdef WP_HAVE_ECDSA
        TEST_DECL(test_ecdsa_p521_pkey, NULL),
        TEST_DECL(test_ecdsa_p521, NULL),
    #endif
#endif
#ifdef WP_HAVE_X25519
    #ifdef WP_HAVE_ECKEYGEN
        TEST_DECL(test_eckeygen_x25519, NULL),
    #endif
    #ifdef WP_HAVE_ECDH
    #ifdef WP_HAVE_ECKEYGEN
        TEST_DECL(test_ecdh_x25519_keygen, NULL),
    #endif
        TEST_DECL(test_ecdh_x25519_vector, NULL),
    #endif
#endif
#ifdef WP_HAVE_X448
    #ifdef WP_HAVE_ECKEYGEN
        TEST_DECL(test_eckeygen_x448, NULL),
    #endif
    #ifdef WP_HAVE_ECDH
    #ifdef WP_HAVE_ECKEYGEN
        TEST_DECL(test_ecdh_x448_keygen, NULL),
    #endif
        TEST_DECL(test_ecdh_x448_vector, NULL),
    #endif
#endif
#ifdef WP_HAVE_ECKEYGEN
    TEST_DECL(test_eckeygen_name, NULL),
#endif

#ifdef WP_HAVE_ECDSA
    TEST_DECL(test_ec_load_key, NULL),
    TEST_DECL(test_ec_load_cert, NULL),
#endif /* WP_HAVE_ECDSA */

#ifdef WP_HAVE_ECC
    TEST_DECL(test_ec_tls_group_p192, NULL),
    #ifdef WP_HAVE_EC_P256
        TEST_DECL(test_ecc_encoder_import_object, NULL),
    #endif
#endif /* WP_HAVE_ECC */

#ifdef WP_HAVE_PBE
    #if !defined(HAVE_FIPS) || defined(WP_ALLOW_NON_FIPS)
        TEST_DECL(test_pbe, NULL),
        #ifdef WP_HAVE_SHA256
        TEST_DECL(test_pbkdf2, NULL),
        #endif
    #endif
#endif

#if defined(WP_HAVE_ED25519) || defined(WP_HAVE_ED448)
#if defined(WP_HAVE_ED25519) && defined(WP_HAVE_EPKI_TEST)
    TEST_DECL(test_ecx_encode_epki, NULL),
#endif
    TEST_DECL(test_ecx_sign_verify, NULL),
    TEST_DECL(test_ecx_sign_buffer_sizes, NULL),
    TEST_DECL(test_ecx_sign_verify_raw_priv, NULL),
    TEST_DECL(test_ecx_sign_verify_raw_pub, NULL),
    TEST_DECL(test_ecx_misc, NULL),
    TEST_DECL(test_ecx_null_init, NULL),
    TEST_DECL(test_ecx_instance_params, NULL),
#ifdef WP_HAVE_X25519
    TEST_DECL(test_ecx_x25519_raw_priv_roundtrip, NULL),
    TEST_DECL(test_ecx_x25519_get_params_stale_ret, NULL),
    TEST_DECL(test_ecx_import_zero_priv, NULL),
    TEST_DECL(test_ecx_import_short_pub, NULL),
#endif
    TEST_DECL(test_ecx_dup, NULL),
    TEST_DECL(test_ecx_shared_key_first_use, NULL),
    TEST_DECL(test_ecx_verify_priv_only, NULL),
#endif
#if defined(WP_HAVE_X25519) || defined(WP_HAVE_X448)
    TEST_DECL(test_ecx_x_security_bits, NULL),
#endif
#if defined(WP_HAVE_X25519) || defined(WP_HAVE_ED25519) || \
    defined(WP_HAVE_X448) || defined(WP_HAVE_ED448)
    TEST_DECL(test_ecx_import_pub_with_priv_selection, NULL),
    TEST_DECL(test_ecx_default_digest, NULL),
    TEST_DECL(test_ecx_encoder_import_object, NULL),
#endif

    TEST_DECL(test_pkcs7_x509_sign_verify, NULL),
    TEST_DECL(test_x509_cert, NULL),

#if defined(WP_HAVE_AESCBC) && defined(WP_HAVE_RSA) && \
    defined(WP_HAVE_ECDH) && defined(WP_HAVE_SHA384)
    TEST_DECL(test_tls12_cbc_ossl, NULL),
    TEST_DECL(test_tls12_cbc, NULL),
    TEST_DECL(test_tls10_cbc, NULL),
    TEST_DECL(test_dtls12_cbc, NULL),
    TEST_DECL(test_aes_tls_cbc_bad_pad, NULL),
    TEST_DECL(test_aes_tls_cbc_split, NULL),
#endif
#ifdef WP_HAVE_DES3CBC
    #if !defined(HAVE_FIPS) || defined(WP_ALLOW_NON_FIPS)
        TEST_DECL(test_des3_tls_cbc_bad_pad, NULL),
        TEST_DECL(test_des3_tls_cbc_dec, NULL),
    #endif
#endif

#ifdef WP_HAVE_LMS
    TEST_DECL(test_lms_verify, NULL),
    TEST_DECL(test_lms_import_export, NULL),
    TEST_DECL(test_lms_decode, NULL),
    TEST_DECL(test_lms_provider_ab, NULL),
    TEST_DECL(test_lms_unsupported_operations, NULL),
#endif

#ifdef WP_HAVE_MLKEM
    TEST_DECL(test_mlkem_keygen, NULL),
    TEST_DECL(test_mlkem_import_export_roundtrip, NULL),
    TEST_DECL(test_mlkem_encap_decap, NULL),
    TEST_DECL(test_mlkem_mixed_null, NULL),
    TEST_DECL(test_mlkem_decap_tampered_ct, NULL),
    TEST_DECL(test_mlkem_decap_wrong_key, NULL),
    TEST_DECL(test_mlkem_dup, NULL),
    TEST_DECL(test_mlkem_match, NULL),
    TEST_DECL(test_mlkem_cross_provider_raw, NULL),
    TEST_DECL(test_mlkem_decap_size_query, NULL),
    TEST_DECL(test_mlkem_get_params, NULL),
    TEST_DECL(test_mlkem_import_mismatched_pubpriv, NULL),
    TEST_DECL(test_mlx_encap_decap, NULL),
    TEST_DECL(test_mlx_dup, NULL),
    TEST_DECL(test_mlx_match, NULL),
    TEST_DECL(test_mlkem_concurrent_ops, NULL),
    TEST_DECL(test_mlkem_concurrent_first_use, NULL),
#endif

#ifdef WP_HAVE_MLDSA
    #ifdef WP_HAVE_EPKI_TEST
    TEST_DECL(test_mldsa_encode_epki, NULL),
    #endif
    TEST_DECL(test_mldsa_keygen, NULL),
    TEST_DECL(test_mldsa_import_export_roundtrip, NULL),
    TEST_DECL(test_mldsa_sign_verify, NULL),
    TEST_DECL(test_mldsa_verify_tampered_sig, NULL),
    TEST_DECL(test_mldsa_verify_tampered_msg, NULL),
    TEST_DECL(test_mldsa_verify_wrong_key, NULL),
    TEST_DECL(test_mldsa_dup, NULL),
    TEST_DECL(test_mldsa_match, NULL),
    TEST_DECL(test_mldsa_dupctx, NULL),
    TEST_DECL(test_mldsa_oneshot_sign_verify, NULL),
    TEST_DECL(test_mldsa_get_params, NULL),
    TEST_DECL(test_mldsa_digest_sign_prehash, NULL),
    TEST_DECL(test_mldsa_pubonly_sign_fails, NULL),
    TEST_DECL(test_mldsa_import_mismatched_pubpriv, NULL),
    TEST_DECL(test_mldsa_empty_message, NULL),
    TEST_DECL(test_mldsa_reinit_null_key, NULL),
    TEST_DECL(test_mldsa_encode_decode, NULL),
    TEST_DECL(test_mldsa_x509_sign_verify, NULL),
    TEST_DECL(test_mldsa_encoder_import_object, NULL),
    TEST_DECL(test_mldsa_cross_provider_raw, NULL),
    TEST_DECL(test_mldsa_concurrent_ops, NULL),
    TEST_DECL(test_mldsa_concurrent_first_use, NULL),
#endif

#if defined(WP_HAVE_SLHDSA) && defined(WP_SLHDSA_TEST_SETS)
    TEST_DECL(test_slhdsa_public_keymgmt, NULL),
    #ifdef WP_HAVE_SLHDSA_PRIVATE
    #ifdef WP_HAVE_EPKI_TEST
    TEST_DECL(test_slhdsa_encode_epki, NULL),
    #endif
    TEST_DECL(test_slhdsa_keygen, NULL),
    TEST_DECL(test_slhdsa_all_set_metadata, NULL),
    TEST_DECL(test_slhdsa_provider_ab, NULL),
    TEST_DECL(test_slhdsa_validate_keypair, NULL),
    TEST_DECL(test_slhdsa_import_export_roundtrip, NULL),
    TEST_DECL(test_slhdsa_sign_verify, NULL),
    TEST_DECL(test_slhdsa_verify_tampered_sig, NULL),
    TEST_DECL(test_slhdsa_verify_tampered_msg, NULL),
    TEST_DECL(test_slhdsa_verify_wrong_key, NULL),
    TEST_DECL(test_slhdsa_dup, NULL),
    TEST_DECL(test_slhdsa_match, NULL),
    TEST_DECL(test_slhdsa_dupctx, NULL),
    TEST_DECL(test_slhdsa_oneshot_sign_verify, NULL),
    TEST_DECL(test_slhdsa_message_api, NULL),
    TEST_DECL(test_slhdsa_reject_digest, NULL),
    TEST_DECL(test_slhdsa_get_params, NULL),
    TEST_DECL(test_slhdsa_pubonly_sign_fails, NULL),
    TEST_DECL(test_slhdsa_import_mismatched_pubpriv, NULL),
    TEST_DECL(test_slhdsa_empty_message, NULL),
    TEST_DECL(test_slhdsa_reinit_null_key, NULL),
    TEST_DECL(test_slhdsa_encode_decode, NULL),
    TEST_DECL(test_slhdsa_sig_params, NULL),
    TEST_DECL(test_slhdsa_undersized_sig, NULL),
    TEST_DECL(test_slhdsa_midstream_params, NULL),
    TEST_DECL(test_slhdsa_keygen_seed, NULL),
    TEST_DECL(test_slhdsa_x509_sign_verify, NULL),
    #endif
#endif
};
#define TEST_CASE_CNT   (int)(sizeof(test_case) / sizeof(*test_case))

static void usage(void)
{
    printf("\n");
    printf("Usage: unit.test [options]\n");
    printf("  --help          Show this usage information.\n");
    printf("  --static        Run the tests using the static provider.\n");
    printf("  --dir <path>    Location of wolfprovider shared library.\n");
    printf("                  Default: .libs (relative to test directory)\n");
    printf("  --provider <str>  Name of wolfssl provider. Default: libwolfprov\n");
    printf("  --no-key-limits   No limits on key size.\n");
#ifdef TEST_MULTITHREADED
    printf("  --secs <num>    Number of seconds to run for. Default: 10\n");
#endif
    printf("  --no-debug      Disable debug logging\n");
    printf("  --list          Display all test cases\n");
    printf("  --valgrind      Run wolfSSL only tests for Valgrind where OpenSSL "
                              "has issues\n");
    printf("  <num>           Run this test case, but not all\n");
#if defined(WP_TEST_SECCOMP_SANDBOX) && defined(WP_HAVE_SEED_SRC) && \
    defined(WP_HAVE_RANDOM)
    printf("  --seccomp-sandbox-helper <single|leak|multi|reuse> "
                              "[provider-dir] [provider-name]\n");
    printf("                  INTERNAL: seccomp re-exec protocol, not for "
                              "direct use.\n");
#endif
#if defined(WP_HAVE_SEED_SRC) && defined(WP_HAVE_RANDOM)
    printf("  --seed-src-reload-helper [provider-dir] [provider-name]\n");
    printf("                  INTERNAL: SEED-SRC reload re-exec protocol, not "
                              "for direct use.\n");
#endif
}

#ifdef TEST_MULTITHREADED

static CRYPTO_RWLOCK *testLock = NULL;
static int stop = 0;
static int secs = 10;

static int LockInit()
{
    int err = 0;

    testLock = CRYPTO_THREAD_lock_new();
    if (testLock == NULL) {
        err = 1;
    }

    return err;
}

static void LockFree()
{
    CRYPTO_THREAD_lock_free(testLock);
}

static int LockRW()
{
    return CRYPTO_THREAD_write_lock(testLock) != 1;
}

static int UnlockRW()
{
    return CRYPTO_THREAD_unlock(testLock) != 1;
}

static int LockRO()
{
    return CRYPTO_THREAD_read_lock(testLock) != 1;
}

static int UnlockRO()
{
    return CRYPTO_THREAD_unlock(testLock) != 1;
}

static void *run_test(void *args)
{
    TEST_CASE *testCase = (TEST_CASE *)args;

    if (LockRO() != 0) {
        fprintf(stderr, "Locking failed\n");
    }
    else {
        while (!stop && !testCase->err) {
            testCase->err = testCase->func(testCase->data);
            testCase->cnt++;
        }
        testCase->done = 1;

        UnlockRO();
    }

    return NULL;
}

static int run_tests(int runAll)
{
    int err = 0;
    int i;

    err = LockInit();
    if (err != 0)
        fprintf(stderr, "Failed to initialize mutex!\n");
    else {
        err = LockRW();
        if (err != 0)
            fprintf(stderr, "Failed to lock mutex!\n");
        else {
            for (i = 0; i < TEST_CASE_CNT; i++) {
                test_case[i].attempted = 0;

                if (!runAll && !test_case[i].run)
                    continue;

                if (err == 0) {
                    test_case[i].attempted = 1;

                    fprintf(stderr, "%d: %s ...\n", i + 1, test_case[i].name);

                    err = pthread_create(&test_case[i].thread, NULL, run_test,
                                                                 &test_case[i]);
                    if (err != 0)
                        fprintf(stderr, "Failed to create thread for: %d\n", i);
                }
            }

            UnlockRW();
        }
    }

    fprintf(stderr, "Running test cases for %d seconds\n", secs);
    for (i = 0; i < secs; i++) {
        sleep(1);
        fprintf(stderr, ".");
    }
    fprintf(stderr, "\n");

    stop = 1;
    for (i = 0; i < TEST_CASE_CNT; i++) {
        if (!test_case[i].attempted)
            continue;

        pthread_join(test_case[i].thread, 0);
        fprintf(stderr, "%d: %s ... %d ... ", i + 1, test_case[i].name,
                                                              test_case[i].cnt);
        if (!test_case[i].err)
            fprintf(stderr, "PASSED\n");
        else
            fprintf(stderr, "FAILED (err: %d)\n", test_case[i].err);
        }

    LockFree();
    stop = 0;

    for (i = 0; i < TEST_CASE_CNT; i++) {
        if (test_case[i].done && test_case[i].err != 0) {
            err = test_case[i].err;
            break;
        }
    }

    if (err == 0) {
        printf("###### TESTSUITE SUCCESS\n");
    }
    else {
        for (i = 0; i < TEST_CASE_CNT; i++) {
            if (test_case[i].err) {
                printf("## FAIL: %d: %s (err: %d)\n", i + 1, test_case[i].name, test_case[i].err);
            }
        }
        printf("###### TESTSUITE FAILED\n");
    }

    return err;
}

#else

static int run_tests(int runAll)
{
    int err = 0;
    int i;

    printf("###### TESTSUITE START\n");
    if (flags) {
        printf("Using flags value %lx\n", flags);
    }
    printf("\n");

    for (i = 0; i < TEST_CASE_CNT; i++) {
        if (!runAll && !test_case[i].run) {
            continue;
        }

        printf("#### Start: %d - %s\n", i + 1, test_case[i].name);

        test_case[i].err = 0;
        test_case[i].err = test_case[i].func(test_case[i].data);
        test_case[i].done = 1;

        if (!test_case[i].err)
            printf("#### SUCCESS: %d - %s\n", i + 1, test_case[i].name);
        else
            printf("#### FAILED: %d - %s (err: %d)\n", i + 1, test_case[i].name, test_case[i].err);
        printf("\n");
    }

    for (i = 0; i < TEST_CASE_CNT; i++) {
        if (test_case[i].done && test_case[i].err != 0) {
            err = test_case[i].err;
            break;
        }
    }

    if (err == 0) {
        printf("###### TESTSUITE SUCCESS\n");
    }
    else {
        for (i = 0; i < TEST_CASE_CNT; i++) {
            if (test_case[i].err) {
                printf("## FAIL: %d: %s (err: %d)\n", i + 1, test_case[i].name, test_case[i].err);
            }
        }
        printf("###### TESTSUITE FAILED\n");
    }

    return err;
}

#endif

int main(int argc, char* argv[])
{
    int err = 0;
    OSSL_PROVIDER* osslProv = NULL;
    int staticTest = 0;
    const char *name = wolfprovider_id;
    const char *dir = ".libs";
    int i;
    int runAll = 1;
    int runTests = 1;

#if defined(WP_TEST_SECCOMP_SANDBOX) && defined(WP_HAVE_SEED_SRC) && \
    defined(WP_HAVE_RANDOM)
    /*
     * Internal re-exec protocol: the seccomp test re-execs this binary as
     *   --seccomp-sandbox-helper <single|leak|multi|reuse>
     *       [provider-dir] [name]
     * to run a helper mode in a fresh process. See test_seccomp_sandbox.c.
     */
    if (argc >= 2 && strcmp(argv[1], "--seccomp-sandbox-helper") == 0) {
        const char *mode = (argc >= 3) ? argv[2] : NULL;
        const char *helperDir = (argc >= 4) ? argv[3] : ".libs";
        const char *helperName = (argc >= 5) ? argv[4] : wolfprovider_id;

        return test_seccomp_sandbox_helper(mode, helperDir, helperName);
    }
#endif

#if defined(WP_HAVE_SEED_SRC) && defined(WP_HAVE_RANDOM)
    /*
     * Internal re-exec protocol: the SEED-SRC reload test re-execs this binary
     * as --seed-src-reload-helper [provider-dir] [name] to exercise the shared
     * fd/callback teardown-to-zero and reload in a fresh process (refcount starts
     * at zero). See test_rand_seed.c.
     */
    if (argc >= 2 && strcmp(argv[1], "--seed-src-reload-helper") == 0) {
        wpUnitProviderDir = (argc >= 3) ? argv[2] : ".libs";
        wpUnitProviderName = (argc >= 4) ? argv[3] : wolfprovider_id;

        return test_seed_src_reload_helper();
    }
#endif

    for (--argc, ++argv; argc > 0; argc--, argv++) {
        if (strncmp(*argv, "--help", 6) == 0) {
            usage();
            runAll = 0;
            break;
        }
        else if (strncmp(*argv, "--static", 9) == 0) {
            staticTest = 1;
        }
        else if (strncmp(*argv, "--valgrind", 11) == 0) {
            flags = flags | WP_VALGRIND_TEST;
        }
        else if (strncmp(*argv, "--dir", 6) == 0) {
            argc--;
            argv++;
            if (argc == 0) {
                printf("\n");
                printf("Missing directory argument\n");
                usage();
                err = 1;
                break;
            }
            dir = *argv;
            printf("Provider directory: %s\n", dir);
        }
        else if (strncmp(*argv, "--provider", 9) == 0) {
            argc--;
            argv++;
            if (argc == 0) {
                printf("\n");
                printf("Missing provider argument\n");
                usage();
                err = 1;
                break;
            }
            name = *argv;
            printf("Provider: %s\n", name);
        }
        else if (strncmp(*argv, "--no-key-limits", 11) == 0) {
            noKeyLimits = 1;
        }
#ifdef TEST_MULTITHREADED
        else if (strncmp(*argv, "--secs", 7) == 0) {
            argc--;
            argv++;
            if (argc == 0) {
                printf("\n");
                printf("Missing seconds argument\n");
                usage();
                err = 1;
                break;
            }
            secs = atoi(*argv);
            printf("Running tests for %d seconds\n", secs);
        }
#endif
        else if (strncmp(*argv, "--no-debug", 11) == 0) {
            debug = 0;
        }
        else if (strncmp(*argv, "--list", 7) == 0) {
            for (i = 0; i < TEST_CASE_CNT; i++) {
                printf("%2d: %s\n", i + 1, test_case[i].name);
            }
            runTests = 0;
        }
        else if ((i = atoi(*argv)) > 0) {
            if (i > TEST_CASE_CNT) {
                printf("Test case %d not found\n", i);
                err = 1;
                break;
            }

            printf("Run test case: %d\n", i);
            test_case[i-1].run = 1;
            runAll = 0;
        }
        else {
            printf("\n");
            printf("Unrecognized option: %s\n", *argv);
            usage();
            err = 1;
            break;
        }
    }

#if defined(WP_HAVE_SEED_SRC) && defined(WP_HAVE_RANDOM)
    wpUnitProviderDir = dir;
    wpUnitProviderName = name;
#endif

    OpenSSL_add_all_ciphers();
    OpenSSL_add_all_digests();

    if (err == 0 && runTests) {
        printf("\n");

        OPENSSL_init_ssl(OPENSSL_INIT_LOAD_CONFIG, NULL);

        wpLibCtx = OSSL_LIB_CTX_new();

        (void)staticTest;
#ifdef WP_UNIT_STATIC_PROVIDER
        /* Linked into this executable, so there is no module to load. Loading
         * it here would put a second copy of wolfProvider in the process. */
        printf("Running tests using built-in (statically linked) provider.\n");
        if (!OSSL_PROVIDER_add_builtin(wpLibCtx, name,
                wolfssl_provider_init)) {
            PRINT_ERR_MSG("Failed to add built-in wolf provider!\n");
            err = 1;
        }
#else
        printf("Running tests using dynamic provider.\n");
        OSSL_PROVIDER_set_default_search_path(wpLibCtx, dir);
#endif
        wpProv = OSSL_PROVIDER_load(wpLibCtx, name);
        if (wpProv == NULL) {
            PRINT_ERR_MSG("Failed to find wolf provider!\n");
            err = 1;
        }

        osslLibCtx = OSSL_LIB_CTX_new();
#ifdef WOLFPROV_REPLACE_DEFAULT_UNIT_TEST
        PRINT_MSG("Testing unit tests in replace default mode");
        /* If enabled, directly load the default provider for unit testing
         * with default replace.  */
        osslProv = wp_load_default_provider_direct(osslLibCtx);
        if (osslProv == NULL) {
            PRINT_ERR_MSG("Failed to load default provider directly!\n");
            err = 1;
        }
#else
        osslProv = OSSL_PROVIDER_load(osslLibCtx, "default");
#endif
        if (osslProv == NULL) {
            PRINT_ERR_MSG("Failed to find default provider!\n");
            err = 1;
        }
    }

    if (err == 0 && runTests) {
        err = run_tests(runAll);
    }

    OSSL_PROVIDER_unload(osslProv);
    OSSL_LIB_CTX_free(osslLibCtx);
    OSSL_PROVIDER_unload(wpProv);
    OSSL_LIB_CTX_free(wpLibCtx);

    OPENSSL_cleanup();

    return err;
}
