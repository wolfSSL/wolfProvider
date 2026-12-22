/* wp_hkdf.c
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

#include <string.h>

#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/err.h>

#include <wolfprovider/alg_funcs.h>
#include <wolfprovider/internal.h>
#include <wolfssl/wolfcrypt/kdf.h>

/**
 * Define WP_HKDF_NULL_SALT_ALLOWED for OpenSSL versions that allow NULL salt in HKDF.
 * Behavior changed at different patch versions for each minor version.
 */
#if OPENSSL_VERSION_MAJOR == 3
  #if OPENSSL_VERSION_MINOR == 0
    #if OPENSSL_VERSION_PATCH <= 16
      #define WP_HKDF_NULL_SALT_ALLOWED
    #endif
  #elif OPENSSL_VERSION_MINOR == 1
    #if OPENSSL_VERSION_PATCH <= 8
      #define WP_HKDF_NULL_SALT_ALLOWED
    #endif
  #elif OPENSSL_VERSION_MINOR == 2
    #if OPENSSL_VERSION_PATCH <= 4
      #define WP_HKDF_NULL_SALT_ALLOWED
    #endif
  #elif OPENSSL_VERSION_MINOR == 3
    #if OPENSSL_VERSION_PATCH <= 3
      #define WP_HKDF_NULL_SALT_ALLOWED
    #endif
  #elif OPENSSL_VERSION_MINOR == 4
    #if OPENSSL_VERSION_PATCH <= 1
      #define WP_HKDF_NULL_SALT_ALLOWED
    #endif
  #elif OPENSSL_VERSION_MINOR == 5
    #if OPENSSL_VERSION_PATCH <= 0
      #define WP_HKDF_NULL_SALT_ALLOWED
    #endif
  #endif
#endif

/** Base set of parameters settable against context. */
#define WP_HKDF_BASE_SETTABLES                                          \
        OSSL_PARAM_utf8_string(OSSL_KDF_PARAM_MODE, NULL, 0),           \
        OSSL_PARAM_int(OSSL_KDF_PARAM_MODE, NULL),                      \
        OSSL_PARAM_utf8_string(OSSL_KDF_PARAM_PROPERTIES, NULL, 0),     \
        OSSL_PARAM_utf8_string(OSSL_KDF_PARAM_DIGEST, NULL, 0),         \
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_KEY, NULL, 0),           \
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_SALT, NULL, 0)

/** Max size of the info data to HKDF. */
#define WP_MAX_INFO_SIZE    1024

/* FIPS v7 marks an expand that ran but is not approved. The mark is read back
 * as the "fips-indicator" context parameter, named by OpenSSL from 3.4. */
#if defined(HAVE_FIPS) && FIPS_VERSION_GE(7,0) && \
    defined(WC_HAVE_FIPS_INDICATOR) && !defined(FIPS_NO_WRAPPERS)
    #define WP_HKDF_FIPS_INDICATOR
    #ifdef OSSL_KDF_PARAM_FIPS_APPROVED_INDICATOR
        #define WP_HKDF_PARAM_FIPS_IND OSSL_KDF_PARAM_FIPS_APPROVED_INDICATOR
    #else
        #define WP_HKDF_PARAM_FIPS_IND "fips-indicator"
    #endif
#endif

/**
 * The HKDF context structure.
 * Includes everything for TLS 1.3 HKDF.
 */
typedef struct wp_HkdfCtx {
    /** wolfSSL provider context. */
    WOLFPROV_CTX* provCtx;

    /** Mode to use with HKDF. */
    int mode;
    /** Digest to use with HKDF. */
    enum wc_HashType mdType;
    /** Digest to use with HKDF. */
    size_t mdLen;
    /** Key for KDF. */
    unsigned char *key;
    /** Size of key in bytes. */
    size_t keySz;
    /** Salt for KDF. */
    unsigned char *salt;
    /** Size of salt in bytes. */
    size_t saltSz;
    /** Info for KDF. */
    unsigned char info[WP_MAX_INFO_SIZE];
    /** Size of info in bytes. */
    size_t infoSz;

    /** Prefix for TLS 1.3 HKDF. */
    unsigned char* prefix;
    /** Size of prefix in bytes. */
    size_t prefixLen;
    /** Label for TLS 1.3 HKDF. */
    unsigned char* label;
    /** Size of label in bytes. */
    size_t labelLen;
    /** Data for TLS 1.3 HKDF. */
    unsigned char* data;
    /** Size of data in bytes. */
    size_t dataLen;
#ifdef WP_HKDF_FIPS_INDICATOR
    /** Last derive succeeded as a FIPS approved operation. */
    unsigned int approved:1;
    /** An expand in this derive used an input key under 112 bits. */
    unsigned int shortKey:1;
#endif
} wp_HkdfCtx;


/** Prototyped for the derive function.  */
static int wp_kdf_hkdf_set_ctx_params(wp_HkdfCtx* ctx,
    const OSSL_PARAM params[]);


/**
 * Create a new HKDF context object.
 *
 * @param [in] provCtx  wolfProvider context object.
 * @return  NULL on failure.
 * @return  HKDF context object.
 */
static wp_HkdfCtx* wp_kdf_hkdf_new(WOLFPROV_CTX* provCtx)
{
    wp_HkdfCtx* ctx = NULL;

    if (wolfssl_prov_is_running()) {
        ctx = OPENSSL_zalloc(sizeof(*ctx));
    }
    if (ctx != NULL) {
        ctx->provCtx = provCtx;
    }

    return ctx;
}

/**
 * Dispose of data in HKDF context object.
 *
 * @param [in, out] ctx  HKDF context object.
 */
static void wp_kdf_hkdf_clear(wp_HkdfCtx* ctx)
{
    if (ctx->key != NULL) {
        OPENSSL_clear_free(ctx->key, ctx->keySz);
    }
    if (ctx->data != NULL) {
        OPENSSL_clear_free(ctx->data, ctx->dataLen);
    }
    OPENSSL_free(ctx->label);
    OPENSSL_free(ctx->prefix);
    OPENSSL_clear_free(ctx->salt, ctx->saltSz);
    OPENSSL_cleanse(ctx->info, ctx->infoSz);
}

/**
 * Dispose of an HKDF context object.
 *
 * @param [in, out] ctx  HKDF context object.
 */
static void wp_kdf_hkdf_free(wp_HkdfCtx* ctx)
{
    if (ctx != NULL) {
        wp_kdf_hkdf_clear(ctx);
        OPENSSL_free(ctx);
    }
}

/**
 * Reset HKDF context object.
 *
 * Disposes of allocated data.
 *
 * @param [in, out] ctx  HKDF context object.
 */
static void wp_kdf_hkdf_reset(wp_HkdfCtx* ctx)
{
    if (ctx != NULL) {
        WOLFPROV_CTX* provCtx = ctx->provCtx;

        wp_kdf_hkdf_clear(ctx);
        XMEMSET(ctx, 0, sizeof(*ctx));
        ctx->provCtx = provCtx;
    }
}

/**
 * Duplicate the HKDF context object.
 *
 * Deep copies the configured key material so the copy derives identically.
 *
 * @param [in] src  HKDF context object.
 * @return  New HKDF context object on success.
 * @return  NULL on failure.
 */
static wp_HkdfCtx* wp_kdf_hkdf_dup(wp_HkdfCtx* src)
{
    wp_HkdfCtx* dst = NULL;

    if (wolfssl_prov_is_running()) {
        dst = wp_kdf_hkdf_new(src->provCtx);
    }
    if (dst != NULL) {
        int ok = 1;

        dst->mode = src->mode;
        dst->mdType = src->mdType;
        dst->mdLen = src->mdLen;
        dst->keySz = src->keySz;
        dst->saltSz = src->saltSz;
        dst->infoSz = src->infoSz;
        dst->prefixLen = src->prefixLen;
        dst->labelLen = src->labelLen;
        dst->dataLen = src->dataLen;
    #ifdef WP_HKDF_FIPS_INDICATOR
        dst->approved = src->approved;
    #endif
        XMEMCPY(dst->info, src->info, src->infoSz);

        if (ok && (src->key != NULL)) {
            dst->key = wp_octet_dup(src->key, src->keySz);
            ok = dst->key != NULL;
        }
        if (ok && (src->salt != NULL)) {
            dst->salt = wp_octet_dup(src->salt, src->saltSz);
            ok = dst->salt != NULL;
        }
        if (ok && (src->prefix != NULL)) {
            dst->prefix = wp_octet_dup(src->prefix, src->prefixLen);
            ok = dst->prefix != NULL;
        }
        if (ok && (src->label != NULL)) {
            dst->label = wp_octet_dup(src->label, src->labelLen);
            ok = dst->label != NULL;
        }
        if (ok && (src->data != NULL)) {
            dst->data = wp_octet_dup(src->data, src->dataLen);
            ok = dst->data != NULL;
        }

        if (!ok) {
            wp_kdf_hkdf_free(dst);
            dst = NULL;
        }
    }

    return dst;
}

#ifdef WP_HKDF_FIPS_INDICATOR
/**
 * Accept an expand that the FIPS module completed as not approved.
 *
 * @param [in, out] ctx    HKDF context object.
 * @param [in]      rc     Return code of the expand.
 * @param [in]      keySz  Size of the expand input key in bytes.
 * @return  0 when the key was derived.
 * @return  The return code of the expand otherwise.
 */
static int wp_hkdf_expand_rc(wp_HkdfCtx* ctx, int rc, size_t keySz)
{
    /* An input key under 112 bits is the expected indicator (SP 800-131A).
     * Any other one is left to fail in the caller. */
    if ((rc == WC_FIPS_NOT_APPROVED) && (keySz < HMAC_FIPS_MIN_KEY)) {
        WOLFPROV_MSG(WP_LOG_COMP_HKDF,
            "HKDF expand key under 112 bits is not FIPS approved");
        ctx->shortKey = 1;
        rc = 0;
    }

    return rc;
}
#endif

/**
 * Derive a key using HKDF.
 *
 * @param [in, out] ctx     HKDF context object.
 * @param [out]     key     Buffer to hold derived key.
 * @param [in]      keyLen  Size of buffer in bytes.
 * @param [in]      params  Array of parameters to set before deriving.
 * @return  1 on success.
 * @return  0 on failure.
*/
static int wp_kdf_hkdf_derive(wp_HkdfCtx* ctx, unsigned char* key,
    size_t keyLen, const OSSL_PARAM params[])
{
    int ok = 1;

    WOLFPROV_ENTER(WP_LOG_COMP_HKDF, "wp_kdf_hkdf_derive");

#ifdef WP_HKDF_FIPS_INDICATOR
    ctx->approved = 0;
    ctx->shortKey = 0;
#endif
    if ((!WP_FITS_WORD32(keyLen)) || (!WP_FITS_WORD32(ctx->keySz)) ||
            (!WP_FITS_WORD32(ctx->saltSz)) || (!WP_FITS_WORD32(ctx->infoSz))) {
        return 0;
    }
    WOLFPROV_MSG_DEBUG(WP_LOG_COMP_HKDF, "HKDF derive: keyLen=%zu, mode=%d", keyLen, ctx->mode);
    WOLFPROV_MSG_DEBUG(WP_LOG_COMP_HKDF, "HKDF derive: keySz=%zu, saltSz=%zu, infoSz=%zu", 
                       ctx->keySz, ctx->saltSz, ctx->infoSz);

    if (!wolfssl_prov_is_running()) {
        ok = 0;
    }
    if (ok && (!wp_kdf_hkdf_set_ctx_params(ctx, params))) {
        ok = 0;
    }
    if (ok && (ctx->key == NULL)) {
        ok = 0;
    }
    if (ok && (keyLen == 0)) {
        ok = 0;
    }

    if (ok) {
        int rc;

        switch (ctx->mode) {
        case EVP_KDF_HKDF_MODE_EXTRACT_ONLY:
            if (keyLen != ctx->mdLen) {
                ok = 0;
            }
            if (ok) {
                PRIVATE_KEY_UNLOCK();
                rc = wc_HKDF_Extract(ctx->mdType, ctx->salt,
                    (word32)ctx->saltSz, ctx->key, (word32)ctx->keySz, key);
                PRIVATE_KEY_LOCK();
                if (rc != 0) {
                    WOLFPROV_MSG_DEBUG_RETCODE(WP_LOG_LEVEL_DEBUG, "wc_HKDF_Extract", rc);
                    ok = 0;
                }
            }
            break;

        case EVP_KDF_HKDF_MODE_EXPAND_ONLY:
            PRIVATE_KEY_UNLOCK();
            rc = wc_HKDF_Expand(ctx->mdType, ctx->key, (word32)ctx->keySz,
                ctx->info, (word32)ctx->infoSz, key, (word32)keyLen);
            PRIVATE_KEY_LOCK();
        #ifdef WP_HKDF_FIPS_INDICATOR
            rc = wp_hkdf_expand_rc(ctx, rc, ctx->keySz);
        #endif
            if (rc != 0) {
                WOLFPROV_MSG_DEBUG_RETCODE(WP_LOG_LEVEL_DEBUG, "wc_HKDF_Expand", rc);
                ok = 0;
            }
            break;

        case EVP_KDF_HKDF_MODE_EXTRACT_AND_EXPAND:
        default:
            PRIVATE_KEY_UNLOCK();
            rc = wc_HKDF(ctx->mdType, ctx->key, (word32)ctx->keySz, ctx->salt,
                (word32)ctx->saltSz, ctx->info, (word32)ctx->infoSz, key,
                (word32)keyLen);
            PRIVATE_KEY_LOCK();
            if (rc != 0) {
                WOLFPROV_MSG_DEBUG_RETCODE(WP_LOG_LEVEL_DEBUG, "wc_HKDF", rc);
                ok = 0;
            }
            break;
        }
    }
#ifdef WP_HKDF_FIPS_INDICATOR
    ctx->approved = ok && !ctx->shortKey;
#endif

    WOLFPROV_LEAVE(WP_LOG_COMP_HKDF, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

/**
 * Find and set the HKDF mode into the context.
 *
 * @param [in]      params  Array of parameters.
 * @param [in, out] ctx     HKDF context object.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_hkdf_base_get_mode(const OSSL_PARAM params[], int* mode)
{
    int ok = 1;
    const OSSL_PARAM* p;

    WOLFPROV_ENTER(WP_LOG_COMP_HKDF, "wp_hkdf_base_get_mode");

    p = OSSL_PARAM_locate_const(params, OSSL_KDF_PARAM_MODE);
    if (p != NULL) {
        int n;

        if (p->data_type == OSSL_PARAM_UTF8_STRING) {
            if (XSTRCASECMP(p->data, "EXTRACT_AND_EXPAND") == 0) {
                *mode = EVP_KDF_HKDF_MODE_EXTRACT_AND_EXPAND;
            }
            else if (XSTRCASECMP(p->data, "EXTRACT_ONLY") == 0) {
                *mode = EVP_KDF_HKDF_MODE_EXTRACT_ONLY;
            }
            else if (XSTRCASECMP(p->data, "EXPAND_ONLY") == 0) {
                *mode = EVP_KDF_HKDF_MODE_EXPAND_ONLY;
            }
            else {
                ok = 0;
            }
        }
        else if (OSSL_PARAM_get_int(p, &n)) {
            *mode = n;
            if ((n != EVP_KDF_HKDF_MODE_EXTRACT_AND_EXPAND) &&
                (n != EVP_KDF_HKDF_MODE_EXTRACT_ONLY) &&
                (n != EVP_KDF_HKDF_MODE_EXPAND_ONLY)) {
                ok = 0;
            }
        }
        else {
            ok = 0;
        }
    }

    WOLFPROV_LEAVE(WP_LOG_COMP_HKDF, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

/**
 * Set the base HKDF context parameters.
 *
 * @param [in, out] ctx     HKDF context object.
 * @param [in]      params  Array of parameters.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_hkdf_base_set_ctx_params(wp_HkdfCtx* ctx,
    const OSSL_PARAM params[])
{
    int ok = 1;
    OSSL_PARAM *p;

    WOLFPROV_ENTER(WP_LOG_COMP_HKDF, "wp_hkdf_base_set_ctx_params");

    if (params != NULL) {
        if (!wp_params_get_digest(params, NULL, ctx->provCtx->libCtx,
                &ctx->mdType, &ctx->mdLen)) {
            ok = 0;
        }
        if (ok && (!wp_hkdf_base_get_mode(params, &ctx->mode))) {
            ok = 0;
        }
        if (ok) {
            p = OSSL_PARAM_locate((OSSL_PARAM *)params, OSSL_KDF_PARAM_KEY);
            if ((p != NULL) && (p->data != NULL)) {
                OPENSSL_clear_free(ctx->key, ctx->keySz);
                ctx->key = NULL;
                if (!OSSL_PARAM_get_octet_string(
                        p, (void**)&ctx->key, 0, &ctx->keySz)) {
                    ok = 0;
                }
            }
        }
        if (ok) {
            p = OSSL_PARAM_locate((OSSL_PARAM *)params, OSSL_KDF_PARAM_SALT);
#ifdef WP_HKDF_NULL_SALT_ALLOWED
            if ((p != NULL) && (p->data != NULL)) {
#else
            if (p != NULL) {
#endif
                OPENSSL_clear_free(ctx->salt, ctx->saltSz);
                ctx->salt = NULL;
                if (!OSSL_PARAM_get_octet_string(
                        p, (void**)&ctx->salt, 0, &ctx->saltSz)) {
                    ok = 0;
                }
            }
        }
    }

    WOLFPROV_LEAVE(WP_LOG_COMP_HKDF, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

/**
 * Retrieve parameter values from the HKDF context object.
 *
 * @param [in]      ctx     HKDF context object.
 * @param [in, out] params  Array of parameters.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_kdf_hkdf_get_ctx_params(wp_HkdfCtx* ctx, OSSL_PARAM params[])
{
    int ok = 1;
    OSSL_PARAM* p;

    WOLFPROV_ENTER(WP_LOG_COMP_HKDF, "wp_kdf_hkdf_get_ctx_params");

    p = OSSL_PARAM_locate(params, OSSL_KDF_PARAM_SIZE);
    if (p != NULL) {
        size_t sz;

        if (ctx->mode == EVP_KDF_HKDF_MODE_EXTRACT_ONLY) {
            sz = ctx->mdLen;
        }
        else {
            sz = MAX_SIZE_T;
        }
        if (ok && !OSSL_PARAM_set_size_t(p, sz)) {
            ok = 0;
        }
    }
#ifdef WP_HKDF_FIPS_INDICATOR
    if (ok) {
        p = OSSL_PARAM_locate(params, WP_HKDF_PARAM_FIPS_IND);
        if ((p != NULL) && !OSSL_PARAM_set_int(p, ctx->approved)) {
            ok = 0;
        }
    }
#endif

    WOLFPROV_LEAVE(WP_LOG_COMP_HKDF, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

/**
 * Find and set the combined info parameters into the context.
 *
 * @param [in, out] ctx     HKDF context object.
 * @param [in]      params  Array of parameters.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_hkdf_base_set_info(wp_HkdfCtx* ctx, const OSSL_PARAM params[])
{
    int ok = 1;
    const OSSL_PARAM* p;
    unsigned char* q = ctx->info;

    WOLFPROV_ENTER(WP_LOG_COMP_HKDF, "wp_hkdf_base_set_info");

    ctx->infoSz = 0;
    /* Combine all the data in the info parameters. */
    while (ok && ((p = OSSL_PARAM_locate_const(params,
            OSSL_KDF_PARAM_INFO)) != NULL)) {
        size_t sz = 0;

        if ((p->data_size != 0) && (p->data != NULL) &&
            (!OSSL_PARAM_get_octet_string(p, (void**)&q,
                WP_MAX_INFO_SIZE - ctx->infoSz, &sz))) {
            ok = 0;
        }
        if (ok) {
            ctx->infoSz += sz;
            q += sz;
        }
        params = p + 1;
    }

    WOLFPROV_LEAVE(WP_LOG_COMP_HKDF, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

/**
 * Set parameters into HKDF context object.
 *
 * @param [in, out] ctx     HKDF context object.
 * @param [in]      params  Array of parameters with values.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_kdf_hkdf_set_ctx_params(wp_HkdfCtx* ctx,
    const OSSL_PARAM params[])
{
    int ok = 1;

    WOLFPROV_ENTER(WP_LOG_COMP_HKDF, "wp_kdf_hkdf_set_ctx_params");

    if (params != NULL) {
        if (!wp_hkdf_base_set_ctx_params(ctx, params)) {
            ok = 0;
        }
        if (ok && (!wp_hkdf_base_set_info(ctx, params))) {
            ok = 0;
        }
    }
    WOLFPROV_LEAVE(WP_LOG_COMP_HKDF, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

/**
 * Returns the parameters to set against an HKDF context for HKDF ops.
 *
 * @param [in] ctx      HKDF context object. Unused.
 * @param [in] provCtx  wolfProvider context. Unused.
 * @return  Array of parameters.
 */
static const OSSL_PARAM* wp_kdf_hkdf_settable_ctx_params(wp_HkdfCtx* ctx,
    WOLFPROV_CTX* provCtx)
{
    /** Parameters to set against an HKDF context for HKDF ops. */
    static const OSSL_PARAM wp_hkdf_supported_settable_ctx_params[] = {
        WP_HKDF_BASE_SETTABLES,
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_INFO, NULL, 0),
        OSSL_PARAM_END
    };
    (void)ctx;
    (void)provCtx;
    return wp_hkdf_supported_settable_ctx_params;
}

/**
 * Return parameters that can be retrieved from the HKDF context.
 *
 * @param [in] ctx      HKDF context object. Unused.
 * @param [in] provCtx  wolfProvider context. Unused.
 * @return  Array of parameters.
 */
static const OSSL_PARAM* wp_kdf_hkdf_gettable_ctx_params(wp_HkdfCtx* ctx,
    WOLFPROV_CTX* provCtx)
{
    /**
     * Parameters that can be retrieved from the HKDF context.
     */
    static const OSSL_PARAM wp_kdf_hkdf_supported_gettable_ctx_params[] = {
        OSSL_PARAM_size_t(OSSL_KDF_PARAM_SIZE, NULL),
    #ifdef WP_HKDF_FIPS_INDICATOR
        OSSL_PARAM_int(WP_HKDF_PARAM_FIPS_IND, NULL),
    #endif
        OSSL_PARAM_END
    };
    (void)ctx;
    (void)provCtx;
    return wp_kdf_hkdf_supported_gettable_ctx_params;
}


/** Dispatch table for HKDF functions implemented using wolfSSL. */
const OSSL_DISPATCH wp_kdf_hkdf_functions[] = {
    { OSSL_FUNC_KDF_NEWCTX,              (DFUNC)wp_kdf_hkdf_new               },
    { OSSL_FUNC_KDF_DUPCTX,              (DFUNC)wp_kdf_hkdf_dup               },
    { OSSL_FUNC_KDF_FREECTX,             (DFUNC)wp_kdf_hkdf_free              },
    { OSSL_FUNC_KDF_RESET,               (DFUNC)wp_kdf_hkdf_reset             },
    { OSSL_FUNC_KDF_DERIVE,              (DFUNC)wp_kdf_hkdf_derive            },
    { OSSL_FUNC_KDF_SETTABLE_CTX_PARAMS,
                                       (DFUNC)wp_kdf_hkdf_settable_ctx_params },
    { OSSL_FUNC_KDF_SET_CTX_PARAMS,      (DFUNC)wp_kdf_hkdf_set_ctx_params    },
    { OSSL_FUNC_KDF_GETTABLE_CTX_PARAMS,
                                       (DFUNC)wp_kdf_hkdf_gettable_ctx_params },
    { OSSL_FUNC_KDF_GET_CTX_PARAMS,      (DFUNC)wp_kdf_hkdf_get_ctx_params    },
    { 0, NULL }
};


/*
 * TLS 1.3 KDF
 */

/* Protyped for derivation function. */
static int wp_kdf_tls1_3_set_ctx_params(wp_HkdfCtx* ctx,
    const OSSL_PARAM params[]);

/**
 * TLS 1.3 HKDF expansion.
 *
 * This function is called by wp_tls13_hkdf_extract().
 *
 * Label and prefix from the context are used in calculation.
 * info field updated with data to expand.
 *
 * @param [in, out] ctx       HKDF context object.
 * @param [in]      inKey     Input key.
 * @param [in]      inKeyLen  Length of input key in bytes.
 * @param [in]      data      Data to be expanded.
 * @param [in]      inKeyLen  Length of data in bytes.
 * @param [out]     key       Buffer to hold output key
 * @param [in]      keyLen    Size of buffer in bytes.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_tls13_hkdf_expand(wp_HkdfCtx* ctx, unsigned char* inKey,
    size_t inKeyLen, unsigned char* data, size_t dataLen, unsigned char* key,
    size_t keyLen)
{
    int ok = 1;
    int rc;

    WOLFPROV_ENTER(WP_LOG_COMP_HKDF, "wp_tls13_hkdf_expand");

    if ((!WP_FITS_WORD32(keyLen)) || (!WP_FITS_WORD32(inKeyLen)) ||
            (!WP_FITS_WORD32(dataLen)) || (!WP_FITS_WORD32(ctx->prefixLen)) ||
            (!WP_FITS_WORD32(ctx->labelLen))) {
        return 0;
    }
    WOLFPROV_MSG_DEBUG(WP_LOG_COMP_HKDF,
        "TLS1.3 HKDF expand: inKeyLen=%zu, dataLen=%zu, keyLen=%zu",
        inKeyLen, dataLen, keyLen);
    WOLFPROV_MSG_DEBUG(WP_LOG_COMP_HKDF,
        "TLS1.3 HKDF expand: prefixLen=%zu, labelLen=%zu",
        ctx->prefixLen, ctx->labelLen);

    PRIVATE_KEY_UNLOCK();
    rc = wc_Tls13_HKDF_Expand_Label(key, (word32)keyLen,
        inKey, (word32)inKeyLen,
        ctx->prefix, (word32)ctx->prefixLen,
        ctx->label, (word32)ctx->labelLen,
        data, (word32)dataLen,
        ctx->mdType);
    PRIVATE_KEY_LOCK();
#ifdef WP_HKDF_FIPS_INDICATOR
    rc = wp_hkdf_expand_rc(ctx, rc, inKeyLen);
#endif
    if (rc != 0) {
        WOLFPROV_MSG_DEBUG_RETCODE(WP_LOG_LEVEL_DEBUG,
            "wc_Tls13_HKDF_Expand_Label", rc);
        ok = 0;
    }

    WOLFPROV_LEAVE(WP_LOG_COMP_HKDF, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

/**
 * TLS 1.3 HKDF extract operation.
 *
 * @param [in, out] ctx     HKDF context object.
 * @param [out]     key     Buffer to hold output key
 * @param [in]      keyLen  Size of buffer in bytes.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_tls13_hkdf_extract(wp_HkdfCtx* ctx, unsigned char* key,
    size_t keyLen)
{
    int ok = 1;
    int rc;

    unsigned char secret[WC_MAX_DIGEST_SIZE];
    unsigned char zeros[WC_MAX_DIGEST_SIZE];
    unsigned char* inKey;
    size_t inKeyLen;
    unsigned char* salt;
    size_t saltLen;

    WOLFPROV_ENTER(WP_LOG_COMP_HKDF, "wp_tls13_hkdf_extract");
    WOLFPROV_MSG_DEBUG(WP_LOG_COMP_HKDF, "TLS1.3 HKDF extract: keyLen=%zu", keyLen);
    WOLFPROV_MSG_DEBUG(WP_LOG_COMP_HKDF, "TLS1.3 HKDF extract: keySz=%zu, saltSz=%zu", 
                       ctx->keySz, ctx->saltSz);

    if (ctx->key == NULL) {
        inKey = zeros;
        inKeyLen = ctx->mdLen;
        XMEMSET(zeros, 0, inKeyLen);
    }
    else {
        inKey = ctx->key;
        inKeyLen = ctx->keySz;
    }
    if (ctx->salt == NULL) {
        salt = zeros;
        saltLen = 0;
    }
    else {
        salt = secret;
        saltLen = ctx->mdLen;
        /* Calculate the digest of an empty string. */
        rc = wc_Hash(ctx->mdType, zeros, 0, secret, (word32)ctx->mdLen);
        if (rc != 0) {
            WOLFPROV_MSG_DEBUG_RETCODE(WP_LOG_LEVEL_DEBUG, "wc_Hash", rc);
            ok = 0;
        }
        else if (!wp_tls13_hkdf_expand(ctx, ctx->salt, ctx->saltSz, secret,
                ctx->mdLen, salt, saltLen)) {
            ok = 0;
        }
    }

    if (ok) {
        (void)keyLen;
        PRIVATE_KEY_UNLOCK();
        if (saltLen == 0) {
            rc = wc_Tls13_HKDF_Extract(key, NULL, 0, inKey,
                (word32)inKeyLen, ctx->mdType);
        }
        else {
            rc = wc_Tls13_HKDF_Extract(key, salt, (word32)saltLen, inKey,
                (word32)inKeyLen, ctx->mdType);
        }
        PRIVATE_KEY_LOCK();
        if (rc != 0) {
            WOLFPROV_MSG_DEBUG_RETCODE(WP_LOG_LEVEL_DEBUG,
                "wc_Tls13_HKDF_Extract", rc);
            ok = 0;
        }
    }

    /* secret may hold a Derive-Secret intermediate used as the salt. */
    OPENSSL_cleanse(secret, sizeof(secret));

    WOLFPROV_LEAVE(WP_LOG_COMP_HKDF, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

/**
 * Derive a key using TLS 1.3 HKDF.
 *
 * @param [in, out] ctx     HKDF context object.
 * @param [out]     key     Buffer to hold derived key.
 * @param [in]      keyLen  Size of buffer in bytes.
 * @param [in]      params  Array of parameters to set before deriving.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_kdf_tls1_3_derive(wp_HkdfCtx* ctx, unsigned char* key,
    size_t keyLen, const OSSL_PARAM params[])
{
    int ok = 1;

    WOLFPROV_ENTER(WP_LOG_COMP_HKDF, "wp_kdf_tls1_3_derive");
    WOLFPROV_MSG_DEBUG(WP_LOG_COMP_HKDF, "TLS1.3 KDF derive: keyLen=%zu, mode=%d",
        keyLen, ctx->mode);

#ifdef WP_HKDF_FIPS_INDICATOR
    ctx->shortKey = 0;
#endif
    if (!wolfssl_prov_is_running()) {
        ok = 0;
    }
    if (ok && !wp_kdf_tls1_3_set_ctx_params(ctx, params)) {
        ok = 0;
    }

    if (ok) {
        if (ctx->mode == EVP_KDF_HKDF_MODE_EXTRACT_ONLY) {
            if (!wp_tls13_hkdf_extract(ctx, key, keyLen)) {
                ok = 0;
            }
        }
        else if (ctx->mode == EVP_KDF_HKDF_MODE_EXPAND_ONLY) {
            if (!wp_tls13_hkdf_expand(ctx, ctx->key, ctx->keySz, ctx->data,
                    ctx->dataLen, key, keyLen)) {
                ok = 0;
            }
        }
        else {
            ok = 0;
        }
    }
#ifdef WP_HKDF_FIPS_INDICATOR
    ctx->approved = ok && !ctx->shortKey;
#endif

    WOLFPROV_LEAVE(WP_LOG_COMP_HKDF, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

/**
 * Set parameters into HKDF context object for TLS 1.3 HKDF.
 *
 * @param [in, out] ctx     HKDF context object.
 * @param [in]      params  Array of parameters with values.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_kdf_tls1_3_set_ctx_params(wp_HkdfCtx* ctx,
    const OSSL_PARAM params[])
{
    int ok = 1;

    WOLFPROV_ENTER(WP_LOG_COMP_HKDF, "wp_kdf_tls1_3_set_ctx_params");
    WOLFPROV_MSG_DEBUG(WP_LOG_COMP_HKDF, "TLS1.3 KDF set params: mode=%d", ctx->mode);

    if (params != NULL) {
        if (!wp_hkdf_base_set_ctx_params(ctx, params)) {
            ok = 0;
        }
        if (ok && (ctx->mode == EVP_KDF_HKDF_MODE_EXTRACT_AND_EXPAND)) {
            ok = 0;
        }
        if (ok && (!wp_params_get_octet_string(params, OSSL_KDF_PARAM_PREFIX,
                &ctx->prefix, &ctx->prefixLen, 0))) {
            ok = 0;
        }
        if (ok && (!wp_params_get_octet_string(params, OSSL_KDF_PARAM_LABEL,
                &ctx->label, &ctx->labelLen, 0))) {
            ok = 0;
        }
        if (ok && (!wp_params_get_octet_string(params, OSSL_KDF_PARAM_DATA,
                &ctx->data, &ctx->dataLen, 0))) {
            ok = 0;
        }
    }

    WOLFPROV_LEAVE(WP_LOG_COMP_HKDF, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

/**
 * Returns the parameters to set against an HKDF context for TLS 1.3 HKDF ops.
 *
 * @param [in] ctx      HKDF context object. Unused.
 * @param [in] provCtx  wolfProvider context. Unused.
 * @return  Array of parameters.
 */
static const OSSL_PARAM* wp_kdf_tls1_3_settable_ctx_params(wp_HkdfCtx* ctx,
    WOLFPROV_CTX* provCtx)
{
    /** Parameters to set against an HKDF context for TLS 1.3 HKDF ops. */
    static const OSSL_PARAM wp_kdf_tls1_3_supported_settable_ctx_params[] = {
        WP_HKDF_BASE_SETTABLES,
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_PREFIX, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_LABEL, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_DATA, NULL, 0),
        OSSL_PARAM_END
    };
    (void)ctx;
    (void)provCtx;
    return wp_kdf_tls1_3_supported_settable_ctx_params;
}

/** Dispatch table for TLS 1.3 HKDF functions implemented using wolfSSL. */
const OSSL_DISPATCH wp_kdf_tls1_3_kdf_functions[] = {
    { OSSL_FUNC_KDF_NEWCTX,          (DFUNC)wp_kdf_hkdf_new                   },
    { OSSL_FUNC_KDF_DUPCTX,          (DFUNC)wp_kdf_hkdf_dup                   },
    { OSSL_FUNC_KDF_FREECTX,         (DFUNC)wp_kdf_hkdf_free                  },
    { OSSL_FUNC_KDF_RESET,           (DFUNC)wp_kdf_hkdf_reset                 },
    { OSSL_FUNC_KDF_DERIVE,          (DFUNC)wp_kdf_tls1_3_derive              },
    { OSSL_FUNC_KDF_SETTABLE_CTX_PARAMS,
                                     (DFUNC)wp_kdf_tls1_3_settable_ctx_params },
    { OSSL_FUNC_KDF_SET_CTX_PARAMS , (DFUNC)wp_kdf_tls1_3_set_ctx_params      },
    { OSSL_FUNC_KDF_GETTABLE_CTX_PARAMS,
                                     (DFUNC)wp_kdf_hkdf_gettable_ctx_params   },
    { OSSL_FUNC_KDF_GET_CTX_PARAMS , (DFUNC)wp_kdf_hkdf_get_ctx_params        },
    { 0, NULL }
};


