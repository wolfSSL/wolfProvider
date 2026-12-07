/* wp_ecc_kmgmt.c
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


#include <openssl/err.h>
#include <openssl/proverr.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_object.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>

#include <wolfprovider/settings.h>
#include <wolfprovider/alg_funcs.h>
#include <wolfprovider/wp_fips.h>

#ifdef WP_HAVE_ECC

#ifdef HAVE_FIPS
#include <wolfssl/wolfcrypt/fips_test.h>

static const int wp_ecc_decode_nids[] = {
    NID_X9_62_id_ecPublicKey
};
#define WP_ECC_DECODE_NIDS_CNT  \
    (sizeof(wp_ecc_decode_nids) / sizeof(*wp_ecc_decode_nids))
#endif /* HAVE_FIPS */

/* Note: Explicit parameters are not supported. A predefined curve MUST be used.
 */

/** Name of default digest to use. */
#define WP_ECC_DEFAULT_MD          "SHA256"

/** Supported selections (key parts) in this key manager for ECC. */
#define WP_ECC_POSSIBLE_SELECTIONS                                             \
    (OSSL_KEYMGMT_SELECT_KEYPAIR | OSSL_KEYMGMT_SELECT_ALL_PARAMETERS)

/** Maximum size of the group name string. */
#define WP_MAX_EC_GROUP_NAME_SZ    20


/**
 * ECC key.
 */
struct wp_Ecc {
    /** wolfSSL ECC key object.  */
    ecc_key key;
    /** wolfSSL random number generator for key generation and signing. */
    WC_RNG rng;

#ifndef WP_SINGLE_THREADED
    /** Mutex for reference count updating. */
    wolfSSL_Mutex mutex;
#endif
    /** Count of references to this object. */
    int refCnt;

    /** Provider context - useful when duplicating. */
    WOLFPROV_CTX* provCtx;

    /** wolfSSL curve identifier. */
    int curveId;
    /** Number of bits in curve. */
    int bits;
    /** Boolean for indicating use of cofactor in ECC. */
    int cofactor;
    /** Include public key in ASN.1 encoding of private key. */
    int includePublic;
    /** Public key available. */
    unsigned int hasPub:1;
    /** Private key available. */
    unsigned int hasPriv:1;
};

/**
 * ECC key generation context.
 */
typedef struct wp_EccGenCtx {
    /** Provider context - used when creating an ECC key. */
    WOLFPROV_CTX* provCtx;
    /** The parts of a ECC key to generate. */
    int selection;

    /** Boolean for indicating use of cofactor in ECC. */
    int cofactor;
    /** Name of curve to use. */
    char curveName[WP_MAX_EC_GROUP_NAME_SZ];
} wp_EccGenCtx;

/**
 * ECC mapping of curve name to wolfSSL data.
 */
typedef struct wp_EccGroupMap {
    /** OpenSSL name as a string for curve.  */
    const char* name;
    /** wolfSSL curve identifier. */
    int curveId;
    /** Number of bits in curve. */
    int bits;
} wp_EccGroupMap;


/* Prototype for generation initialization. */
static int wp_ecc_gen_set_params(wp_EccGenCtx* ctx, const OSSL_PARAM params[]);


/** Mapping of OpenSSL curve name to wolfSSL elliptic curve information. */
static const wp_EccGroupMap wp_ecc_group_map[] = {
    { SN_X9_62_prime192v1, ECC_SECP192R1, 192 },
    { "P-192"            , ECC_SECP192R1, 192 },
    { SN_secp224r1       , ECC_SECP224R1, 224 },
    { "P-224"            , ECC_SECP224R1, 224 },
    { SN_X9_62_prime256v1, ECC_SECP256R1, 256 },
    { "P-256"            , ECC_SECP256R1, 256 },
    { SN_secp384r1       , ECC_SECP384R1, 384 },
    { "P-384"            , ECC_SECP384R1, 384 },
    { SN_secp521r1       , ECC_SECP521R1, 521 },
    { "P-521"            , ECC_SECP521R1, 521 },
};

/** Number of entries in elliptic curve mapping. */
#define WP_ECC_GROUP_MAP_SZ  \
    (sizeof(wp_ecc_group_map) / sizeof(*wp_ecc_group_map))

/**
 * Set the parameters into the ECC key object based on group name.
 *
 * @param [in, out] ecc   ECC key object.
 * @param [in]      name  OpenSSL string name for elliptic curve.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_ecc_map_group_name(wp_Ecc* ecc, const char* name)
{
    int ok = 1;
    size_t i;

    WOLFPROV_ENTER(WP_LOG_COMP_ECC, "wp_ecc_map_group_name");

    for (i = 0; i < WP_ECC_GROUP_MAP_SZ; i++) {
        if (XSTRCASECMP(wp_ecc_group_map[i].name, name) == 0) {
            ecc->curveId = wp_ecc_group_map[i].curveId;
            ecc->bits    = wp_ecc_group_map[i].bits;
            break;
        }
    }
    /* Index at size means it didn't find any match. */
    if (i == WP_ECC_GROUP_MAP_SZ) {
        ok = 0;
    }

    WOLFPROV_LEAVE(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

/**
 * Get the OpenSSL string for the elliptic curve set in the ECC key object.
 *
 * @param [in] ecc  ECC key object.
 * @return  NULL on failure.
 * @return  OpenSSL elliptic curve name string.
 */
static const char* wp_ecc_get_group_name(wp_Ecc* ecc)
{
    const char* name = NULL;
    size_t i;

    for (i = 0; i < WP_ECC_GROUP_MAP_SZ; i++) {
        if (ecc->curveId == wp_ecc_group_map[i].curveId) {
            name = wp_ecc_group_map[i].name;
            break;
        }
    }

    return name;
}

/**
 * Set the number of bits into ECC key object based on curve id.
 *
 * wolfSSL only has number of bytes.
 *
 * @param [in, out] ecc  ECC key object.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_ecc_set_bits(wp_Ecc* ecc)
{
    int ok = 0;
    size_t i;

    WOLFPROV_ENTER(WP_LOG_COMP_ECC, "wp_ecc_set_bits");

    for (i = 0; i < WP_ECC_GROUP_MAP_SZ; i++) {
        if (ecc->curveId == wp_ecc_group_map[i].curveId) {
            ecc->bits = wp_ecc_group_map[i].bits;
            ok = 1;
            break;
        }
    }

    WOLFPROV_LEAVE(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

/**
 * Check whether the curve is valid for private key operations.
 *
 * For FIPS, public key operations available for P-192 but not private.
 *
 * @param [in] curveId  ECC key object.
 * @return  1 on success.
 * @return  0 on failure.
 */
int wp_ecc_check_usage(wp_Ecc* ecc)
{
    int ret = 1;

    if ((wolfProvider_GetFipsChecks() & WP_FIPS_CHECK_P192) &&
            (ecc->curveId == ECC_SECP192R1)) {
        ret = 0;
    }

    return ret;
}

/**
 * Check a point is usable with a curve.
 *
 * Rejects the point at infinity and, where wolfSSL provides the check, any
 * point that is not on the curve. A point off the curve lies on a group whose
 * order may be small enough to recover the other party's private key from a
 * key exchange.
 *
 * @param [in] point    Public key point.
 * @param [in] curveId  wolfSSL identifier of curve point must be on.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_ecc_check_point(ecc_point* point, int curveId)
{
    int ok = 1;
    int idx = ECC_CURVE_INVALID;
#ifdef USE_ECC_B_PARAM
    int rc;
#endif

    WOLFPROV_ENTER(WP_LOG_COMP_ECC, "wp_ecc_check_point");

    idx = wc_ecc_get_curve_idx(curveId);
    if (idx == ECC_CURVE_INVALID) {
        ok = 0;
    }
    if (ok && wc_ecc_point_is_at_infinity(point)) {
        ok = 0;
    }
#ifdef USE_ECC_B_PARAM
    /* wolfSSL only builds the on-curve check when the curve b parameter is
     * available. */
    if (ok) {
        rc = wc_ecc_point_is_on_curve(point, idx);
        if (rc != 0) {
            WOLFPROV_MSG_DEBUG_RETCODE(WP_LOG_LEVEL_DEBUG,
                "wc_ecc_point_is_on_curve", rc);
            ok = 0;
        }
    }
#endif

    WOLFPROV_LEAVE(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

/**
 * Check the public key point is usable with the key's curve.
 *
 * @param [in] ecc  ECC key object.
 * @return  1 on success.
 * @return  0 on failure.
 */
int wp_ecc_check_pub_point(wp_Ecc* ecc)
{
    return (ecc != NULL) && wp_ecc_check_point(&ecc->key.pubkey, ecc->curveId);
}

/**
 * Check the public key is valid for use with the key's curve.
 *
 * As well as the point being on the curve, the point must have the order of
 * the curve. Any private key held alongside is ignored.
 *
 * @param [in] ecc  ECC key object.
 * @return  1 on success.
 * @return  0 on failure.
 */
int wp_ecc_check_pub_key(wp_Ecc* ecc)
{
    int ok = 1;
    int origType;
    int rc;

    WOLFPROV_ENTER(WP_LOG_COMP_ECC, "wp_ecc_check_pub_key");

    if ((ecc == NULL) || (!ecc->hasPub)) {
        ok = 0;
    }
    /* Fail closed if the key mutex can't be held for the check. */
    if (ok && (wp_lock(wp_ecc_get_mutex(ecc)) != 1)) {
        ok = 0;
    }
    if (ok) {
        /* A private key may be present that does not match the public key,
         * which is OK. Override the internal type to force a public key only
         * check. */
        origType = ecc->key.type;
        ecc->key.type = ECC_PUBLICKEY;
        rc = wc_ecc_check_key(&ecc->key);
        ecc->key.type = origType;
        wp_unlock(wp_ecc_get_mutex(ecc));
        if (rc != 0) {
            WOLFPROV_MSG_DEBUG_RETCODE(WP_LOG_LEVEL_DEBUG, "wc_ecc_check_key",
                rc);
            ok = 0;
        }
    }

    WOLFPROV_LEAVE(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

/*
 * ECC key
 */

/**
 * Increment reference count for key.
 *
 * Used in key generation, signing/verify and key exchange.
 *
 * @param [in, out] ecc  ECC key object.
 * @return  1 on success.
 * @return  0 when multi-threaded and locking fails.
 */
int wp_ecc_up_ref(wp_Ecc* ecc)
{
#ifndef WP_SINGLE_THREADED
    int ok = 1;
    int rc;

    WOLFPROV_ENTER(WP_LOG_COMP_ECC, "wp_ecc_up_ref");

    rc = wc_LockMutex(&ecc->mutex);
    if (rc < 0) {
        ok = 0;
    }
    if (ok) {
        ecc->refCnt++;
        wc_UnLockMutex(&ecc->mutex);
    }

    WOLFPROV_LEAVE(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
#else
    ecc->refCnt++;
    WOLFPROV_LEAVE(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), 1);
    return 1;
#endif
}

/**
 * Get the wolfSSL ECC object from the ECC key object.
 *
 * @param [in] ecc  ECC key object.
 * @return  Pointer to wolfSSL ECC key object.
 */
ecc_key* wp_ecc_get_key(wp_Ecc* ecc)
{
    return &ecc->key;
}

/**
 * Get the wolfSSL RNG object from the ECC key object.
 *
 * @param [in] ecc  ECC key object.
 * @return  Pointer to wolfSSL RNG object.
 */
WC_RNG* wp_ecc_get_rng(wp_Ecc* ecc)
{
    return &ecc->rng;
}

/**
 * Get the maximum size of a secret in bytes.
 *
 * @param [in] ecc  ECC key object.
 * @return  Maximum number of bytes in a secret.
 */
int wp_ecc_get_size(wp_Ecc* ecc)
{
    return (ecc->bits + 7) / 8;
}

/**
 * Get the mutex object from the ECC key object.
 *
 * @param [in] ecc  ECC key object.
 * @return  Pointer to wolfSSL mutex object.
 */
wolfSSL_Mutex* wp_ecc_get_mutex(wp_Ecc* ecc)
{
    return &ecc->mutex;
}

/**
 * Create a new ECC key object.
 *
 * @param [in] provCtx  Provider context.
 * @return  New ECC key object on success.
 * @return  NULL on failure.
 */
static wp_Ecc* wp_ecc_new(WOLFPROV_CTX *provCtx)
{
    wp_Ecc* ecc = NULL;

    if (wolfssl_prov_is_running()) {
#ifdef WP_HAVE_ECDSA
        /* Run the FIPS ECDSA self test once, under its lock, before
         * wc_ecc_init_ex can start it lazily in several threads at once. */
        WP_CHECK_FIPS_ALGO_PTR(WP_CAST_ALGO_ECDSA);
#endif

        ecc = (wp_Ecc*)OPENSSL_zalloc(sizeof(*ecc));
    }
    if (ecc != NULL) {
        int ok = 1;
        int rc;

        rc = wc_ecc_init_ex(&ecc->key, NULL, INVALID_DEVID);
        if (rc != 0) {
            WOLFPROV_MSG_DEBUG_RETCODE(WP_LOG_LEVEL_DEBUG, "wc_ecc_init_ex", rc);
            ok = 0;
        }

        if (ok) {
            /* RNG's tied to lifecycle of key in wolfSSL. */
            rc = wc_InitRng(&ecc->rng);
            if (rc != 0) {
                WOLFPROV_MSG_DEBUG_RETCODE(WP_LOG_LEVEL_DEBUG, "wc_InitRng", rc);
                wc_ecc_free(&ecc->key);
                ok = 0;
            }
        }

    #ifndef WP_SINGLE_THREADED
        if (ok) {
            rc = wc_InitMutex(&ecc->mutex);
            if (rc != 0) {
                WOLFPROV_MSG_DEBUG_RETCODE(WP_LOG_LEVEL_DEBUG, "wc_InitMutex", rc);
                wc_FreeRng(&ecc->rng);
                wc_ecc_free(&ecc->key);
                ok = 0;
            }
        }
    #endif

        if (ok) {
    #if !defined(HAVE_FIPS) || \
        (defined(HAVE_FIPS_VERSION) && HAVE_FIPS_VERSION > 2)
        #ifdef ECC_TIMING_RESISTANT
            (void)wc_ecc_set_rng(&ecc->key, &ecc->rng);
        #endif
    #endif
            ecc->provCtx = provCtx;
            ecc->refCnt = 1;
            ecc->includePublic = 1;
        }

        if (!ok) {
            OPENSSL_free(ecc);
            ecc = NULL;
        }
    }

    return ecc;
}

/**
 * Dispose of ECC key object.
 *
 * @param [in, out] ecc  ECC key object.
 */
void wp_ecc_free(wp_Ecc* ecc)
{
    if (ecc != NULL) {
        int cnt;
    #ifndef WP_SINGLE_THREADED
        int rc;

        rc = wc_LockMutex(&ecc->mutex);
        if (rc == 0) {
            cnt = --ecc->refCnt;
            wc_UnLockMutex(&ecc->mutex);
        }
        else {
            WOLFPROV_MSG_DEBUG_RETCODE(WP_LOG_LEVEL_DEBUG, "wc_LockMutex", rc);
            /* Cannot safely decrement without the lock; keep the object. */
            cnt = ecc->refCnt;
        }
    #else
        cnt = --ecc->refCnt;
    #endif

        if (cnt == 0) {
    #ifndef WP_SINGLE_THREADED
            wc_FreeMutex(&ecc->mutex);
    #endif
            wc_FreeRng(&ecc->rng);
            wc_ecc_free(&ecc->key);
            OPENSSL_free(ecc);
        }
    }
}

/**
 * Duplicate specific parts of a ECC key object.
 *
 * @param [in] src        Source ECC key object.
 * @param [in] selection  Parts of key to include.
 * @return  NULL on failure.
 * @return  New ECC key object on success.
 */
static wp_Ecc* wp_ecc_dup(const wp_Ecc *src, int selection)
{
    wp_Ecc* dst = NULL;

    if (wolfssl_prov_is_running()) {
        /* Create a new ecc object. */
        dst = wp_ecc_new(src->provCtx);
    }
    if (dst != NULL) {
        int ok = 1;
        int rc;

        /* Copy curve if requested. */
        if ((selection & OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS) != 0) {
            rc = wc_ecc_set_curve(&dst->key, (src->bits + 7) / 8, src->curveId);
            if (rc != 0) {
                WOLFPROV_MSG_DEBUG_RETCODE(WP_LOG_LEVEL_DEBUG, "wc_ecc_set_curve", rc);
                ok = 0;
            }
            if (ok) {
                dst->curveId = src->curveId;
                dst->bits    = src->bits;
            }
        }
        /* Copy public key if available and requested. */
        if (ok && src->hasPub &&
            ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0)) {
            dst->hasPub = 1;
            rc = wc_ecc_copy_point((ecc_point*)&src->key.pubkey,
                &dst->key.pubkey);
            if (rc != 0) {
                WOLFPROV_MSG_DEBUG_RETCODE(WP_LOG_LEVEL_DEBUG, "wc_ecc_copy_point", rc);
                ok = 0;
            }
        }
        /* Copy private key if available and requested. */
        if (ok && src->hasPriv &&
            ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0)) {
            dst->hasPriv = 1;
#if (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5,3)) && LIBWOLFSSL_VERSION_HEX >= 0x05006002
            rc = mp_copy(wc_ecc_key_get_priv(&src->key),
                wc_ecc_key_get_priv(&dst->key));
#else
            rc = mp_copy(&(src->key.k), &(dst->key.k));
#endif
            if (rc != 0) {
                WOLFPROV_MSG_DEBUG_RETCODE(WP_LOG_LEVEL_DEBUG, "mp_copy", rc);
                ok = 0;
            }
        }
        /* Copy other stuff if requested. */
        if (ok && ((selection & OSSL_KEYMGMT_SELECT_OTHER_PARAMETERS) != 0)) {
            dst->cofactor      = src->cofactor;
            dst->includePublic = src->includePublic;
        }

        if (!ok) {
            wp_ecc_free(dst);
            dst = NULL;
        }
    }

    return dst;
}

/**
 * Load the ECC key.
 *
 * Return the ECC key object taken out of the reference.
 *
 * @param [in, out] pEcc  Pointer to a ECC key object.
 * @param [in]      size  Size of data structure that is the ECC key object.
 *                        Unused.
 * @return  NULL when no ECC key object at reference.
 * @return  ECC key object from reference on success.
 */
static const wp_Ecc* wp_ecc_load(const wp_Ecc** pEcc, size_t size)
{
    const wp_Ecc* ecc = *pEcc;
    /* TODO: validate the object is a wp_Ecc? */
    (void)size;
    *pEcc = NULL;
    return ecc;
}

/**
 * Return an array of supported settable parameters for the ECC key.
 *
 * @param [in] provCtx  Provider context object. Unused.
 * @return  Array of parameters with data type.
 */
static const OSSL_PARAM* wp_ecc_settable_params(WOLFPROV_CTX* provCtx)
{
   /**
     * Supported settable parameters for ECC key.
     */
    static const OSSL_PARAM wp_ecc_supported_settable_params[] = {
        OSSL_PARAM_int(OSSL_PKEY_PARAM_USE_COFACTOR_ECDH, NULL),
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, NULL, 0),
        OSSL_PARAM_BN(OSSL_PKEY_PARAM_EC_PUB_X, NULL, 0),
        OSSL_PARAM_BN(OSSL_PKEY_PARAM_EC_PUB_Y, NULL, 0),
        OSSL_PARAM_int(OSSL_PKEY_PARAM_EC_INCLUDE_PUBLIC, NULL),
        OSSL_PARAM_END
    };
    (void)provCtx;
    return wp_ecc_supported_settable_params;
}

/**
 * Import an X9.63 encoded public key point into the ECC key object.
 *
 * @param [in, out] ecc   ECC key object.
 * @param [in]      data  X9.63 encoded public key point.
 * @param [in]      len   Length of encoded point in bytes.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_ecc_import_pub_x963(wp_Ecc* ecc, const unsigned char* data,
    word32 len)
{
    int ok = 1;
    int rc;
    int init = 0;
    ecc_key pub;

    WOLFPROV_ENTER(WP_LOG_COMP_ECC, "wp_ecc_import_pub_x963");

    rc = wc_ecc_init_ex(&pub, NULL, INVALID_DEVID);
    if (rc != 0) {
        WOLFPROV_MSG_DEBUG_RETCODE(WP_LOG_LEVEL_DEBUG, "wc_ecc_init_ex", rc);
        ok = 0;
    }
    else {
        init = 1;
    }
    if (ok) {
        rc = wc_ecc_import_x963_ex(data, len, &pub, ecc->curveId);
        if (rc != 0) {
            WOLFPROV_MSG_DEBUG_RETCODE(WP_LOG_LEVEL_DEBUG,
                "wc_ecc_import_x963_ex", rc);
            ok = 0;
        }
    }
    /* Curve may have been resolved from the point size when no curve was set
     * on the key object yet. */
    if (ok && (pub.dp == NULL)) {
        ok = 0;
    }
    if (ok) {
        rc = wc_ecc_check_key(&pub);
        if (rc != 0) {
            WOLFPROV_MSG_DEBUG_RETCODE(WP_LOG_LEVEL_DEBUG, "wc_ecc_check_key",
                rc);
            ok = 0;
        }
    }
    if (ok) {
        rc = wc_ecc_set_curve(&ecc->key, 0, pub.dp->id);
        if (rc != 0) {
            WOLFPROV_MSG_DEBUG_RETCODE(WP_LOG_LEVEL_DEBUG, "wc_ecc_set_curve",
                rc);
            ecc->hasPub = 0;
            ok = 0;
        }
    }
    if (ok) {
        rc = wc_ecc_copy_point(&pub.pubkey, &ecc->key.pubkey);
        if (rc != 0) {
            WOLFPROV_MSG_DEBUG_RETCODE(WP_LOG_LEVEL_DEBUG, "wc_ecc_copy_point",
                rc);
            ecc->hasPub = 0;
            ok = 0;
        }
    }
    if (ok) {
        /* Only the public part was set - keep any private key in place. */
        if ((ecc->key.type == ECC_PRIVATEKEY) ||
            (ecc->key.type == ECC_PRIVATEKEY_ONLY)) {
            ecc->key.type = ECC_PRIVATEKEY;
        }
        else {
            ecc->key.type = ECC_PUBLICKEY;
        }
        ecc->hasPub = 1;
    }

    if (init) {
        wc_ecc_free(&pub);
    }

    WOLFPROV_LEAVE(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

/**
 * Set the encoded public key parameter into ECC key object.
 *
 * @param [in, out] ecc     ECC key object.
 * @param [in]      params  Array of parameters and values.
 * @param [in]      key     String to look for.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_ecc_set_params_enc_pub_key(wp_Ecc *ecc, const OSSL_PARAM params[],
    const char* key)
{
    int ok = 1;
    unsigned char* data = NULL;
    size_t len;

    WOLFPROV_ENTER(WP_LOG_COMP_ECC, "wp_ecc_set_params_enc_pub_key");

    if (!wp_params_get_octet_string_ptr(params, key, &data, &len)) {
        ok = 0;
    }
    if (ok && (data != NULL)) {
        if (!wp_ecc_import_pub_x963(ecc, data, (word32)len)) {
            ok = 0;
        }
    }

    WOLFPROV_LEAVE(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

/**
 * Set the public key ordinates into the ECC key object.
 *
 * X and Y are imported together as an X9.63 point, and the resulting point is
 * checked against the curve, instead of being stored unvalidated.
 *
 * @param [in, out] ecc     ECC key object.
 * @param [in]      params  Array of parameters and values.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_ecc_set_params_pub_xy(wp_Ecc* ecc, const OSSL_PARAM params[])
{
    int ok = 1;
    int setX = 0;
    int setY = 0;
    int init = 0;
    int size = 0;
    unsigned char* point = NULL;
    mp_int x;
    mp_int y;

    WOLFPROV_ENTER(WP_LOG_COMP_ECC, "wp_ecc_set_params_pub_xy");

    if (mp_init_multi(&x, &y, NULL, NULL, NULL, NULL) != MP_OKAY) {
        ok = 0;
    }
    else {
        init = 1;
    }
    if (ok && (!wp_params_get_mp(params, OSSL_PKEY_PARAM_EC_PUB_X, &x,
            &setX))) {
        ok = 0;
    }
    if (ok && (!wp_params_get_mp(params, OSSL_PKEY_PARAM_EC_PUB_Y, &y,
            &setY))) {
        ok = 0;
    }
    /* One ordinate on its own is not a public key. */
    if (ok && (setX != setY)) {
        ok = 0;
    }
    if (ok && setX) {
        size = wc_ecc_get_curve_size_from_id(ecc->curveId);
        if (size <= 0) {
            ok = 0;
        }
    }
    if (ok && setX) {
        point = OPENSSL_malloc(1 + (2 * (size_t)size));
        if (point == NULL) {
            ok = 0;
        }
    }
    if (ok && setX) {
        /* Uncompressed X9.63 point: 0x04 || X || Y. */
        point[0] = 0x04;
        if (mp_to_unsigned_bin_len(&x, point + 1, size) != MP_OKAY) {
            ok = 0;
        }
    }
    if (ok && setX) {
        if (mp_to_unsigned_bin_len(&y, point + 1 + size, size) != MP_OKAY) {
            ok = 0;
        }
    }
    if (ok && setX) {
        if (!wp_ecc_import_pub_x963(ecc, point, 1 + (2 * (word32)size))) {
            ok = 0;
        }
    }

    OPENSSL_free(point);
    if (init) {
        mp_clear(&x);
        mp_clear(&y);
    }

    WOLFPROV_LEAVE(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

/**
 * Set the public key values into ECC key object.
 *
 * @param [in, out] ecc     ECC key object.
 * @param [in]      params  Array of parameters and values.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_ecc_set_params_pub(wp_Ecc *ecc, const OSSL_PARAM params[])
{
    int ok = 1;

    WOLFPROV_ENTER(WP_LOG_COMP_ECC, "wp_ecc_set_params_pub");

    if (!wp_ecc_set_params_pub_xy(ecc, params)) {
        ok = 0;
    }
    if (ok && (wp_ecc_set_params_enc_pub_key(ecc, params,
            OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY) != 1)) {
        ok = 0;
    }
    if (ok && (wp_ecc_set_params_enc_pub_key(ecc, params,
            OSSL_PKEY_PARAM_PUB_KEY) != 1)) {
        ok = 0;
    }

    WOLFPROV_LEAVE(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

/**
 * Set the ECC key parameters.
 *
 * @param [in, out] ecc     ECC key object.
 * @param [in]      params  Array of parameters and values.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_ecc_set_params(wp_Ecc *ecc, const OSSL_PARAM params[])
{
    int ok = 1;
    const OSSL_PARAM *p;

    WOLFPROV_ENTER(WP_LOG_COMP_ECC, "wp_ecc_set_params");

    if (params != NULL) {
        if (!wp_ecc_set_params_pub(ecc, params)) {
            ok = 0;
        }
        if (ok) {
            p = OSSL_PARAM_locate_const(params,
                    OSSL_PKEY_PARAM_EC_INCLUDE_PUBLIC);
            if ((p != NULL) && (!OSSL_PARAM_get_int(p, &ecc->includePublic))) {
                ok = 0;
            }
        }
        if (ok) {
            p = OSSL_PARAM_locate_const(params,
                    OSSL_PKEY_PARAM_USE_COFACTOR_ECDH);
            if ((p != NULL) && (!OSSL_PARAM_get_int(p, &ecc->cofactor))) {
                ok = 0;
            }
        }
    }

    WOLFPROV_LEAVE(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

/**
 * Return an array of supported gettable parameters for the ECC key object.
 *
 * @param [in] provCtx  Provider context object. Unused.
 * @return  Array of parameters with data type.
 */
static const OSSL_PARAM *wp_ecc_gettable_params(WOLFPROV_CTX* provCtx)
{
    /**
     * Supported gettable parameters for ECC key object.
     */
    static const OSSL_PARAM wp_ecc_supported_gettable_params[] = {
        OSSL_PARAM_int(OSSL_PKEY_PARAM_BITS, NULL),
        OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_BITS, NULL),
        OSSL_PARAM_int(OSSL_PKEY_PARAM_MAX_SIZE, NULL),
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_DEFAULT_DIGEST, NULL, 0),
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_EC_POINT_CONVERSION_FORMAT, NULL,
            0),
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, NULL, 0),
        OSSL_PARAM_BN(OSSL_PKEY_PARAM_EC_PUB_X, NULL, 0),
        OSSL_PARAM_BN(OSSL_PKEY_PARAM_EC_PUB_Y, NULL, 0),
        OSSL_PARAM_BN(OSSL_PKEY_PARAM_EC_ORDER, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
        OSSL_PARAM_BN(OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0),
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, NULL, 0),
        OSSL_PARAM_int(OSSL_PKEY_PARAM_USE_COFACTOR_ECDH, NULL),
        OSSL_PARAM_END
    };
    (void)provCtx;
    return wp_ecc_supported_gettable_params;
}

/**
 * Get the security bits for an ECC key.
 *
 * @param [in] ecc  ECC key object.
 * @return  Security bits on success.
 * @return  0 on failure.
 */
static int wp_ecc_get_security_bits(wp_Ecc* ecc)
{
    int bits = 0;

    if (ecc->bits >= 512) {
        bits = 256;
    }
    else if (ecc->bits >= 384) {
        bits = 192;
    }
    else if (ecc->bits >= 256) {
        bits = 128;
    }
    else if (ecc->bits >= 224) {
        bits = 112;
    }
    else if (ecc->bits >= 160) {
        bits = 80;
    }

    return bits;
}

/**
 * Get the encoded public key into parameters.
 *
 * @param [in]      ecc     ECC key object.
 * @param [in, out] params  Array of parameters and values.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_ecc_get_params_enc_pub_key(wp_Ecc* ecc, OSSL_PARAM params[],
    const char* key)
{
    int ok = 1;
    OSSL_PARAM* p;

    WOLFPROV_ENTER(WP_LOG_COMP_ECC, "wp_ecc_get_params_enc_pub_key");

    p = OSSL_PARAM_locate(params, key);
    if (p != NULL) {
        int rc;
        word32 outLen = (word32)p->data_size;

        if (ecc->hasPub == 0) {
            ok = 0;
        }
        if (ok) {
            if (p->data == NULL) {
                outLen = 1 + 2 * ((ecc->bits + 7) / 8);
            }
            else {
                PRIVATE_KEY_UNLOCK();
                rc = wc_ecc_export_x963_ex(&ecc->key, p->data, &outLen, 0);
                PRIVATE_KEY_LOCK();
                if (rc != 0) {
                    WOLFPROV_MSG_DEBUG_RETCODE(WP_LOG_LEVEL_DEBUG, "wc_ecc_export_x963_ex", rc);
                    ok = 0;
                }
            }
            p->return_size = outLen;
        }
    }

    WOLFPROV_LEAVE(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

/**
 * Get the public key into parameters.
 *
 * @param [in]      ecc     ECC key object.
 * @param [in, out] params  Array of parameters and values.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_ecc_get_params_pub(wp_Ecc* ecc, OSSL_PARAM params[])
{
    int ok = 1;

    if (!wp_params_set_mp(params, OSSL_PKEY_PARAM_EC_PUB_X, ecc->key.pubkey.x,
                          (ecc->hasPub == 1))) {
        ok = 0;
    }
    if (!wp_params_set_mp(params, OSSL_PKEY_PARAM_EC_PUB_Y, ecc->key.pubkey.y,
                          (ecc->hasPub == 1))) {
        ok = 0;
    }
    /* Encoded public key. */
    if (ok && (!wp_ecc_get_params_enc_pub_key(ecc, params,
            OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY))) {
        ok = 0;
    }
    /* Public key. */
    if (ok && (!wp_ecc_get_params_enc_pub_key(ecc, params,
            OSSL_PKEY_PARAM_PUB_KEY))) {
        ok = 0;
    }

    return ok;
}

/* Put the order of the curve into the parameters when it is asked for.
 * Returns 1 on success, 0 on failure. */
static int wp_ecc_get_params_order(wp_Ecc* ecc, OSSL_PARAM params[])
{
    int ok = 1;
    int idx;
    const ecc_set_type* dp = NULL;
    int orderInit = 0;
    mp_int order;

    WOLFPROV_ENTER(WP_LOG_COMP_ECC, "wp_ecc_get_params_order");

    /* Only look up the curve when the order was asked for. */
    if (OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_EC_ORDER) != NULL) {
        idx = wc_ecc_get_curve_idx(ecc->curveId);
        if (idx >= 0) {
            dp = wc_ecc_get_curve_params(idx);
        }
        if (dp == NULL) {
            ok = 0;
        }
        if (ok) {
            if (mp_init(&order) != MP_OKAY) {
                ok = 0;
            }
            else {
                orderInit = 1;
            }
        }
        if (ok && (mp_read_radix(&order, dp->order, 16) != MP_OKAY)) {
            ok = 0;
        }
        if (ok && (!wp_params_set_mp(params, OSSL_PKEY_PARAM_EC_ORDER, &order,
                1))) {
            ok = 0;
        }
        if (orderInit) {
            mp_clear(&order);
        }
    }

    WOLFPROV_LEAVE(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

/**
 * Get the ECC key parameters.
 *
 * @param [in]      ecc     ECC key object.
 * @param [in, out] params  Array of parameters and values.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_ecc_get_params(wp_Ecc* ecc, OSSL_PARAM params[])
{
    int ok = 1;
    OSSL_PARAM* p;

    WOLFPROV_ENTER(WP_LOG_COMP_ECC, "wp_ecc_get_params");

    /* Maximum secret size. */
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_MAX_SIZE);
    if ((p != NULL) && !OSSL_PARAM_set_int(p, wc_ecc_sig_size(&ecc->key))) {
        ok = 0;
    }
    if (ok) {
        /* Curve bit size. */
        p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_BITS);
        if ((p != NULL) && !OSSL_PARAM_set_int(p, ecc->bits)) {
            ok = 0;
        }
    }
    if (ok) {
        /* Security bits of curve. */
        p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_SECURITY_BITS);
        if ((p != NULL) && (!OSSL_PARAM_set_int(p,
                wp_ecc_get_security_bits(ecc)))) {
            ok = 0;
        }
    }
    if (ok) {
        /* Curve name string. */
        p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_GROUP_NAME);
        if ((p != NULL) && (!OSSL_PARAM_set_utf8_string(p,
                wp_ecc_get_group_name(ecc)))) {
            ok = 0;
        }
    }
    if (ok) {
        /* String of default digest. */
        p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_DEFAULT_DIGEST);
        if ((p != NULL) && (!OSSL_PARAM_set_utf8_string(p,
                WP_ECC_DEFAULT_MD))) {
            ok = 0;
        }
    }
    if (ok) {
        /* String for default digest. */
        p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_USE_COFACTOR_ECDH);
        if ((p != NULL) && !OSSL_PARAM_set_int(p, 1)) {
            ok = 0;
        }
    }
    /* Public key */
    if (ok) {
        ok = wp_ecc_get_params_pub(ecc, params);
    }
    
    /* Get order of the curve from the parameters */
    if (ok && (!wp_ecc_get_params_order(ecc, params))) {
        ok = 0;
    }
    if (ok && (!wp_params_set_mp(params, OSSL_PKEY_PARAM_PRIV_KEY,
#if (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5,3)) && LIBWOLFSSL_VERSION_HEX >= 0x05006002
            wc_ecc_key_get_priv(&ecc->key),
#else
            &(ecc->key.k),
#endif
            ecc->hasPriv))) {
        ok = 0;
    }
    /* Private key. */
    if (ok) {
        /* Compressed or uncompressed point format. */
        p = OSSL_PARAM_locate(params,
            OSSL_PKEY_PARAM_EC_POINT_CONVERSION_FORMAT);
        if ((p != NULL) && (!OSSL_PARAM_set_utf8_string(p, "uncompressed"))) {
            ok = 0;
        }
    }

    if (ok) {
        /* Always assume not decoded from explicit params for now */
        p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_EC_DECODED_FROM_EXPLICIT_PARAMS);
        if ((p != NULL) && !OSSL_PARAM_set_int(p, 0)) {
            ok = 0;
        }
    }

    WOLFPROV_LEAVE(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

/**
 * Check ECC key object has the components required.
 *
 * @param [in] ecc        ECC key object.
 * @param [in] selection  Parts of key required.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_ecc_has(const wp_Ecc* ecc, int selection)
{
    int ok = 1;

    WOLFPROV_ENTER(WP_LOG_COMP_ECC, "wp_ecc_has");

    if (!wolfssl_prov_is_running()) {
       ok = 0;
    }
    if (ecc == NULL) {
       ok = 0;
    }
    if (ok && ((selection & WP_ECC_POSSIBLE_SELECTIONS) != 0)) {
        if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0)
            ok &= ecc->hasPub;
        if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0)
            ok &= ecc->hasPriv;
        if ((selection & OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS) != 0)
            ok &= ecc->curveId != 0;
    }

    WOLFPROV_LEAVE(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

/**
 * Check that two ECC key objects match for the components specified.
 *
 * @param [in] ecc1       First ECC key object.
 * @param [in] ecc2       Second ECC key object.
 * @param [in] selection  Parts of key to match.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_ecc_match(wp_Ecc* ecc1, wp_Ecc* ecc2, int selection)
{
    int ok = 1;
    int checked = 0;

    WOLFPROV_ENTER(WP_LOG_COMP_ECC, "wp_ecc_match");

    if (!wolfssl_prov_is_running()) {
        ok = 0;
    }
    /* Check the curve ID to see whether the parameters are the same. */
    if (ok && ((selection & OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS) != 0) &&
            (ecc1->curveId != ecc2->curveId)) {
        ok = 0;
    }
    if (ok && ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) != 0)) {
        if (ok && ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0)) {
            if (wc_ecc_cmp_point((ecc_point*)&ecc1->key.pubkey,
                            (ecc_point*)&ecc2->key.pubkey) != MP_EQ) {
                ok = 0;
            } else {
                checked = 1;
            }
        }
        if (ok && checked == 0 &&
            ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0)) {
        #if (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5,3)) && LIBWOLFSSL_VERSION_HEX >= 0x05006002
                if (mp_cmp(wc_ecc_key_get_priv(&ecc1->key),
                    wc_ecc_key_get_priv(&ecc2->key)) != MP_EQ)
        #else
                if (mp_cmp(&(ecc1->key.k), &(ecc2->key.k)) != MP_EQ)
        #endif
                {
                    ok = 0;
                } else {
                    checked = 1;
                }
        }
        ok = ok && checked;
    }

    WOLFPROV_LEAVE(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

/**
 * Validate the ECC key.
 *
 * @param [in] ecc        ECC key object.
 * @param [in] selection  Parts of key to validate.
 * @param [in] checkType  How thorough to check key. Values:
 *                          OSSL_KEYMGMT_VALIDATE_FULL_CHECK or
 *                          OSSL_KEYMGMT_VALIDATE_QUICK_CHECK.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_ecc_validate(const wp_Ecc* ecc, int selection, int checkType)
{
    int ok = 1;
    int rc;

    WOLFPROV_ENTER(WP_LOG_COMP_ECC, "wp_ecc_validate");

    /* Only named curves supported. */
    if (((selection & OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS) != 0) &&
        (ecc->curveId == 0)) {
        ok = 0;
    }
    if (ok && ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0) && (!ecc->hasPub)) {
        ok = 0;
    }
    if (ok && (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0) {
        if (checkType == OSSL_KEYMGMT_VALIDATE_QUICK_CHECK) {
            if (!wp_ecc_check_pub_point((wp_Ecc*)ecc)) {
                ok = 0;
            }
        }
        else if (!wp_ecc_check_pub_key((wp_Ecc*)ecc)) {
            ok = 0;
        }
    }
    if (ok && ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0) &&
        (!ecc->hasPriv)) {
        ok = 0;
    }
    if ((ok && (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0)) {
        rc = wc_ecc_check_key((ecc_key*)&ecc->key);
        if (rc != 0) {
            WOLFPROV_MSG_DEBUG_RETCODE(WP_LOG_LEVEL_DEBUG, "wc_ecc_check_key", rc);
            ok = 0;
        }
    }

    WOLFPROV_LEAVE(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

/**
 * Import the group into ECC key object from parameters.
 *
 * @param [in, out] ecc     ECC key object.
 * @param [in]      params  Array of parameters and values.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_ecc_import_group(wp_Ecc* ecc, const OSSL_PARAM params[])
{
    int ok = 1;
    const OSSL_PARAM* p;

    WOLFPROV_ENTER(WP_LOG_COMP_ECC, "wp_ecc_import_group");

    p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_GROUP_NAME);
    if (p != NULL) {
        const char* name = NULL;
        char nameBuf[WP_MAX_EC_GROUP_NAME_SZ];

        if (p->data_type == OSSL_PARAM_UTF8_STRING) {
            /* p->data may not be NUL-terminated; copy into a bounded buffer. */
            if ((p->data == NULL) || (p->data_size >= sizeof(nameBuf))) {
                ok = 0;
            }
            else {
                XMEMCPY(nameBuf, p->data, p->data_size);
                nameBuf[p->data_size] = '\0';
                name = nameBuf;
            }
        }
        else if (p->data_type == OSSL_PARAM_UTF8_PTR) {
            if (!OSSL_PARAM_get_utf8_ptr(p, &name)) {
                ok = 0;
            }
        }
        if (ok && (name != NULL) && (!wp_ecc_map_group_name(ecc, name))) {
            ok = 0;
        }
    }

    WOLFPROV_LEAVE(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

/**
 * Import the key pair into ECC key object from parameters.
 *
 * @param [in, out] ecc     ECC key object.
 * @param [in]      params  Array of parameters and values.
 * @param [in]      priv    Private key is to be imported.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_ecc_import_keypair(wp_Ecc* ecc, const OSSL_PARAM params[],
    int priv)
{
    int ok = 1;

    WOLFPROV_ENTER(WP_LOG_COMP_ECC, "wp_ecc_import_keypair");

    if (wp_ecc_set_params_pub(ecc, params) != 1) {
        ok = 0;
    }
    if (ok && priv && (!wp_params_get_mp(params, OSSL_PKEY_PARAM_PRIV_KEY,
#if (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5,3)) && LIBWOLFSSL_VERSION_HEX >= 0x05006002
            wc_ecc_key_get_priv(&ecc->key),
#else
            &(ecc->key.k),
#endif
            NULL))) {
        ok = 0;
    }
    if (ok && priv) {
        int idx = wc_ecc_get_curve_idx(ecc->curveId);
        const ecc_set_type* dp = (idx >= 0) ? wc_ecc_get_curve_params(idx) :
            NULL;
        int orderInit = 0;
        mp_int order;
#if (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5,3)) && LIBWOLFSSL_VERSION_HEX >= 0x05006002
        mp_int* d = wc_ecc_key_get_priv(&ecc->key);
#else
        mp_int* d = &(ecc->key.k);
#endif

        /* Reject scalar >= order n (FIPS 186-4); fail closed if n missing. */
        if (dp == NULL) {
            ok = 0;
        }
        if (ok) {
            if (mp_init(&order) != MP_OKAY) {
                ok = 0;
            }
            else {
                orderInit = 1;
            }
        }
        if (ok && (mp_read_radix(&order, dp->order, 16) != MP_OKAY)) {
            ok = 0;
        }
        if (ok && (mp_cmp(d, &order) != MP_LT)) {
            ok = 0;
        }
        if (orderInit) {
            mp_clear(&order);
        }
    }
    if (ok &&
#if (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5,3)) && LIBWOLFSSL_VERSION_HEX >= 0x05006002
            (!mp_iszero(wc_ecc_key_get_priv(&ecc->key)))
#else
            (!mp_iszero(&(ecc->key.k)))
#endif
        ) {
        ecc->key.type = ECC_PRIVATEKEY;
        ecc->hasPriv = 1;

        /* Auto-derive public key if not already present and curve is set.
         * OpenSSL 4.0.0+ auto-derives public keys from private keys during
         * fromdata() - see https://github.com/openssl/openssl/pull/29054 */
#if OPENSSL_VERSION_NUMBER >= 0x40000000L
        if (!ecc->hasPub && ecc->curveId != 0) {
            int rc;

            rc = wc_ecc_set_curve(&ecc->key, 0, ecc->curveId);
            if (rc == 0) {
#ifdef ECC_TIMING_RESISTANT
                rc = wc_ecc_make_pub_ex(&ecc->key, NULL, &ecc->rng);
#else
                rc = wc_ecc_make_pub_ex(&ecc->key, NULL, NULL);
#endif
                /* Indicate public key is available if derivation succeeds */
                if (rc == 0) {
                    ecc->key.type = ECC_PRIVATEKEY;
                    ecc->hasPub = 1;
                }
                /* If derivation fails, continue.
                 * The key is still valid for private key operations.
                 * We will fail later if public key is accessed. */
            }
        }
#endif /* OPENSSL_VERSION_NUMBER >= 0x40000000L */
    }

    WOLFPROV_LEAVE(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

/**
 * Import other ECC key fields: cofactor, include public in ASN.1 encoding.
 *
 * @param [in, out] ecc     ECC key object.
 * @param [in]      params  Array of parameters and values.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_ecc_import_other(wp_Ecc* ecc, const OSSL_PARAM params[])
{
    int ok = 1;
    const OSSL_PARAM* p;

    WOLFPROV_ENTER(WP_LOG_COMP_ECC, "wp_ecc_import_other");

    /* Use cofactor when performing ECDH. */
    p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_USE_COFACTOR_ECDH);
    if ((p != NULL) && !OSSL_PARAM_get_int(p, &ecc->cofactor)) {
        ok = 0;
    }

    if (ok) {
        /* Include public key when encoding ECC key. */
        p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_EC_INCLUDE_PUBLIC);
        if ((p != NULL) && (!OSSL_PARAM_get_int(p, &ecc->includePublic))) {
            ok = 0;
        }
    }

    WOLFPROV_LEAVE(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

/**
 * Import the key into ECC key object from parameters.
 *
 * @param [in, out] ecc        ECC key object.
 * @param [in]      selection  Parts of key to import.
 * @param [in]      params     Array of parameters and values.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_ecc_import(wp_Ecc* ecc, int selection, const OSSL_PARAM params[])
{
    int ok = 1;

    WOLFPROV_ENTER(WP_LOG_COMP_ECC, "wp_ecc_import");

    if (!wolfssl_prov_is_running()) {
        ok = 0;
    }
    if (ecc == NULL) {
        ok = 0;
    }
    if (ok && ((selection & WP_ECC_POSSIBLE_SELECTIONS) == 0)) {
        ok = 0;
    }
    if (ok && ((selection & OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS) == 0)) {
        ok = 0;
    }
    if (ok && (!wp_ecc_import_group(ecc, params))) {
        ok = 0;
    }
    if (ok && ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) != 0) &&
        (!wp_ecc_import_keypair(ecc, params,
            (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0))) {
        ok = 0;
    }
    if (ok && ((selection & OSSL_KEYMGMT_SELECT_OTHER_PARAMETERS) != 0) &&
        (!wp_ecc_import_other(ecc, params))) {
        ok = 0;
    }

    WOLFPROV_LEAVE(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

/** ECC private key parameters. */
#define WP_ECC_PRIVATE_KEY_PARAMS                                              \
    OSSL_PARAM_BN(OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0)
/** ECC public key parameters. */
#define WP_ECC_PUBLIC_KEY_PARAMS                                               \
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0)
/** ECC domain/curve parameters. */
#define WP_ECC_DOMAIN_PARAMS                                                   \
    OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, NULL, 0)
/** Other ECC key parameters. */
#define WP_ECC_OTHER_PARAMS                                                    \
    OSSL_PARAM_int(OSSL_PKEY_PARAM_USE_COFACTOR_ECDH, NULL),                   \
    OSSL_PARAM_int(OSSL_PKEY_PARAM_EC_INCLUDE_PUBLIC, NULL)

/**
 * Table of key parameters for difference selections.
 */
static const OSSL_PARAM wp_ecc_key_params[] = {
    /* 0 */
    OSSL_PARAM_END,

    /* 1 */
    WP_ECC_PRIVATE_KEY_PARAMS,
    OSSL_PARAM_END,

    /* 3 */
    WP_ECC_PUBLIC_KEY_PARAMS,
    OSSL_PARAM_END,

    /* 5 */
    WP_ECC_PRIVATE_KEY_PARAMS,
    WP_ECC_PUBLIC_KEY_PARAMS,
    OSSL_PARAM_END,

    /* 8 */
    WP_ECC_DOMAIN_PARAMS,
    OSSL_PARAM_END,

    /* 10 */
    WP_ECC_PRIVATE_KEY_PARAMS,
    WP_ECC_DOMAIN_PARAMS,
    OSSL_PARAM_END,

    /* 13 */
    WP_ECC_PUBLIC_KEY_PARAMS,
    WP_ECC_DOMAIN_PARAMS,
    OSSL_PARAM_END,

    /* 16 */
    WP_ECC_PUBLIC_KEY_PARAMS,
    WP_ECC_PRIVATE_KEY_PARAMS,
    WP_ECC_PUBLIC_KEY_PARAMS,
    WP_ECC_DOMAIN_PARAMS,
    OSSL_PARAM_END,

    /* 21 */
    WP_ECC_OTHER_PARAMS,
    OSSL_PARAM_END,

    /* 24 */
    WP_ECC_PRIVATE_KEY_PARAMS,
    WP_ECC_OTHER_PARAMS,
    OSSL_PARAM_END,

    /* 28 */
    WP_ECC_PUBLIC_KEY_PARAMS,
    WP_ECC_OTHER_PARAMS,
    OSSL_PARAM_END,

    /* 32 */
    WP_ECC_PRIVATE_KEY_PARAMS,
    WP_ECC_PUBLIC_KEY_PARAMS,
    WP_ECC_OTHER_PARAMS,
    OSSL_PARAM_END,

    /* 37 */
    WP_ECC_DOMAIN_PARAMS,
    WP_ECC_OTHER_PARAMS,
    OSSL_PARAM_END,

    /* 41 */
    WP_ECC_PRIVATE_KEY_PARAMS,
    WP_ECC_DOMAIN_PARAMS,
    WP_ECC_OTHER_PARAMS,
    OSSL_PARAM_END,

    /* 46 */
    WP_ECC_PUBLIC_KEY_PARAMS,
    WP_ECC_DOMAIN_PARAMS,
    WP_ECC_OTHER_PARAMS,
    OSSL_PARAM_END,

    /* 51 */
    WP_ECC_PRIVATE_KEY_PARAMS,
    WP_ECC_PUBLIC_KEY_PARAMS,
    WP_ECC_DOMAIN_PARAMS,
    WP_ECC_OTHER_PARAMS,
    OSSL_PARAM_END,
};

/**
 * Get the key parameters for a selection.
 *
 * @param [in] selection  Parts of key to import/export.
 * @return  Terminated array of parameters.
 */
static const OSSL_PARAM* wp_ecc_key_types(int selection)
{
    int idx = 0;
    int extra = 0;

    if ((selection & OSSL_KEYMGMT_SELECT_OTHER_PARAMETERS) != 0) {
        idx += 21;
        /* There are two 'other' parameters. */
        extra += 2;
    }
    if ((selection & OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS) != 0) {
        idx += 8 + 4 * extra;
        extra++;
    }
    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0) {
        idx += 3 + 2 * extra;
        extra++;
    }
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0) {
        idx += 1 + extra;
    }

    return &wp_ecc_key_params[idx];
}

/**
 * Get the key parameters when importing for a selection.
 *
 * @param [in] selection  Parts of key to import.
 * @return  Terminated array of parameters.
 */
static const OSSL_PARAM* wp_ecc_import_types(int selection)
{
    return wp_ecc_key_types(selection);
}

/**
 * Put the ECC key's group name into the parameters.
 *
 * @param [in]      ecc     ECC key object.
 * @param [in, out] params  Array of parameters and values.
 * @param [in, out] pIdx    Current index into parameters array.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_ecc_export_params(wp_Ecc* ecc, OSSL_PARAM* params, int* pIdx)
{
    int ok = 1;
    int i = *pIdx;

    WOLFPROV_ENTER(WP_LOG_COMP_ECC, "wp_ecc_export_params");

    wp_param_set_utf8_string_ptr(&params[i++], OSSL_PKEY_PARAM_GROUP_NAME,
        wp_ecc_get_group_name(ecc));

    *pIdx = i;
    WOLFPROV_LEAVE(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

/** Encoded public key size: format byte | x-ordinate | y-ordinate */
#define WP_ECC_PUBLIC_KEY_SIZE(ecc) (1 + 2 * ((ecc->bits + 7) / 8))

/**
 * Get the size of allocated data needed for key pair.
 *
 * Called when exporting.
 *
 * @param [in] ecc   ECC key object.
 * @param [in] priv  Private key is being exported.
 * @return  Size of buffer to hold allocated key pair data.
 */
static size_t wp_ecc_export_keypair_alloc_size(wp_Ecc* ecc, int priv)
{
    /* Public key. */
    size_t len = WP_ECC_PUBLIC_KEY_SIZE(ecc);
    if (priv) {
#if (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5,3)) && LIBWOLFSSL_VERSION_HEX >= 0x05006002
        len += mp_unsigned_bin_size(wc_ecc_key_get_priv(&ecc->key));
#else
        len += mp_unsigned_bin_size(&(ecc->key.k));
#endif
    }
    return len;
}

/**
 * Put the ECC key pair data into the parameter.
 *
 * Assumes data buffer is big enough.
 *
 * @param [in]      ecc     ECC key object.
 * @param [in, out] params  Array of parameters and values.
 * @param [in, out] pIdx    Current index into parameters array.
 * @param [in, out] data    Data buffer to place group data into.
 * @param [in, out] idx     Pointer to current index into data.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_ecc_export_keypair(wp_Ecc* ecc, OSSL_PARAM* params, int* pIdx,
    unsigned char* data, size_t* idx, int priv)
{
    int ok = 1;
    int rc;
    int i = *pIdx;
    word32 outLen;

    WOLFPROV_ENTER(WP_LOG_COMP_ECC, "wp_ecc_export_keypair");

    outLen = WP_ECC_PUBLIC_KEY_SIZE(ecc);
    PRIVATE_KEY_UNLOCK();
    rc = wc_ecc_export_x963_ex(&ecc->key, data + *idx, &outLen, 0);
    PRIVATE_KEY_LOCK();
    if (rc != 0) {
        WOLFPROV_MSG_DEBUG_RETCODE(WP_LOG_LEVEL_DEBUG, "wc_ecc_export_x963_ex", rc);
        ok = 0;
    }
    if (ok) {
        wp_param_set_octet_string_ptr(&params[i++], OSSL_PKEY_PARAM_PUB_KEY,
            data + *idx, outLen);
        *idx += outLen;
        if (priv && (!wp_param_set_mp(&params[i++], OSSL_PKEY_PARAM_PRIV_KEY,
#if (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5,3)) && LIBWOLFSSL_VERSION_HEX >= 0x05006002
                wc_ecc_key_get_priv(&ecc->key),
#else
                &(ecc->key.k),
#endif
                data, idx))) {
            ok = 0;
        }
    }

    *pIdx = i;
    WOLFPROV_LEAVE(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

/**
 * Put the other ECC key data into the parameter: cofactor and include public.
 *
 * @param [in]      ecc     ECC key object.
 * @param [in, out] params  Array of parameters and values.
 * @param [in, out] pIdx    Current index into parameters array.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_ecc_export_other(wp_Ecc* ecc, OSSL_PARAM* params, int* pIdx)
{
    int ok = 1;
    int i = *pIdx;

    WOLFPROV_ENTER(WP_LOG_COMP_ECC, "wp_ecc_export_other");

    wp_param_set_int(&params[i++], OSSL_PKEY_PARAM_USE_COFACTOR_ECDH,
        &ecc->cofactor);
    wp_param_set_int(&params[i++], OSSL_PKEY_PARAM_EC_INCLUDE_PUBLIC,
        &ecc->includePublic);

    *pIdx = i;
    WOLFPROV_LEAVE(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

/**
 * Export the ECC key.
 *
 * Key data placed in parameters and then passed to callback.
 *
 * @param [in] ecc        ECC key object.
 * @param [in] selection  Parts of key to export.
 * @param [in] paramCb    Function to pass constructed parameters to.
 * @param [in] cbArg      Argument to pass to callback.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_ecc_export(wp_Ecc *ecc, int selection, OSSL_CALLBACK *paramCb,
    void *cbArg)
{
    int ok = 1;
    OSSL_PARAM params[6];
    int paramsSz = 0;
    unsigned char* data = NULL;
    size_t len = 0;
    int expParams = (selection & OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS) != 0;
    int expKeyPair = (selection & OSSL_KEYMGMT_SELECT_KEYPAIR) != 0;
    int expPub = (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0;
    int expPriv = (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0;
    int expOther = (selection & OSSL_KEYMGMT_SELECT_OTHER_PARAMETERS) != 0;

    WOLFPROV_ENTER(WP_LOG_COMP_ECC, "wp_ecc_export");

    if (!expParams) {
        ok = 0;
    }
    if (ok && expPriv && (!expPub)) {
        ok = 0;
    }
    if (ok && expOther && (!expKeyPair)) {
        ok = 0;
    }
    if (ok) {
        XMEMSET(params, 0, sizeof(params));
        /* Always include the domain parameters. */
        if (!wp_ecc_export_params(ecc, params, &paramsSz)) {
            ok = 0;
        }
    }
    if (ok && expKeyPair) {
        data = OPENSSL_malloc(wp_ecc_export_keypair_alloc_size(ecc, expPriv));
        if (data == NULL) {
            ok = 0;
        }
        if (ok && !wp_ecc_export_keypair(ecc, params, &paramsSz, data, &len,
                expPriv)) {
            ok = 0;
        }
    }
    if (ok && expOther && (!wp_ecc_export_other(ecc, params, &paramsSz))) {
        ok = 0;
    }
    if (ok) {
        ok = paramCb(params, cbArg);
    }
    OPENSSL_clear_free(data, len);

    WOLFPROV_LEAVE(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

/**
 * Get the key parameters when exporting for a selection.
 *
 * @param [in] selection  Parts of key to export.
 * @return  Terminated array of parameters.
 */
static const OSSL_PARAM *wp_ecc_export_types(int selection)
{
    return wp_ecc_key_types(selection);
}

/**
 * Return the operation name as a string.
 *
 * @param [in] op  Operationn type being performed.
 * @return  Name of operation.
 */
static const char* wp_ecc_query_operation_name(int op)
{
    const char* name = NULL;

    if (op == OSSL_OP_KEYEXCH) {
        name = "ECDH";
    }
    else if (op == OSSL_OP_SIGNATURE) {
        name = "ECDSA";
    }

    return name;
}

/*
 * ECC generation
 */

/**
 * Create ECC generation context object.
 *
 * @param [in] provCtx    Provider context.
 * @param [in] selection  Parts of the key to generate.
 * @param [in] params     Parameters to set for generation.
 * @return  New ECC generation context object on success.
 * @return  NULL on failure.
 */
static wp_EccGenCtx* wp_ecc_gen_init(WOLFPROV_CTX* provCtx,
    int selection, const OSSL_PARAM params[])
{
    wp_EccGenCtx* ctx = NULL;

    if (wolfssl_prov_is_running() &&
        ((selection & WP_ECC_POSSIBLE_SELECTIONS) != 0)) {
        ctx = OPENSSL_zalloc(sizeof(*ctx));
    }
    if (ctx != NULL) {
        int ok = 1;

        if (!wp_ecc_gen_set_params(ctx, params)) {
            ok = 0;
        }
        if (ok) {
            ctx->provCtx   = provCtx;
            ctx->selection = selection;
        }

        if (!ok) {
            OPENSSL_free(ctx);
            ctx = NULL;
        }
    }

    return ctx;
}

/**
 * Set a template key.
 *
 * Gets the name of the curve and sets it into ECC generation context object.
 *
 * @param [in, out] ctx  ECC generation context object.
 * @param [in]      ecc  ECC key object.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_ecc_gen_set_template(wp_EccGenCtx* ctx, wp_Ecc* ecc)
{
    int ok = 1;
    const char* name = NULL;

    WOLFPROV_ENTER(WP_LOG_COMP_ECC, "wp_ecc_gen_set_template");

    if (!wolfssl_prov_is_running()) {
        ok = 0;
    }

    if (ok) {
        name = wp_ecc_get_group_name(ecc);
        if (name == NULL) {
            ok = 0;
        }
    }
    if (ok) {
        XSTRNCPY(ctx->curveName, name, sizeof(ctx->curveName)-1);
        ctx->curveName[sizeof(ctx->curveName)-1] = '\0';
    }

    WOLFPROV_LEAVE(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

#define WP_EC_ENCODING_NAMED_CURVE_STR "named_curve"
#define WP_EC_ENCODING_NAMED_CURVE_STR_LEN 11

/**
 * Sets the parameters into the ECC generation context object.
 *
 * @param [in, out] ctx     ECC generation context object.
 * @param [in]      params  Array of parameters and values.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_ecc_gen_set_params(wp_EccGenCtx* ctx, const OSSL_PARAM params[])
{
    int ok = 1;
    const OSSL_PARAM* p;

    WOLFPROV_ENTER(WP_LOG_COMP_ECC, "wp_ecc_gen_set_params");

    p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_USE_COFACTOR_ECDH);
    if ((p != NULL) && (!OSSL_PARAM_get_int(p, &ctx->cofactor))) {
        ok = 0;
    }
    if (ok && (!wp_params_get_utf8_string(params, OSSL_PKEY_PARAM_GROUP_NAME,
        ctx->curveName, sizeof(ctx->curveName)))) {
        ok = 0;
    }
    if (ok) {
        p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_EC_ENCODING);
        if (p != NULL) {
            if (p->data_type != OSSL_PARAM_UTF8_STRING) {
                ok = 0;
            }
            else if (p->data_size != WP_EC_ENCODING_NAMED_CURVE_STR_LEN) {
                ok = 0;
            }
            else if (XMEMCMP(p->data, WP_EC_ENCODING_NAMED_CURVE_STR,
                        p->data_size) != 0) {
                ok = 0;
            }
            if (!ok) {
                WOLFPROV_ERROR_MSG(WP_LOG_COMP_ECC,
                    "only named curve encoding supported");
            }
        }
    }

    WOLFPROV_LEAVE(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

/**
 * Generate ECC key pair using wolfSSL.
 *
 * @param [in, out] ctx    ECC generation context object.
 * @param [in]      cb     Progress callback. Unused.
 * @param [in]      cbArg  Argument to pass to callback. Unused.
 * @return  NULL on failure.
 * @return  ECC key object on success.
 */
static wp_Ecc* wp_ecc_gen(wp_EccGenCtx *ctx, OSSL_CALLBACK *cb, void *cbArg)
{
    wp_Ecc* ecc = NULL;

    (void)cb;
    (void)cbArg;

    WP_CHECK_FIPS_ALGO_PTR(WP_CAST_ALGO_ECDSA);
    WP_CHECK_FIPS_ALGO_PTR(WP_CAST_ALGO_ECDH);

    if (ctx->curveName[0] != '\0') {
        ecc = wp_ecc_new(ctx->provCtx);
    }
    if (ecc != NULL) {
        int ok = 1;
        int rc;

        if (!wp_ecc_map_group_name(ecc, ctx->curveName)) {
            ok = 0;
        }
        if (ok && ((ctx->selection & OSSL_KEYMGMT_SELECT_KEYPAIR) != 0)) {
            ok = wp_ecc_check_usage(ecc);
            if (ok) {
                /* Generate key pair with wolfSSL. */
                PRIVATE_KEY_UNLOCK();
            #if LIBWOLFSSL_VERSION_HEX >= 0x05000000
                rc = wc_ecc_make_key_ex2(&ecc->rng, (ecc->bits + 7) / 8,
                    &ecc->key, ecc->curveId, WC_ECC_FLAG_NONE);
            #else
                rc = wc_ecc_make_key_ex(&ecc->rng, (ecc->bits + 7) / 8,
                    &ecc->key, ecc->curveId);
            #endif
                PRIVATE_KEY_LOCK();
                if (rc != 0) {
                    WOLFPROV_MSG_DEBUG_RETCODE(WP_LOG_LEVEL_DEBUG, "wc_ecc_make_key_ex/wc_ecc_make_key_ex2", rc);
                    ok = 0;
                }
                else {
                    ecc->cofactor = ctx->cofactor;
                    ecc->hasPub = 1;
                    ecc->hasPriv = 1;
                }
            }
        }
        if (ok && ((ctx->selection & OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS) != 0)) {
            rc = wc_ecc_set_curve(&ecc->key, 0, ecc->curveId);
            if (rc != 0) {
                WOLFPROV_MSG_DEBUG_RETCODE(WP_LOG_LEVEL_DEBUG, "wc_ecc_set_curve", rc);
                ok = 0;
            }
        }
        if (!ok) {
            wp_ecc_free(ecc);
            ecc = NULL;
        }
    }

    return ecc;
}

/**
 * Dispose of the ECC generation context object.
 *
 * @param [in, out] ctx  ECC generation context object.
 */
static void wp_ecc_gen_cleanup(wp_EccGenCtx *ctx)
{
    OPENSSL_free(ctx);
}

/**
 * Return an array of supported settable parameters for the ECC gen context.
 *
 * @param [in] ctx      ECC generation context object. Unused.
 * @param [in] provCtx  Provider context object. Unused.
 * @return  Array of parameters with data type.
 */
static const OSSL_PARAM* wp_ecc_gen_settable_params(wp_EccGenCtx* ctx,
    WOLFPROV_CTX* provCtx)
{
    /**
     * Supported settable parameters for ECC generation context.
     */
    static OSSL_PARAM wp_ecc_gen_supported_settable_params[] = {
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, NULL, 0),
        OSSL_PARAM_int(OSSL_PKEY_PARAM_USE_COFACTOR_ECDH, NULL),
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_EC_ENCODING, NULL, 0),
        OSSL_PARAM_END
    };
    (void)ctx;
    (void)provCtx;
    return wp_ecc_gen_supported_settable_params;
}

/** Dispatch table for ECC key management. */
const OSSL_DISPATCH wp_ecc_keymgmt_functions[] = {
    /* ECC key. */
    { OSSL_FUNC_KEYMGMT_NEW,               (DFUNC)wp_ecc_new                  },
    { OSSL_FUNC_KEYMGMT_FREE,              (DFUNC)wp_ecc_free                 },
    { OSSL_FUNC_KEYMGMT_DUP,               (DFUNC)wp_ecc_dup                  },
    { OSSL_FUNC_KEYMGMT_LOAD,              (DFUNC)wp_ecc_load                 },
    { OSSL_FUNC_KEYMGMT_GET_PARAMS,        (DFUNC)wp_ecc_get_params           },
    { OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS,   (DFUNC)wp_ecc_gettable_params      },
    { OSSL_FUNC_KEYMGMT_SET_PARAMS,        (DFUNC)wp_ecc_set_params },
    { OSSL_FUNC_KEYMGMT_SETTABLE_PARAMS,   (DFUNC)wp_ecc_settable_params },
    { OSSL_FUNC_KEYMGMT_HAS,               (DFUNC)wp_ecc_has                  },
    { OSSL_FUNC_KEYMGMT_MATCH,             (DFUNC)wp_ecc_match                },
    { OSSL_FUNC_KEYMGMT_VALIDATE,          (DFUNC)wp_ecc_validate             },
    { OSSL_FUNC_KEYMGMT_IMPORT,            (DFUNC)wp_ecc_import               },
    { OSSL_FUNC_KEYMGMT_IMPORT_TYPES,      (DFUNC)wp_ecc_import_types         },
    { OSSL_FUNC_KEYMGMT_EXPORT,            (DFUNC)wp_ecc_export               },
    { OSSL_FUNC_KEYMGMT_EXPORT_TYPES,      (DFUNC)wp_ecc_export_types         },
    { OSSL_FUNC_KEYMGMT_QUERY_OPERATION_NAME,
                                           (DFUNC)wp_ecc_query_operation_name },
    /* ECC key generation. */
    { OSSL_FUNC_KEYMGMT_GEN_INIT,          (DFUNC)wp_ecc_gen_init             },
    { OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS,    (DFUNC)wp_ecc_gen_set_params       },
    { OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS,
                                           (DFUNC)wp_ecc_gen_settable_params  },
    { OSSL_FUNC_KEYMGMT_GEN,               (DFUNC)wp_ecc_gen                  },
    { OSSL_FUNC_KEYMGMT_GEN_CLEANUP,       (DFUNC)wp_ecc_gen_cleanup          },
    { OSSL_FUNC_KEYMGMT_GEN_SET_TEMPLATE,  (DFUNC)wp_ecc_gen_set_template     },
    { 0, NULL }
};


/*
 * ECC encoding/decoding.
 */

/**
 * Encode/decode ECC public/private key.
 */
typedef struct wp_EccEncDecCtx {
    /** Provider context - used when creating ECC key. */
    WOLFPROV_CTX* provCtx;
    /** Parts of key to export. */
    int selection;

    /** Supported format. */
    int format;
    /** Data format: DER or PEM. */
    int encoding;

    /** Cipher to use when encoding EncryptedPrivateKeyInfo. */
    int cipher;
    /** Name of cipher to use when encoding EncryptedPrivateKeyInfo. */
    const char* cipherName;
} wp_EccEncDecCtx;


/**
 * Create a new ECC encoder/decoder context.
 *
 * @param [in] provCtx   Provider context.
 * @param [in] format    Supported format.
 * @param [in] encoding  Data format.
 * @return  New ECC encoder/decoder context object on success.
 * @return  NULL on failure.
 */
static wp_EccEncDecCtx* wp_ecc_enc_dec_new(WOLFPROV_CTX* provCtx, int format,
    int encoding)
{
    wp_EccEncDecCtx *ctx = NULL;
    if (wolfssl_prov_is_running()) {
        ctx = (wp_EccEncDecCtx*)OPENSSL_zalloc(sizeof(wp_EccEncDecCtx));
    }
    if (ctx != NULL) {
        ctx->provCtx  = provCtx;
        ctx->format   = format;
        ctx->encoding = encoding;
    }
    return ctx;
}

/**
 * Dispose of ECC encoder/decoder context object.
 *
 * @param [in, out] ctx  ECC encoder/decoder context object.
 */
static void wp_ecc_enc_dec_free(wp_EccEncDecCtx* ctx)
{
    OPENSSL_free(ctx);
}

/**
 * Return the settable parameters for the ECC encoder/decoder context.
 *
 * @param [in] provCtx  Provider context. Unused.
 * @return  Array of parameters with data type.
 */
static const OSSL_PARAM* wp_ecc_enc_dec_settable_ctx_params(
    WOLFPROV_CTX* provCtx)
{
    static const OSSL_PARAM wp_ecc_enc_dec_supported_settables[] = {
        OSSL_PARAM_utf8_string(OSSL_ENCODER_PARAM_CIPHER, NULL, 0),
        OSSL_PARAM_utf8_string(OSSL_ENCODER_PARAM_PROPERTIES, NULL, 0),
        OSSL_PARAM_END,
    };

    (void)provCtx;
    return wp_ecc_enc_dec_supported_settables;
}

/**
 * Set the ECC encoder/decoder context parameters.
 *
 * @param [in, out] ctx     ECC encoder/decoder context object.
 * @param [in]      params  Array of parameters.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_ecc_enc_dec_set_ctx_params(wp_EccEncDecCtx* ctx,
    const OSSL_PARAM params[])
{
    int ok = 1;

    WOLFPROV_ENTER(WP_LOG_COMP_ECC, "wp_ecc_enc_dec_set_ctx_params");

    if (!wp_cipher_from_params(params, &ctx->cipher, &ctx->cipherName)) {
        ok = 0;
    }

    WOLFPROV_LEAVE(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

#if LIBWOLFSSL_VERSION_HEX < 0x05000000
/* List of OID sums to curve ids to lookup and compare with corresponding OIDs.
 */
static const struct {
    int oidSum;
    int curveId;
} wp_oid_sum_to_curve_id[] = {
    { ECC_SECP192R1_OID, ECC_SECP192R1 },
    { ECC_SECP224R1_OID, ECC_SECP224R1 },
    { ECC_SECP256R1_OID, ECC_SECP256R1 },
    { ECC_SECP384R1_OID, ECC_SECP384R1 },
    { ECC_SECP521R1_OID, ECC_SECP521R1 },
};
/* Size of array of oid sum to curve ids mappings. */
#define WP_OID_SUM_TO_CURVE_ID_SZ  \
    ((int)(sizeof(wp_oid_sum_to_curve_id) / sizeof(*wp_oid_sum_to_curve_id)))

/*
 * Get the curve id for the OID passed in.
 *
 * @param [in] oid  OID to identify.
 * @param [in] len  Length of OID data in bytes.
 * @return  ECC_CURVE_INVALID on failure.
 * @return  wolfSSL curve id on success.
 */
static int wp_ecc_get_curve_id_from_oid(unsigned char* oid, int len)
{
    int curveId = ECC_CURVE_INVALID;
    int i;

    for (i = 0; i < WP_OID_SUM_TO_CURVE_ID_SZ; i++) {
         const byte* wcOid;
         word32 wcOidSz;
         int rc;

         /* Get the OID for the OID sum. */
         rc = wc_ecc_get_oid(wp_oid_sum_to_curve_id[i].oidSum, &wcOid,
             &wcOidSz);
         if (rc < 0) {
             WOLFPROV_MSG_DEBUG_RETCODE(WP_LOG_LEVEL_DEBUG, "wc_ecc_get_oid", rc);
             break;
         }

         /* Compare retrieved OID with one passed in. */
         if ((len == (int)wcOidSz) && (XMEMCMP(oid, wcOid, len) == 0)) {
             curveId = wp_oid_sum_to_curve_id[i].curveId;
             break;
         }
    }

    return curveId;
}
#endif

/**
 * Decode the DER encoded ECC parameters into the ECC key object.
 *
 * @param [in, out] ecc   ECC key object.
 * @param [in]      data  DER encoding.
 * @param [in]      len   Length, in bytes, of DER encoding.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_ecc_decode_params(wp_Ecc* ecc, unsigned char* data, word32 len)
{
    int ok = 1;
    int rc;
    word32 oidLen;

    WOLFPROV_ENTER_SILENT(WP_LOG_COMP_ECC, WOLFPROV_FUNC_NAME);

    /* TODO: manually decoding as wolfSSL doesn't offer API to do this. */
    if (len < 3) {
        ok = 0;
    }
    if (ok && (data[0] != 0x06)) {
        WOLFPROV_MSG(WP_LOG_COMP_ECC, "Invalid data");
        ok = 0;
    }
    if (ok) {
        oidLen = data[1];
        if ((oidLen >= 0x80) || (oidLen + 2 > len)) {
            WOLFPROV_MSG(WP_LOG_COMP_ECC, "OID out of bounds");
            ok = 0;
        }
    }
    if (ok) {
    #if LIBWOLFSSL_VERSION_HEX >= 0x05000000
        ecc->curveId = wc_ecc_get_curve_id_from_oid(data + 2, oidLen);
    #else
        ecc->curveId = wp_ecc_get_curve_id_from_oid(data + 2, oidLen);
    #endif
        if (ecc->curveId == ECC_CURVE_INVALID) {
            WOLFPROV_MSG(WP_LOG_COMP_ECC, "Invalid curve");
            ok = 0;
        }
    }

    if (ok) {
        rc = wc_ecc_set_curve(&ecc->key, 0, ecc->curveId);
        if (rc != 0) {
            WOLFPROV_MSG_DEBUG_RETCODE(WP_LOG_LEVEL_DEBUG, "wc_ecc_set_curve", rc);
            ok = 0;
        }
    }
    if (ok && (!wp_ecc_set_bits(ecc))) {
        WOLFPROV_MSG(WP_LOG_COMP_ECC, "Can't set bits");
        ok = 0;
    }

    WOLFPROV_LEAVE_SILENT(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__),
        ok);
    return ok;
}

/**
 * Decode the DER encoded ECC parameters (OID) into the ECC key object.
 *
 * @param [in, out] ecc   ECC key object.
 * @param [in]      data  DER encoding of the parameters (OID).
 * @param [in]      len   Length, in bytes, of DER encoding.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_ecc_decode_x963_pub(wp_Ecc* ecc, unsigned char* data, word32 len)
{
    int ok = 1;
    int rc;

    WOLFPROV_ENTER_SILENT(WP_LOG_COMP_ECC, WOLFPROV_FUNC_NAME);

    rc = wc_ecc_import_x963((const byte *)data, len, &ecc->key);
    if (rc != 0) {
        ok = 0;
    }
    if (ok) {
        ecc->curveId = ecc->key.dp->id;
        ecc->hasPub = 1;
        /* Needs curveId set. */
        if (!wp_ecc_set_bits(ecc)) {
            ok = 0;
        }
    }

    WOLFPROV_LEAVE_SILENT(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__),
        ok);
    return ok;
}

/**
 * Decode the SubjectPublicInfo DER encoded ECC key into the ECC key object.
 *
 * @param [in, out] ecc   ECC key object.
 * @param [in]      data  DER encoding.
 * @param [in]      len   Length, in bytes, of DER encoding.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_ecc_decode_spki(wp_Ecc* ecc, unsigned char* data, word32 len)
{
    int ok = 1;
    int rc;
    word32 idx = 0;

    WOLFPROV_ENTER_SILENT(WP_LOG_COMP_ECC, WOLFPROV_FUNC_NAME);

    if (!wolfssl_prov_is_running()) {
        ok = 0;
    }
    if (ok) {
        rc = wc_EccPublicKeyDecode(data, &idx, &ecc->key, len);
        if (rc != 0) {
            ok = 0;
        }
    }
    if (ok) {
        ecc->curveId = ecc->key.dp->id;
        ecc->hasPub = 1;
        /* Needs curveId set. */
        if (!wp_ecc_set_bits(ecc)) {
            ok = 0;
        }
    }

    WOLFPROV_LEAVE_SILENT(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__),
        ok);
    return ok;
}

/**
 * Decode the PrivateKeyInfo DER encoded ECC key into the ECC key object.
 *
 * @param [in, out] ecc   ECC key object.
 * @param [in]      data  DER encoding.
 * @param [in]      len   Length, in bytes, of DER encoding.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_ecc_decode_pki(wp_Ecc* ecc, unsigned char* data, word32 len)
{
    int ok = 1;
    int rc;
    word32 idx = 0;

    WOLFPROV_ENTER_SILENT(WP_LOG_COMP_ECC, WOLFPROV_FUNC_NAME);

    if (!wolfssl_prov_is_running()) {
        ok = 0;
    }
    if (ok) {
        rc = wc_EccPrivateKeyDecode(data, &idx, &ecc->key, len);
        if (rc != 0) {
            ok = 0;
        }
    }
#if LIBWOLFSSL_VERSION_HEX < 0x05000000
    if (!ok) {
        idx = 0;
        rc = wc_GetPkcs8TraditionalOffset(data, &idx, len);
        if (rc >= 0) {
            rc = wc_EccPrivateKeyDecode(data, &idx, &ecc->key, len);
            if (rc == 0) {
                 ok = 1;
            }
        }
    }
#endif
    if (ok) {
        ecc->curveId = ecc->key.dp->id;
        ecc->hasPriv = 1;
        /* Needs curveId set. */
        if (!wp_ecc_set_bits(ecc)) {
            ok = 0;
        }

        /* Keys decoded from pki should always have public key */
        if (ecc->key.type == ECC_PRIVATEKEY_ONLY) {
#ifdef ECC_TIMING_RESISTANT
            (void)wc_ecc_make_pub_ex(&ecc->key, NULL, &ecc->rng);
#else
            (void)wc_ecc_make_pub_ex(&ecc->key, NULL, NULL);
#endif
        }
        ecc->hasPub = 1;
    }

    WOLFPROV_LEAVE_SILENT(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__),
        ok);
    return ok;
}

/**
 * Construct parameters from ECC key and pass off to callback.
 *
 * @param [in] ecc        ECC key object.
 * @param [in] dataCb     Callback to pass ECC key in parameters to.
 * @param [in] dataCbArg  Argument to pass to callback.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_ecc_dec_send_params(wp_Ecc* ecc, OSSL_CALLBACK *dataCb,
    void *dataCbArg)
{
    int ok = 1;

    OSSL_PARAM params[4];
    int object_type = OSSL_OBJECT_PKEY;

    WOLFPROV_ENTER(WP_LOG_COMP_ECC, "wp_ecc_dec_send_params");

    params[0] = OSSL_PARAM_construct_int(OSSL_OBJECT_PARAM_TYPE, &object_type);
    params[1] = OSSL_PARAM_construct_utf8_string(OSSL_OBJECT_PARAM_DATA_TYPE,
        (char*)"EC", 0);
    /* The address of the key object becomes the octet string pointer. */
    params[2] = OSSL_PARAM_construct_octet_string(OSSL_OBJECT_PARAM_REFERENCE,
        &ecc, sizeof(ecc));
    params[3] = OSSL_PARAM_construct_end();

    /* Callback to do something with ECC key object. */
    if (!dataCb(params, dataCbArg)) {
        ok = 0;
    }

    WOLFPROV_LEAVE(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

#ifdef WP_HAVE_PKCS8_ENC
/**
 * Decode an encrypted PKCS#8 DER ECC private key into the ECC key object.
 *
 * @param [in, out] ecc      ECC key object.
 * @param [in]      data     DER encoding (decrypted in place).
 * @param [in]      len      Length, in bytes, of DER encoding.
 * @param [in]      pwCb     Password callback.
 * @param [in]      pwCbArg  Argument to pass to password callback.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_ecc_decode_enc_pki(wp_Ecc* ecc, unsigned char* data, word32 len,
    OSSL_PASSPHRASE_CALLBACK* pwCb, void* pwCbArg)
{
    int ok = 1;

    WOLFPROV_ENTER_SILENT(WP_LOG_COMP_ECC, WOLFPROV_FUNC_NAME);

    if (!wolfssl_prov_is_running()) {
        ok = 0;
    }
    /* Decrypt the PBES2 EncryptedPrivateKeyInfo in place. */
    if (ok && (!wp_decrypt_key_pkcs8(data, &len, pwCb, pwCbArg))) {
        ok = 0;
    }
    if (ok) {
        /* Decode the recovered plaintext private key. */
        ok = wp_ecc_decode_pki(ecc, data, len);
    }

    WOLFPROV_LEAVE_SILENT(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__),
        ok);
    return ok;
}
#endif

/**
 * Decode the data in the core BIO.
 *
 * The format of the key must be the same as the decoder's format.
 *
 * @param [in, out] ctx        ECC encoder/decoder context object.
 * @param [in, out] cBio       Core BIO to read data from.
 * @param [in]      selection  Parts of key to export.
 * @param [in]      dataCb     Callback to pass ECC key in parameters to.
 * @param [in]      dataCbArg  Argument to pass to callback.
 * @param [in]      pwCb       Password callback.
 * @param [in]      pwCbArg    Argument to pass to password callback.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_ecc_decode(wp_EccEncDecCtx* ctx, OSSL_CORE_BIO *cBio,
    int selection, OSSL_CALLBACK *dataCb, void *dataCbArg,
    OSSL_PASSPHRASE_CALLBACK *pwCb, void *pwCbArg)
{
    int ok = 1;
    int decoded = 1;
    wp_Ecc* ecc = NULL;
    unsigned char* data = NULL;
    word32 len = 0;

    WOLFPROV_ENTER(WP_LOG_COMP_ECC, WOLFPROV_FUNC_NAME);

    (void)pwCb;
    (void)pwCbArg;

    ctx->selection = selection;

    if (ok && (!wp_read_der_bio(ctx->provCtx, cBio, &data, &len))) {
        ok = 0;
    }
#ifdef HAVE_FIPS
    if (ok && wp_decode_should_skip(FIPS_CAST_ECC_PRIMITIVE_Z, data, len,
            wp_ecc_decode_nids, WP_ECC_DECODE_NIDS_CNT)) {
        decoded = 0;
        ok = 0;
    }
#endif
    if (ok) {
        ecc = wp_ecc_new(ctx->provCtx);
        if (ecc == NULL) {
            ok = 0;
        }
    }
    if (ok && ((ctx->format == WP_ENC_FORMAT_TYPE_SPECIFIC) ||
               (ctx->format == WP_ENC_FORMAT_X9_62))) {
        if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0) {
            if (!wp_ecc_decode_pki(ecc, data, len)) {
                ok = 0;
                decoded = 0;
            }
        }
        else if (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) {
            if (!wp_ecc_decode_x963_pub(ecc, data, len)) {
                ok = 0;
                decoded = 0;
            }
        }
        else {
            if (!wp_ecc_decode_params(ecc, data, len)) {
                ok = 0;
                decoded = 0;
            }
        }
    }
    else if (ok && (ctx->format == WP_ENC_FORMAT_SPKI)) {
        if (!wp_ecc_decode_spki(ecc, data, len)) {
            ok = 0;
            decoded = 0;
        }
    }
    else if (ok && (ctx->format == WP_ENC_FORMAT_PKI)) {
        if (!wp_ecc_decode_pki(ecc, data, len)) {
#ifdef WP_HAVE_PKCS8_ENC
            if (!wp_ecc_decode_enc_pki(ecc, data, len, pwCb, pwCbArg))
#endif
            {
                ok = 0;
                decoded = 0;
            }
        }
    }

    OPENSSL_clear_free(data, len);

    if (ok && decoded && (!wp_ecc_dec_send_params(ecc, dataCb, dataCbArg))) {
        ok = 0;
    }

    if (!ok) {
        /* Callback takes key. */
        wp_ecc_free(ecc);
        if (!decoded) {
            ok = 1;
        }
    }
    WOLFPROV_LEAVE(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

/**
 * Get the Parameters encoding size for the key.
 *
 * @param [in]  ecc     ECC key object.
 * @param [out] keyLen  Length of encoding in bytes.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_ecc_encode_params_size(const wp_Ecc *ecc, size_t* keyLen)
{
    int ok = 1;
    word32 len = 0;

    WOLFPROV_ENTER(WP_LOG_COMP_ECC, "wp_ecc_encode_params_size");

    if (wc_ecc_get_oid(ecc->key.dp->oidSum, NULL, &len) <= 0) {
        ok = 0;
    }
    if (ok) {
        /* ASN.1 type, len and data. */
        *keyLen = len + 2;
    }

    WOLFPROV_LEAVE(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

/**
 * Encode the ECC key in a Parameters format.
 *
 * @param [in]      ecc      ECC key object.
 * @param [out]     keyData  Buffer to hold encoded data.
 * @param [in, out] keyLen   On in, length of buffer in bytes.
 *                           On out, length of encoding in bytes.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_ecc_encode_params(const wp_Ecc *ecc, unsigned char* keyData,
    size_t* keyLen)
{
    int ok = 1;
    word32 len;
    const byte *oid;

    WOLFPROV_ENTER(WP_LOG_COMP_ECC, "wp_ecc_encode_params");

    if (wc_ecc_get_oid(ecc->key.dp->oidSum, &oid, &len) <= 0) {
        ok = 0;
    }
    if (ok) {
        keyData[0] = 0x06;
        keyData[1] = len;
        XMEMCPY(keyData + 2, oid, len);
        *keyLen = len + 2;
    }

    WOLFPROV_LEAVE(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

/**
 * Get the public key encoding size.
 *
 * @param [in]  ecc     ECC key object.
 * @param [out] keyLen  Length of encoding in bytes.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_ecc_encode_pub_size(const wp_Ecc *ecc, size_t* keyLen)
{
    int ok = 1;
    int rc;
    word32 len;

    WOLFPROV_ENTER(WP_LOG_COMP_ECC, "wp_ecc_encode_pub_size");
    PRIVATE_KEY_UNLOCK();
    rc = wc_ecc_export_x963_ex((ecc_key*)&ecc->key, NULL, &len, 0);
    PRIVATE_KEY_LOCK();
    if (rc != LENGTH_ONLY_E) {
        WOLFPROV_MSG_DEBUG_RETCODE(WP_LOG_LEVEL_DEBUG, "wc_ecc_export_x963_ex", rc);
        ok = 0;
    }
    if (ok) {
        *keyLen = len;
    }

    WOLFPROV_LEAVE(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

/**
 * Encode the ECC public key.
 *
 * @param [in]      ecc      ECC key object.
 * @param [out]     keyData  Buffer to hold encoded data.
 * @param [in, out] keyLen   On in, length of buffer in bytes.
 *                           On out, length of encoding in bytes.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_ecc_encode_pub(const wp_Ecc *ecc, unsigned char* keyData,
    size_t* keyLen)
{
    int ok = 1;
    int rc;
    word32 len = (word32)*keyLen;

    WOLFPROV_ENTER(WP_LOG_COMP_ECC, "wp_ecc_encode_pub");

    PRIVATE_KEY_UNLOCK();
    rc = wc_ecc_export_x963_ex((ecc_key*)&ecc->key, keyData, &len, 0);
    PRIVATE_KEY_LOCK();
    if (rc != 0) {
        WOLFPROV_MSG_DEBUG_RETCODE(WP_LOG_LEVEL_DEBUG, "wc_ecc_export_x963_ex", rc);
        ok = 0;
    }
    if (ok) {
        *keyLen = len;
    }

    WOLFPROV_LEAVE(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

/**
 * Get the PKCS#8 encoding size for the key.
 *
 * @param [in]  ecc     ECC key object.
 * @param [out] keyLen  Length of encoding in bytes.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_ecc_encode_priv_size(const wp_Ecc *ecc, size_t* keyLen)
{
    int ok = 1;
#if LIBWOLFSSL_VERSION_HEX >= 0x05000000
    int rc;

    WOLFPROV_ENTER(WP_LOG_COMP_ECC, "wp_ecc_encode_priv_size");

    rc = wc_EccKeyDerSize((ecc_key*)&ecc->key, 1);
    if (rc <= 0) {
        ok = 0;
    }
    if (ok) {
        *keyLen = rc;
    }
#else
    int sz;

    sz = wc_ecc_size((ecc_key*)&ecc->key);
    if (sz == 0) {
        ok = 0;
    }
    if (ok) {
        /* TODO: better approximate! */
        *keyLen = sz * 3 + 20;
    }
#endif

    WOLFPROV_LEAVE(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

/**
 * Encode the ECC key in a PKCS#8 format.
 *
 * @param [in]      ecc      ECC key object.
 * @param [out]     keyData  Buffer to hold encoded data.
 * @param [in, out] keyLen   On in, length of buffer in bytes.
 *                           On out, length of encoding in bytes.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_ecc_encode_priv(const wp_Ecc *ecc, unsigned char* keyData,
    size_t* keyLen)
{
    int ok = 1;
    int rc;
    word32 len = (word32)*keyLen;

    WOLFPROV_ENTER(WP_LOG_COMP_ECC, "wp_ecc_encode_priv");

    PRIVATE_KEY_UNLOCK();
    rc = wc_EccKeyToDer((ecc_key*)&ecc->key, keyData, len);
    PRIVATE_KEY_LOCK();
    if (rc <= 0) {
        ok = 0;
    }
    if (ok) {
        *keyLen = rc;
    }

    WOLFPROV_LEAVE(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

/**
 * Get the SubjectPublicKeyInfo encoding size for the key.
 *
 * @param [in]  ecc     ECC key object.
 * @param [out] keyLen  Length of encoding in bytes.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_ecc_encode_spki_size(const wp_Ecc *ecc, size_t* keyLen)
{
    int ok = 1;
    int rc;

    WOLFPROV_ENTER(WP_LOG_COMP_ECC, "wp_ecc_encode_spki_size");

    rc = wc_EccPublicKeyDerSize((ecc_key*)&ecc->key, 1);
    if (rc < 0) {
        ok = 0;
    }
    if (ok) {
        *keyLen = rc;
    }

    WOLFPROV_LEAVE(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

/**
 * Encode the ECC key in a SubjectPublicKeyInfo format.
 *
 * @param [in]      ecc      ECC key object.
 * @param [out]     keyData  Buffer to hold encoded data.
 * @param [in, out] keyLen   On in, length of buffer in bytes.
 *                           On out, length of encoding in bytes.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_ecc_encode_spki(const wp_Ecc *ecc, unsigned char* keyData,
    size_t* keyLen)
{
    int ok = 1;
    int rc;
    word32 len = (word32)*keyLen;

    WOLFPROV_ENTER(WP_LOG_COMP_ECC, "wp_ecc_encode_spki");

    rc = wc_EccPublicKeyToDer((ecc_key*)&ecc->key, keyData, len, 1);
    if (rc <= 0) {
        ok = 0;
    }
    if (ok) {
        *keyLen = rc;
    }

    WOLFPROV_LEAVE(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

/**
 * Get the PKCS#8 encoding size for the key.
 *
 * @param [in]  ecc     ECC key object.
 * @param [out] keyLen  Length of encoding in bytes.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_ecc_encode_pki_size(const wp_Ecc *ecc, size_t* keyLen)
{
    int ok = 1;
    int rc;
    word32 len;

    WOLFPROV_ENTER(WP_LOG_COMP_ECC, "wp_ecc_encode_pki_size");

    PRIVATE_KEY_UNLOCK();
    rc = wc_EccKeyToPKCS8((ecc_key*)&ecc->key, NULL, &len);
    PRIVATE_KEY_LOCK();
    if (rc != LENGTH_ONLY_E) {
        ok = 0;
    }
    if (ok) {
        *keyLen = len;
    }

    WOLFPROV_LEAVE(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

/**
 * Encode the ECC key in a PKCS#8 format.
 *
 * @param [in]      ecc      ECC key object.
 * @param [out]     keyData  Buffer to hold encoded data.
 * @param [in, out] keyLen   On in, length of buffer in bytes.
 *                           On out, length of encoding in bytes.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_ecc_encode_pki(const wp_Ecc *ecc, unsigned char* keyData,
    size_t* keyLen)
{
    int ok = 1;
    int rc;
    word32 len = (word32)*keyLen;

    WOLFPROV_ENTER(WP_LOG_COMP_ECC, "wp_ecc_encode_pki");

    /* TODO: for older versions, curve is always included! */
    PRIVATE_KEY_UNLOCK();
    rc = wc_EccKeyToPKCS8((ecc_key*)&ecc->key, keyData, &len);
    PRIVATE_KEY_LOCK();
    if (rc <= 0) {
        ok = 0;
    }
    if (ok) {
        *keyLen = len;
    }

    WOLFPROV_LEAVE(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

#ifdef WP_HAVE_PKCS8_ENC
/**
 * Get the Encrypted PKCS#8 encoding size for the key.
 *
 * @param [in]  ecc     ECC key object.
 * @param [out] keyLen  Length of encoding in bytes.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_ecc_encode_epki_size(const wp_EccEncDecCtx* ctx,
    const wp_Ecc *ecc, size_t* keyLen)
{
    int ok = 1;
    int rc;
    word32 len;

    WOLFPROV_ENTER(WP_LOG_COMP_ECC, "wp_ecc_encode_epki_size");

    /* Get the plaintext PKCS #8 length. */
    PRIVATE_KEY_UNLOCK();
    rc = wc_EccKeyToPKCS8((ecc_key*)&ecc->key, NULL, &len);
    PRIVATE_KEY_LOCK();
    if (rc != LENGTH_ONLY_E) {
        ok = 0;
    }
    if (ok) {
        /* Get the size of the PBES2 EncryptedPrivateKeyInfo encoding. */
        ok = wp_encrypt_key_pkcs8_size(ctx->provCtx, ctx->cipher, len, keyLen);
    }

    WOLFPROV_LEAVE(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

/**
 * Encode the ECC key in a PBES2 EncryptedPrivateKeyInfo format.
 *
 * @param [in]      ctx         ECC encoder/decoder context object.
 * @param [in]      ecc         ECC key object.
 * @param [out]     keyData     Buffer to hold encoded data.
 * @param [in, out] keyLen      On in, length of buffer in bytes.
 *                              On out, length of encoding in bytes.
 * @param [in]      pwCb        Password callback.
 * @param [in]      pwCbArg     Argument to pass to password callback.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_ecc_encode_epki(const wp_EccEncDecCtx* ctx, const wp_Ecc *ecc,
    unsigned char* keyData, size_t* keyLen, OSSL_PASSPHRASE_CALLBACK *pwCb,
    void *pwCbArg)
{
    int ok = 1;
    int rc;
    word32 len = 0;
    byte* encodedKey = NULL;

    WOLFPROV_ENTER(WP_LOG_COMP_ECC, "wp_ecc_encode_epki");

    /* Determine the plaintext PKCS #8 length. */
    PRIVATE_KEY_UNLOCK();
    rc = wc_EccKeyToPKCS8((ecc_key*)&ecc->key, NULL, &len);
    PRIVATE_KEY_LOCK();
    if (rc != LENGTH_ONLY_E) {
        ok = 0;
    }
    if (ok) {
        /* Allocate the plaintext buffer - must differ from the output. */
        encodedKey = OPENSSL_malloc(len);
        if (encodedKey == NULL) {
            ok = 0;
        }
    }
    if (ok) {
        /* Encode the plaintext PKCS #8 key. */
        PRIVATE_KEY_UNLOCK();
        rc = wc_EccKeyToPKCS8((ecc_key*)&ecc->key, encodedKey, &len);
        PRIVATE_KEY_LOCK();
        if (rc <= 0) {
            ok = 0;
        }
    }
    if (ok) {
        /* Encrypt as a PBES2 EncryptedPrivateKeyInfo. */
        ok = wp_encrypt_key_pkcs8(ctx->provCtx, ctx->cipher, encodedKey, len,
            keyData, keyLen, pwCb, pwCbArg);
    }

    /* encodedKey holds the plaintext PKCS#8 private key before encryption. */
    if (encodedKey != NULL) {
        OPENSSL_clear_free(encodedKey, len);
    }

    WOLFPROV_LEAVE(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}
#endif

/**
 * Encode the ECC key.
 *
 * @param [in]      ctx        ECC encoder/decoder context object.
 * @param [in, out] cBio       Core BIO to write data to.
 * @param [in]      key        ECC key object.
 * @param [in]      params     Key parameters. Unused.
 * @param [in]      selection  Parts of key to encode. Unused.
 * @param [in]      pwCb       Password callback.
 * @param [in]      pwCbArg    Argument to pass to password callback.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_ecc_encode(wp_EccEncDecCtx* ctx, OSSL_CORE_BIO *cBio,
    const wp_Ecc *key, const OSSL_PARAM* params, int selection,
    OSSL_PASSPHRASE_CALLBACK *pwCb, void *pwCbArg)
{
    int ok = 1;
    int rc;
    BIO* out = wp_corebio_get_bio(ctx->provCtx, cBio);
    unsigned char* keyData = NULL;
    size_t keyLen;
    unsigned char* derData = NULL;
    size_t derLen = 0;
    unsigned char* pemData = NULL;
    size_t pemLen = 0;
    int pemType = PKCS8_PRIVATEKEY_TYPE;
    int private = 0;

    WOLFPROV_ENTER(WP_LOG_COMP_ECC, "wp_ecc_encode");

    (void)params;
    (void)pwCb;
    (void)pwCbArg;

    if (out == NULL) {
        ok = 0;
    }

    /* Traditional PEM encryption is not implemented, so refuse a cipher here
     * rather than write the private key in the clear. */
    if (ok && ((ctx->format == WP_ENC_FORMAT_TYPE_SPECIFIC) ||
               (ctx->format == WP_ENC_FORMAT_X9_62)) &&
            (ctx->cipherName != NULL) &&
            ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0)) {
        WOLFPROV_ERROR_MSG(WP_LOG_COMP_ECC,
            "encrypted traditional EC encoding is not supported");
        ok = 0;
    }

    if (ok && ((ctx->format == WP_ENC_FORMAT_TYPE_SPECIFIC) ||
               (ctx->format == WP_ENC_FORMAT_X9_62))) {
        if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) {
            private = 1;
            if (!wp_ecc_encode_priv_size(key, &derLen)) {
                ok = 0;
            }
        }
        else if (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) {
            if (!wp_ecc_encode_pub_size(key, &derLen)) {
                ok = 0;
            }
        }
        else if (selection & OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS) {
            if (!wp_ecc_encode_params_size(key, &derLen)) {
                ok = 0;
            }
        }
    }
    else if (ok && (ctx->format == WP_ENC_FORMAT_SPKI)) {
        if (!wp_ecc_encode_spki_size(key, &derLen)) {
            ok = 0;
        }
    }
    else if (ok && (ctx->format == WP_ENC_FORMAT_PKI)) {
        private = 1;
#ifdef WP_HAVE_PKCS8_ENC
        /* A cipher on a PrivateKeyInfo encoder selects the encrypted form. */
        if (ctx->cipherName != NULL) {
            if (!wp_ecc_encode_epki_size(ctx, key, &derLen)) {
                ok = 0;
            }
        }
        else
#endif
        if (!wp_ecc_encode_pki_size(key, &derLen)) {
            ok = 0;
        }
    }
#ifdef WP_HAVE_PKCS8_ENC
    else if (ok && (ctx->format == WP_ENC_FORMAT_EPKI)) {
        private = 1;
        if (!wp_ecc_encode_epki_size(ctx, key, &derLen)) {
            ok = 0;
        }
    }
#endif

    if (ok) {
        keyLen = derLen;
        keyData = derData = OPENSSL_malloc(derLen);
        if (derData == NULL) {
            ok = 0;
        }
    }

    if (ok && ((ctx->format == WP_ENC_FORMAT_TYPE_SPECIFIC) ||
               (ctx->format == WP_ENC_FORMAT_X9_62))) {
        if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) {
            pemType = ECC_PRIVATEKEY_TYPE;
            private = 1;
            if (!wp_ecc_encode_priv(key, derData, &derLen)) {
                ok = 0;
            }
        }
        else if (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) {
            pemType = PUBLICKEY_TYPE;
            if (!wp_ecc_encode_pub(key, derData, &derLen)) {
                ok = 0;
            }
        }
        else if (selection & OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS) {
            pemType = DH_PARAM_TYPE;
            if (!wp_ecc_encode_params(key, derData, &derLen)) {
                ok = 0;
            }
        }
    }
    else if (ok && (ctx->format == WP_ENC_FORMAT_SPKI)) {
        pemType = PUBLICKEY_TYPE;
        if (!wp_ecc_encode_spki(key, derData, &derLen)) {
            ok = 0;
        }
    }
    else if (ok && (ctx->format == WP_ENC_FORMAT_PKI)) {
        private = 1;
#ifdef WP_HAVE_PKCS8_ENC
        if (ctx->cipherName != NULL) {
            pemType = PKCS8_ENC_PRIVATEKEY_TYPE;
            if (!wp_ecc_encode_epki(ctx, key, derData, &derLen, pwCb,
                    pwCbArg)) {
                ok = 0;
            }
        }
        else
#endif
        if (!wp_ecc_encode_pki(key, derData, &derLen)) {
            ok = 0;
        }
    }
#ifdef WP_HAVE_PKCS8_ENC
    else if (ok && (ctx->format == WP_ENC_FORMAT_EPKI)) {
        private = 1;
        pemType = PKCS8_ENC_PRIVATEKEY_TYPE;
        if (!wp_ecc_encode_epki(ctx, key, derData, &derLen, pwCb, pwCbArg)) {
            ok = 0;
        }
    }
#endif

    if (ok && (ctx->encoding == WP_FORMAT_DER)) {
        keyLen = derLen;
    }
    else if (ok && (ctx->encoding == WP_FORMAT_PEM)) {
        rc = wc_DerToPemEx(derData, (word32)derLen, NULL, 0, NULL,
            pemType);
        if (rc <= 0) {
            ok = 0;
        }
        if (ok) {
            pemLen = rc;
            pemData = OPENSSL_malloc(pemLen);
            if (pemData == NULL) {
                ok = 0;
            }
        }
        if (ok) {
            rc = wc_DerToPemEx(derData, (word32)derLen, pemData, (word32)pemLen,
                NULL, pemType);
            if (rc <= 0) {
                ok = 0;
            }
        }
        if (ok) {
            keyLen = pemLen = rc;
            keyData = pemData;
        }
        if (ok && ((ctx->format == WP_ENC_FORMAT_TYPE_SPECIFIC) ||
               (ctx->format == WP_ENC_FORMAT_X9_62)) &&
               ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0) &&
               (selection & OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS)) {
            pemData[11] = 'E';
            pemData[12] = 'C';
            pemData[pemLen - 19] = 'E';
            pemData[pemLen - 18] = 'C';
        }
    }
    if (ok) {
        ok = wp_write_bio(out, keyData, keyLen);
    }

    if (private) {
        OPENSSL_clear_free(derData, derLen);
        OPENSSL_clear_free(pemData, pemLen);
    }
    else {
        OPENSSL_free(derData);
        OPENSSL_free(pemData);
    }
    BIO_free(out);
    WOLFPROV_LEAVE(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

/**
 * Export the ECC key object.
 *
 * @param [in] ctx          ECC encoder/decoder context object.
 * @param [in] ecc          ECC key object.
 * @param [in] size         Size of key object.
 * @param [in] exportCb     Callback to export key.
 * @param [in] exportCbArg  Argument to pass to callback.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_ecc_export_object(wp_EccEncDecCtx* ctx, wp_Ecc* ecc, size_t size,
    OSSL_CALLBACK *exportCb, void *exportCbArg)
{
    /* TODO: check size to ensure it really is a wc_Ecc object.  */
    (void)size;
    return wp_ecc_export(ecc, ctx->selection, exportCb, exportCbArg);
}

/**
 * Create an ECC key object and import the key data into it.
 *
 * @param [in] ctx        ECC encoder/decoder context object.
 * @param [in] selection  Parts of key to import.
 * @param [in] params     Array of parameters with key data.
 * @return  New ECC key object on success.
 * @return  NULL on failure.
 */
static wp_Ecc* wp_ecc_import_object(wp_EccEncDecCtx* ctx, int selection,
    const OSSL_PARAM params[])
{
    wp_Ecc* ecc = wp_ecc_new(ctx->provCtx);

    if ((ecc != NULL) && (!wp_ecc_import(ecc, selection, params))) {
        wp_ecc_free(ecc);
        ecc = NULL;
    }
    return ecc;
}

/*
 * ECC Type-Specific
 */

/**
 * Create a new ECC encoder/decoder context that handles decoding type-specific.
 *
 * @param [in] provCtx  Provider context.
 * @return  New ECC encoder/decoder context object on success.
 * @return  NULL on failure.
 */
static wp_EccEncDecCtx* wp_ecc_type_specific_dec_new(WOLFPROV_CTX* provCtx)
{
    return wp_ecc_enc_dec_new(provCtx, WP_ENC_FORMAT_TYPE_SPECIFIC, 0);
}

/**
 * Return whether the type-specific decoder/encoder handles the part of the key.
 *
 * @param [in] ctx        ECC encoder/decoder context object.
 * @param [in] selection  Parts of key to handle.
 * @return  1 when supported.
 * @return  0 when not supported.
 */
static int wp_ecc_type_specific_does_selection(WOLFPROV_CTX* provCtx,
    int selection)
{
    int ok;

    WOLFPROV_ENTER_SILENT(WP_LOG_COMP_ECC, WOLFPROV_FUNC_NAME);

    (void)provCtx;

    if (selection == 0) {
        ok = 1;
    }
    else {
        ok = (selection & OSSL_KEYMGMT_SELECT_ALL_PARAMETERS) != 0;
    }

    WOLFPROV_LEAVE_SILENT(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__),
        ok);
    return ok;
}

/**
 * Dispatch table for type-specific decoder.
 */
const OSSL_DISPATCH wp_ecc_type_specific_decoder_functions[] = {
    { OSSL_FUNC_DECODER_NEWCTX,         (DFUNC)wp_ecc_type_specific_dec_new   },
    { OSSL_FUNC_DECODER_FREECTX,        (DFUNC)wp_ecc_enc_dec_free            },
    { OSSL_FUNC_DECODER_DOES_SELECTION,
                                   (DFUNC)wp_ecc_type_specific_does_selection },
    { OSSL_FUNC_DECODER_DECODE,         (DFUNC)wp_ecc_decode                  },
    { OSSL_FUNC_DECODER_EXPORT_OBJECT,  (DFUNC)wp_ecc_export_object           },
    { 0, NULL }
};

/**
 * Create a new ECC encoder/decoder context that handles encoding params in DER.
 *
 * @param [in] provCtx  Provider context.
 * @return  New ECC encoder/decoder context object on success.
 * @return  NULL on failure.
 */
static wp_EccEncDecCtx* wp_ecc_type_specific_der_enc_new(WOLFPROV_CTX* provCtx)
{
    return wp_ecc_enc_dec_new(provCtx, WP_ENC_FORMAT_TYPE_SPECIFIC,
        WP_FORMAT_DER);
}

/**
 * Dispatch table for type-specific to DER encoder.
 */
const OSSL_DISPATCH wp_ecc_type_specific_der_encoder_functions[] = {
    { OSSL_FUNC_ENCODER_NEWCTX,    (DFUNC)wp_ecc_type_specific_der_enc_new    },
    { OSSL_FUNC_ENCODER_FREECTX,        (DFUNC)wp_ecc_enc_dec_free            },
    { OSSL_FUNC_ENCODER_SETTABLE_CTX_PARAMS,
                                   (DFUNC)wp_ecc_enc_dec_settable_ctx_params  },
    { OSSL_FUNC_ENCODER_SET_CTX_PARAMS, (DFUNC)wp_ecc_enc_dec_set_ctx_params  },
    { OSSL_FUNC_ENCODER_DOES_SELECTION,
                                   (DFUNC)wp_ecc_type_specific_does_selection },
    { OSSL_FUNC_ENCODER_ENCODE,         (DFUNC)wp_ecc_encode                  },
    { OSSL_FUNC_ENCODER_IMPORT_OBJECT,  (DFUNC)wp_ecc_import_object           },
    { OSSL_FUNC_ENCODER_FREE_OBJECT,    (DFUNC)wp_ecc_free                    },
    { 0, NULL }
};

/**
 * Create a new ECC encoder/decoder context that handles encoding t-s in PEM.
 *
 * @param [in] provCtx  Provider context.
 * @return  New ECC encoder/decoder context object on success.
 * @return  NULL on failure.
 */
static wp_EccEncDecCtx* wp_ecc_type_specific_pem_enc_new(WOLFPROV_CTX* provCtx)
{
    return wp_ecc_enc_dec_new(provCtx, WP_ENC_FORMAT_TYPE_SPECIFIC,
        WP_FORMAT_PEM);
}

/**
 * Dispatch table for type-specific to PEM encoder.
 */
const OSSL_DISPATCH wp_ecc_type_specific_pem_encoder_functions[] = {
    { OSSL_FUNC_ENCODER_NEWCTX,
                                   (DFUNC)wp_ecc_type_specific_pem_enc_new    },
    { OSSL_FUNC_ENCODER_FREECTX,        (DFUNC)wp_ecc_enc_dec_free            },
    { OSSL_FUNC_ENCODER_SETTABLE_CTX_PARAMS,
                                  (DFUNC)wp_ecc_enc_dec_settable_ctx_params   },
    { OSSL_FUNC_ENCODER_SET_CTX_PARAMS, (DFUNC)wp_ecc_enc_dec_set_ctx_params  },
    { OSSL_FUNC_ENCODER_DOES_SELECTION,
                                   (DFUNC)wp_ecc_type_specific_does_selection },
    { OSSL_FUNC_ENCODER_ENCODE,         (DFUNC)wp_ecc_encode                  },
    { OSSL_FUNC_ENCODER_IMPORT_OBJECT,  (DFUNC)wp_ecc_import_object           },
    { OSSL_FUNC_ENCODER_FREE_OBJECT,    (DFUNC)wp_ecc_free                    },
    { 0, NULL }
};

/*
 * ECC SubkectPublicKeyInfo
 */

/**
 * Create a new ECC encoder/decoder context that handles decoding SPKI.
 *
 * @param [in] provCtx  Provider context.
 * @return  New ECC encoder/decoder context object on success.
 * @return  NULL on failure.
 */
static wp_EccEncDecCtx* wp_ecc_spki_dec_new(WOLFPROV_CTX* provCtx)
{
    return wp_ecc_enc_dec_new(provCtx, WP_ENC_FORMAT_SPKI, 0);
}

/**
 * Return whether the SPKI decoder/encoder handles this part of the key.
 *
 * @param [in] ctx        ECC encoder/decoder context object.
 * @param [in] selection  Parts of key to handle.
 * @return  1 when supported.
 * @return  0 when not supported.
 */
static int wp_ecc_spki_does_selection(WOLFPROV_CTX* provCtx, int selection)
{
    int ok;

    WOLFPROV_ENTER_SILENT(WP_LOG_COMP_ECC, WOLFPROV_FUNC_NAME);

    (void)provCtx;

    if (selection == 0) {
        ok = 1;
    }
    else {
        ok = (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0;
    }

    WOLFPROV_LEAVE_SILENT(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__),
        ok);
    return ok;
}

/**
 * Dispatch table for SPKI decoder.
 */
const OSSL_DISPATCH wp_ecc_spki_decoder_functions[] = {
    { OSSL_FUNC_DECODER_NEWCTX,         (DFUNC)wp_ecc_spki_dec_new            },
    { OSSL_FUNC_DECODER_FREECTX,        (DFUNC)wp_ecc_enc_dec_free            },
    { OSSL_FUNC_DECODER_DOES_SELECTION, (DFUNC)wp_ecc_spki_does_selection     },
    { OSSL_FUNC_DECODER_DECODE,         (DFUNC)wp_ecc_decode                  },
    { OSSL_FUNC_DECODER_EXPORT_OBJECT,  (DFUNC)wp_ecc_export_object           },
    { 0, NULL }
};

/**
 * Create a new ECC encoder/decoder context that handles encoding SPKI in DER.
 *
 * @param [in] provCtx  Provider context.
 * @return  New ECC encoder/decoder context object on success.
 * @return  NULL on failure.
 */
static wp_EccEncDecCtx* wp_ecc_spki_der_enc_new(WOLFPROV_CTX* provCtx)
{
    return wp_ecc_enc_dec_new(provCtx, WP_ENC_FORMAT_SPKI, WP_FORMAT_DER);
}

/**
 * Dispatch table for SPKI to DER encoder.
 */
const OSSL_DISPATCH wp_ecc_spki_der_encoder_functions[] = {
    { OSSL_FUNC_ENCODER_NEWCTX,         (DFUNC)wp_ecc_spki_der_enc_new        },
    { OSSL_FUNC_ENCODER_FREECTX,        (DFUNC)wp_ecc_enc_dec_free            },
    { OSSL_FUNC_ENCODER_SETTABLE_CTX_PARAMS,
                                    (DFUNC)wp_ecc_enc_dec_settable_ctx_params },
    { OSSL_FUNC_ENCODER_SET_CTX_PARAMS, (DFUNC)wp_ecc_enc_dec_set_ctx_params  },
    { OSSL_FUNC_ENCODER_DOES_SELECTION, (DFUNC)wp_ecc_spki_does_selection     },
    { OSSL_FUNC_ENCODER_ENCODE,         (DFUNC)wp_ecc_encode                  },
    { OSSL_FUNC_ENCODER_IMPORT_OBJECT,  (DFUNC)wp_ecc_import_object           },
    { OSSL_FUNC_ENCODER_FREE_OBJECT,    (DFUNC)wp_ecc_free                    },
    { 0, NULL }
};

/**
 * Create a new ECC encoder/decoder context that handles encoding SPKI in PEM.
 *
 * @param [in] provCtx  Provider context.
 * @return  New ECC encoder/decoder context object on success.
 * @return  NULL on failure.
 */
static wp_EccEncDecCtx* wp_ecc_spki_pem_enc_new(WOLFPROV_CTX* provCtx)
{
    return wp_ecc_enc_dec_new(provCtx, WP_ENC_FORMAT_SPKI, WP_FORMAT_PEM);
}

/**
 * Dispatch table for SPKI to PEM encoder.
 */
const OSSL_DISPATCH wp_ecc_spki_pem_encoder_functions[] = {
    { OSSL_FUNC_ENCODER_NEWCTX,         (DFUNC)wp_ecc_spki_pem_enc_new        },
    { OSSL_FUNC_ENCODER_FREECTX,        (DFUNC)wp_ecc_enc_dec_free            },
    { OSSL_FUNC_ENCODER_SETTABLE_CTX_PARAMS,
                                    (DFUNC)wp_ecc_enc_dec_settable_ctx_params },
    { OSSL_FUNC_ENCODER_SET_CTX_PARAMS, (DFUNC)wp_ecc_enc_dec_set_ctx_params  },
    { OSSL_FUNC_ENCODER_DOES_SELECTION, (DFUNC)wp_ecc_spki_does_selection     },
    { OSSL_FUNC_ENCODER_ENCODE,         (DFUNC)wp_ecc_encode                  },
    { OSSL_FUNC_ENCODER_IMPORT_OBJECT,  (DFUNC)wp_ecc_import_object           },
    { OSSL_FUNC_ENCODER_FREE_OBJECT,    (DFUNC)wp_ecc_free                    },
    { 0, NULL }
};

/*
 * ECC PrivateKeyInfo
 */

/**
 * Create a new ECC encoder/decoder context that handles decoding PKI.
 *
 * @param [in] provCtx  Provider context.
 * @return  New ECC encoder/decoder context object on success.
 * @return  NULL on failure.
 */
static wp_EccEncDecCtx* wp_ecc_pki_dec_new(WOLFPROV_CTX* provCtx)
{
    return wp_ecc_enc_dec_new(provCtx, WP_ENC_FORMAT_PKI, 0);
}

/**
 * Return whether the PKI decoder/encoder handles this part of the key.
 *
 * @param [in] ctx        ECC encoder/decoder context object.
 * @param [in] selection  Parts of key to handle.
 * @return  1 when supported.
 * @return  0 when not supported.
 */
static int wp_ecc_pki_does_selection(WOLFPROV_CTX* provCtx, int selection)
{
    int ok;

    WOLFPROV_ENTER_SILENT(WP_LOG_COMP_ECC, WOLFPROV_FUNC_NAME);

    (void)provCtx;

    if (selection == 0) {
        ok = 1;
    }
    else {
        ok = (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0;
    }

    WOLFPROV_LEAVE_SILENT(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__),
        ok);
    return ok;
}

/**
 * Dispatch table for PKI decoder.
 */
const OSSL_DISPATCH wp_ecc_pki_decoder_functions[] = {
    { OSSL_FUNC_DECODER_NEWCTX,         (DFUNC)wp_ecc_pki_dec_new             },
    { OSSL_FUNC_DECODER_FREECTX,        (DFUNC)wp_ecc_enc_dec_free            },
    { OSSL_FUNC_DECODER_DOES_SELECTION, (DFUNC)wp_ecc_pki_does_selection      },
    { OSSL_FUNC_DECODER_DECODE,         (DFUNC)wp_ecc_decode                  },
    { OSSL_FUNC_DECODER_EXPORT_OBJECT,  (DFUNC)wp_ecc_export_object           },
    { 0, NULL }
};

/**
 * Create a new ECC encoder/decoder context that handles encoding PKI in DER.
 *
 * @param [in] provCtx  Provider context.
 * @return  New ECC encoder/decoder context object on success.
 * @return  NULL on failure.
 */
static wp_EccEncDecCtx* wp_ecc_pki_der_enc_new(WOLFPROV_CTX* provCtx)
{
    return wp_ecc_enc_dec_new(provCtx, WP_ENC_FORMAT_PKI, WP_FORMAT_DER);
}

/**
 * Dispatch table for PKI to DER encoder.
 */
const OSSL_DISPATCH wp_ecc_pki_der_encoder_functions[] = {
    { OSSL_FUNC_ENCODER_NEWCTX,         (DFUNC)wp_ecc_pki_der_enc_new         },
    { OSSL_FUNC_ENCODER_FREECTX,        (DFUNC)wp_ecc_enc_dec_free            },
    { OSSL_FUNC_ENCODER_SETTABLE_CTX_PARAMS,
                                    (DFUNC)wp_ecc_enc_dec_settable_ctx_params },
    { OSSL_FUNC_ENCODER_SET_CTX_PARAMS, (DFUNC)wp_ecc_enc_dec_set_ctx_params  },
    { OSSL_FUNC_ENCODER_DOES_SELECTION, (DFUNC)wp_ecc_pki_does_selection      },
    { OSSL_FUNC_ENCODER_ENCODE,         (DFUNC)wp_ecc_encode                  },
    { OSSL_FUNC_ENCODER_IMPORT_OBJECT,  (DFUNC)wp_ecc_import_object           },
    { OSSL_FUNC_ENCODER_FREE_OBJECT,    (DFUNC)wp_ecc_free                    },
    { 0, NULL }
};

/**
 * Create a new ECC encoder/decoder context that handles encoding PKI in PEM.
 *
 * @param [in] provCtx  Provider context.
 * @return  New ECC encoder/decoder context object on success.
 * @return  NULL on failure.
 */
static wp_EccEncDecCtx* wp_ecc_pki_pem_enc_new(WOLFPROV_CTX* provCtx)
{
    return wp_ecc_enc_dec_new(provCtx, WP_ENC_FORMAT_PKI, WP_FORMAT_PEM);
}

/**
 * Dispatch table for PKI to PEM encoder.
 */
const OSSL_DISPATCH wp_ecc_pki_pem_encoder_functions[] = {
    { OSSL_FUNC_ENCODER_NEWCTX,         (DFUNC)wp_ecc_pki_pem_enc_new         },
    { OSSL_FUNC_ENCODER_FREECTX,        (DFUNC)wp_ecc_enc_dec_free            },
    { OSSL_FUNC_ENCODER_SETTABLE_CTX_PARAMS,
                                    (DFUNC)wp_ecc_enc_dec_settable_ctx_params },
    { OSSL_FUNC_ENCODER_SET_CTX_PARAMS, (DFUNC)wp_ecc_enc_dec_set_ctx_params  },
    { OSSL_FUNC_ENCODER_DOES_SELECTION, (DFUNC)wp_ecc_pki_does_selection      },
    { OSSL_FUNC_ENCODER_ENCODE,         (DFUNC)wp_ecc_encode                  },
    { OSSL_FUNC_ENCODER_IMPORT_OBJECT,  (DFUNC)wp_ecc_import_object           },
    { OSSL_FUNC_ENCODER_FREE_OBJECT,    (DFUNC)wp_ecc_free                    },
    { 0, NULL }
};

/*
 * ECC EncryptedPrivateKeyInfo
 */

/**
 * Create a new ECC encoder/decoder context that handles encoding EPKI in DER.
 *
 * @param [in] provCtx  Provider context.
 * @return  New ECC encoder/decoder context object on success.
 * @return  NULL on failure.
 */
static wp_EccEncDecCtx* wp_ecc_epki_der_enc_new(WOLFPROV_CTX* provCtx)
{
    return wp_ecc_enc_dec_new(provCtx, WP_ENC_FORMAT_EPKI, WP_FORMAT_DER);
}

/**
 * Dispatch table for EPKI to DER encoder.
 */
const OSSL_DISPATCH wp_ecc_epki_der_encoder_functions[] = {
    { OSSL_FUNC_ENCODER_NEWCTX,         (DFUNC)wp_ecc_epki_der_enc_new        },
    { OSSL_FUNC_ENCODER_FREECTX,        (DFUNC)wp_ecc_enc_dec_free            },
    { OSSL_FUNC_ENCODER_SETTABLE_CTX_PARAMS,
                                    (DFUNC)wp_ecc_enc_dec_settable_ctx_params },
    { OSSL_FUNC_ENCODER_SET_CTX_PARAMS, (DFUNC)wp_ecc_enc_dec_set_ctx_params  },
    { OSSL_FUNC_ENCODER_DOES_SELECTION, (DFUNC)wp_ecc_pki_does_selection      },
    { OSSL_FUNC_ENCODER_ENCODE,         (DFUNC)wp_ecc_encode                  },
    { OSSL_FUNC_ENCODER_IMPORT_OBJECT,  (DFUNC)wp_ecc_import_object           },
    { OSSL_FUNC_ENCODER_FREE_OBJECT,    (DFUNC)wp_ecc_free                    },
    { 0, NULL }
};

/**
 * Create a new ECC encoder/decoder context that handles encoding EPKI in PEM.
 *
 * @param [in] provCtx  Provider context.
 * @return  New ECC encoder/decoder context object on success.
 * @return  NULL on failure.
 */
static wp_EccEncDecCtx* wp_ecc_epki_pem_enc_new(WOLFPROV_CTX* provCtx)
{
    return wp_ecc_enc_dec_new(provCtx, WP_ENC_FORMAT_EPKI, WP_FORMAT_PEM);
}

/**
 * Dispatch table for EPKI to PEM encoder.
 */
const OSSL_DISPATCH wp_ecc_epki_pem_encoder_functions[] = {
    { OSSL_FUNC_ENCODER_NEWCTX,         (DFUNC)wp_ecc_epki_pem_enc_new        },
    { OSSL_FUNC_ENCODER_FREECTX,        (DFUNC)wp_ecc_enc_dec_free            },
    { OSSL_FUNC_ENCODER_SETTABLE_CTX_PARAMS,
                                    (DFUNC)wp_ecc_enc_dec_settable_ctx_params },
    { OSSL_FUNC_ENCODER_SET_CTX_PARAMS, (DFUNC)wp_ecc_enc_dec_set_ctx_params  },
    { OSSL_FUNC_ENCODER_DOES_SELECTION, (DFUNC)wp_ecc_pki_does_selection      },
    { OSSL_FUNC_ENCODER_ENCODE,         (DFUNC)wp_ecc_encode                  },
    { OSSL_FUNC_ENCODER_IMPORT_OBJECT,  (DFUNC)wp_ecc_import_object           },
    { OSSL_FUNC_ENCODER_FREE_OBJECT,    (DFUNC)wp_ecc_free                    },
    { 0, NULL }
};

/*
 * ECC X9.62
 */

/**
 * Create a new ECC encoder/decoder context that handles decoding X9.62.
 *
 * @param [in] provCtx  Provider context.
 * @return  New ECC encoder/decoder context object on success.
 * @return  NULL on failure.
 */
static wp_EccEncDecCtx* wp_ecc_x9_62_dec_new(WOLFPROV_CTX* provCtx)
{
    return wp_ecc_enc_dec_new(provCtx, WP_ENC_FORMAT_X9_62, 0);
}

/**
 * Return whether the X9.62 decoder/encoder handles the part of the key.
 *
 * @param [in] ctx        ECC encoder/decoder context object.
 * @param [in] selection  Parts of key to handle.
 * @return  1 when supported.
 * @return  0 when not supported.
 */
static int wp_ecc_x9_62_does_selection(WOLFPROV_CTX* provCtx,
    int selection)
{
    int ok;

    WOLFPROV_ENTER_SILENT(WP_LOG_COMP_ECC, WOLFPROV_FUNC_NAME);

    (void)provCtx;

    if (selection == 0) {
        ok = 1;
    }
    else {
        ok = (selection & (OSSL_KEYMGMT_SELECT_ALL_PARAMETERS |
                           OSSL_KEYMGMT_SELECT_PRIVATE_KEY)) != 0;
    }

    WOLFPROV_LEAVE_SILENT(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__),
        ok);
    return ok;
}

/**
 * Dispatch table for x9_62 decoder.
 */
const OSSL_DISPATCH wp_ecc_x9_62_decoder_functions[] = {
    { OSSL_FUNC_DECODER_NEWCTX,         (DFUNC)wp_ecc_x9_62_dec_new           },
    { OSSL_FUNC_DECODER_FREECTX,        (DFUNC)wp_ecc_enc_dec_free            },
    { OSSL_FUNC_DECODER_DOES_SELECTION,
                                        (DFUNC)wp_ecc_x9_62_does_selection    },
    { OSSL_FUNC_DECODER_DECODE,         (DFUNC)wp_ecc_decode                  },
    { OSSL_FUNC_DECODER_EXPORT_OBJECT,  (DFUNC)wp_ecc_export_object           },
    { 0, NULL }
};

/**
 * Create a new ECC encoder/decoder context that handles encoding params in DER.
 *
 * @param [in] provCtx  Provider context.
 * @return  New ECC encoder/decoder context object on success.
 * @return  NULL on failure.
 */
static wp_EccEncDecCtx* wp_ecc_x9_62_der_enc_new(WOLFPROV_CTX* provCtx)
{
    return wp_ecc_enc_dec_new(provCtx, WP_ENC_FORMAT_X9_62, WP_FORMAT_DER);
}

/**
 * Dispatch table for X9.62 to DER encoder.
 */
const OSSL_DISPATCH wp_ecc_x9_62_der_encoder_functions[] = {
    { OSSL_FUNC_ENCODER_NEWCTX,         (DFUNC)wp_ecc_x9_62_der_enc_new       },
    { OSSL_FUNC_ENCODER_FREECTX,        (DFUNC)wp_ecc_enc_dec_free            },
    { OSSL_FUNC_ENCODER_SETTABLE_CTX_PARAMS,
                                   (DFUNC)wp_ecc_enc_dec_settable_ctx_params  },
    { OSSL_FUNC_ENCODER_SET_CTX_PARAMS, (DFUNC)wp_ecc_enc_dec_set_ctx_params  },
    { OSSL_FUNC_ENCODER_DOES_SELECTION,
                                        (DFUNC)wp_ecc_x9_62_does_selection    },
    { OSSL_FUNC_ENCODER_ENCODE,         (DFUNC)wp_ecc_encode                  },
    { OSSL_FUNC_ENCODER_IMPORT_OBJECT,  (DFUNC)wp_ecc_import_object           },
    { OSSL_FUNC_ENCODER_FREE_OBJECT,    (DFUNC)wp_ecc_free                    },
    { 0, NULL }
};

/**
 * Create a new ECC encoder/decoder context that handles encoding X9.62 in PEM.
 *
 * @param [in] provCtx  Provider context.
 * @return  New ECC encoder/decoder context object on success.
 * @return  NULL on failure.
 */
static wp_EccEncDecCtx* wp_ecc_x9_62_pem_enc_new(WOLFPROV_CTX* provCtx)
{
    return wp_ecc_enc_dec_new(provCtx, WP_ENC_FORMAT_X9_62, WP_FORMAT_PEM);
}

/**
 * Dispatch table for X9.62 to PEM encoder.
 */
const OSSL_DISPATCH wp_ecc_x9_62_pem_encoder_functions[] = {
    { OSSL_FUNC_ENCODER_NEWCTX,
                                        (DFUNC)wp_ecc_x9_62_pem_enc_new       },
    { OSSL_FUNC_ENCODER_FREECTX,        (DFUNC)wp_ecc_enc_dec_free            },
    { OSSL_FUNC_ENCODER_SETTABLE_CTX_PARAMS,
                                  (DFUNC)wp_ecc_enc_dec_settable_ctx_params   },
    { OSSL_FUNC_ENCODER_SET_CTX_PARAMS, (DFUNC)wp_ecc_enc_dec_set_ctx_params  },
    { OSSL_FUNC_ENCODER_DOES_SELECTION,
                                        (DFUNC)wp_ecc_x9_62_does_selection    },
    { OSSL_FUNC_ENCODER_ENCODE,         (DFUNC)wp_ecc_encode                  },
    { OSSL_FUNC_ENCODER_IMPORT_OBJECT,  (DFUNC)wp_ecc_import_object           },
    { OSSL_FUNC_ENCODER_FREE_OBJECT,    (DFUNC)wp_ecc_free                    },
    { 0, NULL }
};

/*
 * ECC Text Encoder
 */

/**
 * Create a new ECC text encoder context.
 *
 * @param [in] provCtx  Provider context.
 * @return  New ECC encoder/decoder context object on success.
 * @return  NULL on failure.
 */
static wp_EccEncDecCtx* wp_ecc_text_enc_new(WOLFPROV_CTX* provCtx)
{
    return wp_ecc_enc_dec_new(provCtx, WP_ENC_FORMAT_TEXT, WP_FORMAT_TEXT);
}

/**
 * Return whether the ECC text encoder handles this part of the key.
 *
 * @param [in] provCtx   Provider context. Unused.
 * @param [in] selection Parts of key to handle.
 * @return  1 when supported.
 * @return  0 when not supported.
 */
static int wp_ecc_text_enc_does_selection(WOLFPROV_CTX* provCtx, int selection)
{
    int ok;

    (void)provCtx;

    /* Text encoder supports both public and private key parts */
    if (selection == 0) {
        ok = 1;
    }
    else {
        ok = ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0) ||
             ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0);
    }

    return ok;
}

/**
 * Get the NIST curve name for the given curve ID.
 *
 * @param [in] curveId  wolfSSL curve identifier.
 * @return  NIST curve name string on success.
 * @return  NULL if not a NIST curve.
 */
static const char* wp_ecc_get_nist_curve_name(int curveId)
{
    const char* name = NULL;

    switch (curveId) {
        case ECC_SECP192R1:
            name = "P-192";
            break;
        case ECC_SECP224R1:
            name = "P-224";
            break;
        case ECC_SECP256R1:
            name = "P-256";
            break;
        case ECC_SECP384R1:
            name = "P-384";
            break;
        case ECC_SECP521R1:
            name = "P-521";
            break;
        default:
            break;
    }

    return name;
}

/** Number of bytes per line when printing labeled hex data (matches OpenSSL) */
#define WP_ECC_TEXT_PRINT_WIDTH    16

/**
 * Print a labeled buffer in hex format matching OpenSSL's output.
 *
 * Format:
 *   label:
 *       xx:xx:xx:xx:xx:xx:xx:xx:xx:xx:xx:xx:xx:xx:xx:
 *       xx:xx:xx:xx:xx
 *
 * @param [in] out    BIO to write output to.
 * @param [in] label  Label string to print before the hex data.
 * @param [in] buf    Buffer containing data to print.
 * @param [in] bufLen Length of buffer in bytes.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_ecc_encode_text_labeled_buf(BIO* out, const char* label,
    const unsigned char* buf, size_t bufLen)
{
    int ok = 1;
    size_t i;

    if (BIO_printf(out, "%s\n", label) <= 0) {
        ok = 0;
    }

    for (i = 0; ok && (i < bufLen); i++) {
        if ((i % WP_ECC_TEXT_PRINT_WIDTH) == 0) {
            if (i > 0 && BIO_printf(out, "\n") <= 0) {
                ok = 0;
                break;
            }
            if (BIO_printf(out, "    ") <= 0) {
                ok = 0;
                break;
            }
        }

        if (BIO_printf(out, "%02x%s", buf[i],
                (i == bufLen - 1) ? "" : ":") <= 0) {
            ok = 0;
            break;
        }
    }

    if (ok && BIO_printf(out, "\n") <= 0) {
        ok = 0;
    }

    return ok;
}

/**
 * Encode the ECC key in text format.
 *
 * @param [in]      ctx        ECC encoder/decoder context object.
 * @param [in, out] cBio       Core BIO to write data to.
 * @param [in]      key        ECC key object.
 * @param [in]      params     Key parameters. Unused.
 * @param [in]      selection  Parts of key to encode.
 * @param [in]      pwCb       Password callback. Unused.
 * @param [in]      pwCbArg    Argument to pass to password callback. Unused.
 * @return  1 on success.
 * @return  0 on failure.
 */
static int wp_ecc_encode_text(wp_EccEncDecCtx* ctx, OSSL_CORE_BIO* cBio,
    const wp_Ecc* key, const OSSL_PARAM* params, int selection,
    OSSL_PASSPHRASE_CALLBACK* pwCb, void* pwCbArg)
{
    int ok = 1;
    BIO* out = wp_corebio_get_bio(ctx->provCtx, cBio);
    int hasPriv = (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0;
    int hasPub = (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0;
    unsigned char* privBuf = NULL;
    word32 privLen = 0;
    unsigned char* pubBuf = NULL;
    word32 pubLen = 0;
    const char* curveName = NULL;
    const char* nistName = NULL;
    int rc;

    WOLFPROV_ENTER(WP_LOG_COMP_ECC, "wp_ecc_encode_text");

    (void)params;
    (void)pwCb;
    (void)pwCbArg;

    if (!wolfssl_prov_is_running()) {
        ok = 0;
    }

    if (ok && (out == NULL)) {
        ok = 0;
    }

    /* Print header line */
    if (ok) {
        if (hasPriv) {
            if (BIO_printf(out, "Private-Key: (%d bit)\n", key->bits) <= 0) {
                ok = 0;
            }
        }
        else if (hasPub) {
            if (BIO_printf(out, "Public-Key: (%d bit)\n", key->bits) <= 0) {
                ok = 0;
            }
        }
    }

    /* Export and print private key if present */
    if (ok && hasPriv && key->hasPriv) {
        mp_int* priv;
#if (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5,3)) && \
    LIBWOLFSSL_VERSION_HEX >= 0x05006002
        priv = wc_ecc_key_get_priv((ecc_key*)&key->key);
#else
        priv = (mp_int*)&key->key.k;
#endif
        privLen = (word32)mp_unsigned_bin_size(priv);
        if (privLen > 0) {
            privBuf = (unsigned char*)OPENSSL_malloc(privLen);
            if (privBuf == NULL) {
                ok = 0;
            }
            else if (mp_to_unsigned_bin(priv, privBuf) != MP_OKAY) {
                ok = 0;
            }
            else {
                ok = wp_ecc_encode_text_labeled_buf(out, "priv:", privBuf,
                    privLen);
            }
        }
    }

    /* Export and print public key if present */
    if (ok && (hasPriv || hasPub) && key->hasPub) {
        /* Get size first */
        PRIVATE_KEY_UNLOCK();
        rc = wc_ecc_export_x963_ex((ecc_key*)&key->key, NULL, &pubLen, 0);
        PRIVATE_KEY_LOCK();
        if (rc != LENGTH_ONLY_E) {
            ok = 0;
        }
        else {
            pubBuf = (unsigned char*)OPENSSL_malloc(pubLen);
            if (pubBuf == NULL) {
                ok = 0;
            }
            else {
                PRIVATE_KEY_UNLOCK();
                rc = wc_ecc_export_x963_ex((ecc_key*)&key->key, pubBuf,
                    &pubLen, 0);
                PRIVATE_KEY_LOCK();
                if (rc != 0) {
                    ok = 0;
                }
                else {
                    ok = wp_ecc_encode_text_labeled_buf(out, "pub:", pubBuf,
                        pubLen);
                }
            }
        }
    }

    /* Print ASN1 OID (curve short name) */
    if (ok) {
        curveName = wp_ecc_get_group_name((wp_Ecc*)key);
        if (curveName != NULL) {
            if (BIO_printf(out, "ASN1 OID: %s\n", curveName) <= 0) {
                ok = 0;
            }
        }
    }

    /* Print NIST CURVE name if applicable */
    if (ok) {
        nistName = wp_ecc_get_nist_curve_name(key->curveId);
        if (nistName != NULL) {
            if (BIO_printf(out, "NIST CURVE: %s\n", nistName) <= 0) {
                ok = 0;
            }
        }
    }

    /* Clean up */
    if (privBuf != NULL) {
        OPENSSL_clear_free(privBuf, privLen);
    }
    OPENSSL_free(pubBuf);
    BIO_free(out);

    WOLFPROV_LEAVE(WP_LOG_COMP_ECC, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__),
        ok);
    return ok;
}

/**
 * Dispatch table for ECC text encoder.
 */
const OSSL_DISPATCH wp_ecc_text_encoder_functions[] = {
    { OSSL_FUNC_ENCODER_NEWCTX,         (DFUNC)wp_ecc_text_enc_new            },
    { OSSL_FUNC_ENCODER_FREECTX,        (DFUNC)wp_ecc_enc_dec_free            },
    { OSSL_FUNC_ENCODER_DOES_SELECTION,
                                     (DFUNC)wp_ecc_text_enc_does_selection    },
    { OSSL_FUNC_ENCODER_ENCODE,         (DFUNC)wp_ecc_encode_text             },
    { 0, NULL }
};

#endif /* WP_HAVE_ECC */
