/* wp_tls_capa.c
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
#include <stdio.h>
#include <openssl/opensslconf.h>
#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/prov_ssl.h>

#include <wolfprovider/settings.h>
#include <wolfprovider/wp_logging.h>
#include "wolfprovider/internal.h"


/** Constants associated with TLS groups for parameters. */
typedef struct wp_tls_group_consts {
    unsigned int id;       /** TLS group ID. */
    unsigned int secBits;  /** #Bits of security. */
    int minTls;            /** Minimum TLS version, -1 not supported. */
    int maxTls;            /** Maximum TLS version (or 0 for all). */
    int minDtls;           /** Minimum DTLS version, -1 not supported. */
    int maxDtls;           /** Maximum DTLS version (or 0 for all). */
    int isKem;             /** 1 when the group is a KEM (e.g. ML-KEM). */
} wp_tls_group_consts;

#define WP_TLS_12_DOWN      TLS1_VERSION  , TLS1_2_VERSION
#define WP_TLS_10_UP        TLS1_VERSION  , 0
#define WP_TLS_13_UP        TLS1_3_VERSION, 0

#define WP_DTLS_12_DOWN     DTLS1_VERSION  , DTLS1_2_VERSION
#define WP_DTLS_10_UP       DTLS1_VERSION  , 0
#define WP_DTLS_NONE        -1             , -1

/** List of group constants. */
static const wp_tls_group_consts wp_group_const_list[35] = {
    { WOLFSSL_ECC_SECP192R1      ,  80, WP_TLS_12_DOWN, WP_DTLS_12_DOWN, 0 },
    { WOLFSSL_ECC_SECP224R1      , 112, WP_TLS_12_DOWN, WP_DTLS_12_DOWN, 0 },
    { WOLFSSL_ECC_SECP256R1      , 128, WP_TLS_10_UP  , WP_DTLS_10_UP  , 0 },
    { WOLFSSL_ECC_SECP384R1      , 192, WP_TLS_10_UP  , WP_DTLS_10_UP  , 0 },
    { WOLFSSL_ECC_SECP521R1      , 256, WP_TLS_10_UP  , WP_DTLS_10_UP  , 0 },
    { WOLFSSL_ECC_BRAINPOOLP256R1, 128, WP_TLS_12_DOWN, WP_DTLS_12_DOWN, 0 },
    { WOLFSSL_ECC_BRAINPOOLP384R1, 192, WP_TLS_12_DOWN, WP_DTLS_12_DOWN, 0 },
    { WOLFSSL_ECC_BRAINPOOLP512R1, 256, WP_TLS_12_DOWN, WP_DTLS_12_DOWN, 0 },
    { WOLFSSL_ECC_X25519         , 128, WP_TLS_10_UP  , WP_DTLS_10_UP  , 0 },
    { WOLFSSL_ECC_X448           , 224, WP_TLS_10_UP  , WP_DTLS_10_UP  , 0 },
    { WOLFSSL_FFDHE_2048         , 112, WP_TLS_13_UP  , WP_DTLS_NONE   , 0 },
    { WOLFSSL_FFDHE_3072         , 128, WP_TLS_13_UP  , WP_DTLS_NONE   , 0 },
    { WOLFSSL_FFDHE_4096         , 128, WP_TLS_13_UP  , WP_DTLS_NONE   , 0 },
    { WOLFSSL_FFDHE_6144         , 128, WP_TLS_13_UP  , WP_DTLS_NONE   , 0 },
    { WOLFSSL_FFDHE_8192         , 192, WP_TLS_13_UP  , WP_DTLS_NONE   , 0 },
#ifdef WP_HAVE_MLKEM
    /* Pure ML-KEM (FIPS 203) groups, by IANA codepoint (512/513/514).
     * TLS 1.3 only and flagged as KEMs. */
    { 512                        , 128, WP_TLS_13_UP  , WP_DTLS_NONE, 1 },
    { 513                        , 192, WP_TLS_13_UP  , WP_DTLS_NONE, 1 },
    { 514                        , 256, WP_TLS_13_UP  , WP_DTLS_NONE, 1 },
    /* Hybrid PQC groups, by IANA codepoint. TLS 1.3 only, flagged as KEMs. */
    { 4588                       , 192, WP_TLS_13_UP  , WP_DTLS_NONE, 1 },
    { 4587                       , 192, WP_TLS_13_UP  , WP_DTLS_NONE, 1 },
    { 4589                       , 256, WP_TLS_13_UP  , WP_DTLS_NONE, 1 },
#endif
};

/** Parameters for a group. Index references constant list. */
#define WP_TLS_GROUP_ENTRY(tlsName, internalName, idx, alg, algSz)             \
    {                                                                          \
        OSSL_PARAM_utf8_string(OSSL_CAPABILITY_TLS_GROUP_NAME,                 \
            (char*)tlsName, sizeof(tlsName)),                                  \
        OSSL_PARAM_utf8_string(OSSL_CAPABILITY_TLS_GROUP_NAME_INTERNAL,        \
            (char*)internalName, sizeof(internalName)),                        \
        OSSL_PARAM_utf8_string(OSSL_CAPABILITY_TLS_GROUP_ALG,                  \
            (char*)alg, algSz),                                                \
        OSSL_PARAM_uint(OSSL_CAPABILITY_TLS_GROUP_ID,                          \
            (unsigned int *)&wp_group_const_list[idx].id),                     \
        OSSL_PARAM_uint(OSSL_CAPABILITY_TLS_GROUP_SECURITY_BITS,               \
            (unsigned int *)&wp_group_const_list[idx].secBits),                \
        OSSL_PARAM_int(OSSL_CAPABILITY_TLS_GROUP_MIN_TLS,                      \
            (int *)&wp_group_const_list[idx].minTls),                          \
        OSSL_PARAM_int(OSSL_CAPABILITY_TLS_GROUP_MAX_TLS,                      \
            (int *)&wp_group_const_list[idx].maxTls),                          \
        OSSL_PARAM_int(OSSL_CAPABILITY_TLS_GROUP_MIN_DTLS,                     \
            (int *)&wp_group_const_list[idx].minDtls),                         \
        OSSL_PARAM_int(OSSL_CAPABILITY_TLS_GROUP_MAX_DTLS,                     \
            (int *)&wp_group_const_list[idx].maxDtls),                         \
        OSSL_PARAM_int(OSSL_CAPABILITY_TLS_GROUP_IS_KEM,                       \
            (int *)&wp_group_const_list[idx].isKem),                           \
        OSSL_PARAM_END                                                         \
    }

/** Parameters for an EC group. Index references constant list. */
#define WP_TLS_GROUP_ENTRY_EC(tlsName, internalName, idx)                      \
    WP_TLS_GROUP_ENTRY(tlsName, internalName, idx, "EC", 3)

/** Parameters for a pure ML-KEM group. The alg name matches the keymgmt/KEM
 * wolfProvider registers (ML-KEM-512/768/1024). */
#define WP_TLS_GROUP_ENTRY_MLKEM(tlsName, idx, alg)                            \
    WP_TLS_GROUP_ENTRY(tlsName, alg, idx, alg, sizeof(alg))

/** Parameters for a hybrid ML-KEM group. The alg name matches the keymgmt/KEM
 * wolfProvider registers (X25519MLKEM768, etc.). */
#define WP_TLS_GROUP_ENTRY_MLX(name, idx)                                      \
    WP_TLS_GROUP_ENTRY(name, name, idx, name, sizeof(name))

/** Parameters for an X25519 group. Index references constant list. */
#define WP_TLS_GROUP_ENTRY_X25519(tlsName, internalName, idx)                  \
    WP_TLS_GROUP_ENTRY(tlsName, internalName, idx, "X25519", 7)

/** Parameters for an X448 group. Index references constant list. */
#define WP_TLS_GROUP_ENTRY_X448(tlsName, internalName, idx)                    \
    WP_TLS_GROUP_ENTRY(tlsName, internalName, idx, "X448", 5)

/** Parameters for a DH group. Index references constant list. */
#define WP_TLS_GROUP_ENTRY_DH(tlsName, internalName, idx)                      \
    WP_TLS_GROUP_ENTRY(tlsName, internalName, idx, "DH", 3)

/** List of parameters for TLS groups. */
static const OSSL_PARAM wp_param_group_list[][11] = {
#if defined(WP_HAVE_EC_P192) && !defined(HAVE_FIPS) && \
    !defined(HAVE_FIPS_VERSION)
    WP_TLS_GROUP_ENTRY_EC(    "secp192r1"      , "prime192v1"     , 0 ),
    WP_TLS_GROUP_ENTRY_EC(    "P-192"          , "prime192v1"     , 0 ),
#endif
    WP_TLS_GROUP_ENTRY_EC(    "secp224r1"      , "secp224r1"      , 1 ),
    WP_TLS_GROUP_ENTRY_EC(    "P-224"          , "secp224r1"      , 1 ),
    WP_TLS_GROUP_ENTRY_EC(    "secp256r1"      , "prime256v1"     , 2 ),
    WP_TLS_GROUP_ENTRY_EC(    "P-256"          , "prime256v1"     , 2 ),
    WP_TLS_GROUP_ENTRY_EC(    "secp384r1"      , "secp384r1"      , 3 ),
    WP_TLS_GROUP_ENTRY_EC(    "P-384"          , "secp384r1"      , 3 ),
    WP_TLS_GROUP_ENTRY_EC(    "secp521r1"      , "secp521r1"      , 4 ),
    WP_TLS_GROUP_ENTRY_EC(    "P-521"          , "secp521r1"      , 4 ),
#ifndef HAVE_FIPS
    WP_TLS_GROUP_ENTRY_EC(    "brainpoolP256r1", "brainpoolP256r1", 5 ),
    WP_TLS_GROUP_ENTRY_EC(    "brainpoolP384r1", "brainpoolP384r1", 6 ),
    WP_TLS_GROUP_ENTRY_EC(    "brainpoolP512r1", "brainpoolP512r1", 7 ),
#endif
    WP_TLS_GROUP_ENTRY_X25519("x25519"         , "X25519"         , 8 ),
#ifdef WP_HAVE_X448
    WP_TLS_GROUP_ENTRY_X448(  "x448"           , "X448"           , 9 ),
#endif
#ifdef WP_HAVE_DH
    WP_TLS_GROUP_ENTRY_DH(    "ffdhe2048"      , "ffdhe2048"      , 10),
    WP_TLS_GROUP_ENTRY_DH(    "ffdhe3072"      , "ffdhe3072"      , 11),
    WP_TLS_GROUP_ENTRY_DH(    "ffdhe4096"      , "ffdhe4096"      , 12),
    WP_TLS_GROUP_ENTRY_DH(    "ffdhe6144"      , "ffdhe6144"      , 13),
    WP_TLS_GROUP_ENTRY_DH(    "ffdhe8192"      , "ffdhe8192"      , 14),
#endif
#ifdef WP_HAVE_MLKEM
    WP_TLS_GROUP_ENTRY_MLKEM( "MLKEM512"       , 15, "ML-KEM-512" ),
    WP_TLS_GROUP_ENTRY_MLKEM( "MLKEM768"       , 16, "ML-KEM-768" ),
    WP_TLS_GROUP_ENTRY_MLKEM( "MLKEM1024"      , 17, "ML-KEM-1024"),
#ifdef WP_HAVE_X25519
    WP_TLS_GROUP_ENTRY_MLX(   "X25519MLKEM768"    , 18 ),
#endif
    WP_TLS_GROUP_ENTRY_MLX(   "SecP256r1MLKEM768" , 19 ),
    WP_TLS_GROUP_ENTRY_MLX(   "SecP384r1MLKEM1024", 20 ),
#endif
};

/** Count of supported TLS groups. */
#define WP_PARAM_GROUP_CNT  \
    (sizeof(wp_param_group_list) / sizeof(*wp_param_group_list))

#ifdef WP_HAVE_MLDSA
/** Constants associated with a TLS signature algorithm. */
typedef struct wp_tls_sigalg_consts {
    unsigned int codePoint;  /** IANA signature scheme code point. */
    unsigned int secBits;    /** #Bits of security. */
    int minTls;              /** Minimum TLS version, -1 not supported. */
    int maxTls;              /** Maximum TLS version (or 0 for all). */
    int minDtls;             /** Minimum DTLS version, -1 not supported. */
    int maxDtls;             /** Maximum DTLS version (or 0 for all). */
} wp_tls_sigalg_consts;

/** List of ML-DSA signature algorithm constants, by IANA code point. */
static const wp_tls_sigalg_consts wp_sigalg_const_list[3] = {
    { 0x0904, 128, TLS1_3_VERSION, 0, -1, -1 },
    { 0x0905, 192, TLS1_3_VERSION, 0, -1, -1 },
    { 0x0906, 256, TLS1_3_VERSION, 0, -1, -1 },
};

/** Parameters for a TLS signature algorithm. Index references constant list. */
#define WP_TLS_SIGALG_ENTRY(tlsName, alg, oid, idx)                            \
    {                                                                          \
        OSSL_PARAM_utf8_string(OSSL_CAPABILITY_TLS_SIGALG_IANA_NAME,           \
            (char*)tlsName, sizeof(tlsName)),                                  \
        OSSL_PARAM_utf8_string(OSSL_CAPABILITY_TLS_SIGALG_NAME,                \
            (char*)alg, sizeof(alg)),                                          \
        OSSL_PARAM_utf8_string(OSSL_CAPABILITY_TLS_SIGALG_OID,                 \
            (char*)oid, sizeof(oid)),                                          \
        OSSL_PARAM_uint(OSSL_CAPABILITY_TLS_SIGALG_CODE_POINT,                 \
            (unsigned int *)&wp_sigalg_const_list[idx].codePoint),             \
        OSSL_PARAM_uint(OSSL_CAPABILITY_TLS_SIGALG_SECURITY_BITS,              \
            (unsigned int *)&wp_sigalg_const_list[idx].secBits),               \
        OSSL_PARAM_int(OSSL_CAPABILITY_TLS_SIGALG_MIN_TLS,                     \
            (int *)&wp_sigalg_const_list[idx].minTls),                         \
        OSSL_PARAM_int(OSSL_CAPABILITY_TLS_SIGALG_MAX_TLS,                     \
            (int *)&wp_sigalg_const_list[idx].maxTls),                         \
        OSSL_PARAM_int(OSSL_CAPABILITY_TLS_SIGALG_MIN_DTLS,                    \
            (int *)&wp_sigalg_const_list[idx].minDtls),                        \
        OSSL_PARAM_int(OSSL_CAPABILITY_TLS_SIGALG_MAX_DTLS,                    \
            (int *)&wp_sigalg_const_list[idx].maxDtls),                        \
        OSSL_PARAM_END                                                         \
    }

/** List of parameters for ML-DSA TLS signature algorithms. */
static const OSSL_PARAM wp_param_sigalg_list[][10] = {
    WP_TLS_SIGALG_ENTRY("mldsa44", "ML-DSA-44", "2.16.840.1.101.3.4.3.17", 0),
    WP_TLS_SIGALG_ENTRY("mldsa65", "ML-DSA-65", "2.16.840.1.101.3.4.3.18", 1),
    WP_TLS_SIGALG_ENTRY("mldsa87", "ML-DSA-87", "2.16.840.1.101.3.4.3.19", 2),
};

/** Count of supported TLS signature algorithms. */
#define WP_PARAM_SIGALG_CNT  \
    (sizeof(wp_param_sigalg_list) / sizeof(*wp_param_sigalg_list))
#endif /* WP_HAVE_MLDSA */

/**
 * Pass the list of parameters for TLS groups to the callback.
 *
 * @param [in] cb   Callback.
 * @param [in] arg  Argument for callback.
 * @return 1 on success.
 * @return 0 on failure.
 */
static int wp_tls_group_capability(OSSL_CALLBACK *cb, void *arg)
{
    int ok = 1;
    size_t i;

    WOLFPROV_ENTER(WP_LOG_COMP_PROVIDER, "wp_tls_group_capability");

    for (i = 0; i < WP_PARAM_GROUP_CNT; i++) {
        if (!cb(wp_param_group_list[i], arg)) {
            ok = 0;
            break;
        }
    }

    WOLFPROV_LEAVE(WP_LOG_COMP_PROVIDER, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

#ifdef WP_HAVE_MLDSA
/**
 * Pass the list of parameters for TLS signature algorithms to the callback.
 *
 * @param [in] cb   Callback.
 * @param [in] arg  Argument for callback.
 * @return 1 on success.
 * @return 0 on failure.
 */
static int wp_tls_sigalg_capability(OSSL_CALLBACK *cb, void *arg)
{
    int ok = 1;
    size_t i;

    WOLFPROV_ENTER(WP_LOG_COMP_PROVIDER, "wp_tls_sigalg_capability");

    for (i = 0; i < WP_PARAM_SIGALG_CNT; i++) {
        if (!cb(wp_param_sigalg_list[i], arg)) {
            ok = 0;
            break;
        }
    }

    WOLFPROV_LEAVE(WP_LOG_COMP_PROVIDER, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}
#endif /* WP_HAVE_MLDSA */

/**
 * Get the capabilities of wolfSSL provider.
 *
 * Supports:
 *   TLS-GROUP
 *   TLS-SIGALG (ML-DSA)
 *
 * @param [in] provCtx   Provider context. Unused.
 * @param [in] cb        Callback.
 * @param [in] arg       Argument for callback.
 * @return 1 on success.
 * @return 0 on failure.
 */
int wolfssl_prov_get_capabilities(void *provCtx, const char *capability,
    OSSL_CALLBACK *cb, void *arg)
{
    int ok = 0;

    WOLFPROV_ENTER(WP_LOG_COMP_PROVIDER, "wolfssl_prov_get_capabilities");

    (void)provCtx;

    if (XSTRCASECMP(capability, "TLS-GROUP") == 0) {
        ok = wp_tls_group_capability(cb, arg);
    }
#ifdef WP_HAVE_MLDSA
    else if (XSTRCASECMP(capability, "TLS-SIGALG") == 0) {
        ok = wp_tls_sigalg_capability(cb, arg);
    }
#endif
    WOLFPROV_LEAVE(WP_LOG_COMP_PROVIDER, __FILE__ ":" WOLFPROV_STRINGIZE(__LINE__), ok);
    return ok;
}

