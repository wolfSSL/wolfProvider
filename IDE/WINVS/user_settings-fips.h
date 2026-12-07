/* user_settings-fips.h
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

/* What configure supplies for a wolfSSL FIPS build on Linux. Include this at the
 * end of the bundle's IDE\WIN10\user_settings.h -- wolfSSL and wolfProvider must
 * compile against the same one. */

#ifndef WOLFPROV_USER_SETTINGS_FIPS_H
#define WOLFPROV_USER_SETTINGS_FIPS_H

#ifndef HAVE_FIPS
    #error "Enable FIPS in user_settings.h before including user_settings-fips.h"
#endif

/* The bundle enables this under HAVE_FIPS; configure does not. */
#undef  OPENSSL_EXTRA

/* --enable-opensslcoexist */
#define OPENSSL_COEXIST
#define NO_OLD_WC_NAMES
#define NO_OLD_SSL_NAMES
#define NO_OLD_SHA_NAMES
#define NO_OLD_MD5_NAME

/* wolfProvider hardcodes the old OID values. */
#define WOLFSSL_OLD_OID_SUM

/* Finite-field DH is outside the v7 module boundary. Ready bundles may
 * select v7 after reading user_settings.h even if the header says v5. */
#if defined(WOLFSSL_FIPS_READY) || defined(WOLFSSL_FIPS_DEV) || \
    (defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION >= 7))
    #undef HAVE_DH
    #ifndef NO_DH
        #define NO_DH
    #endif
    #undef WOLFSSL_DH_EXTRA
    #undef WC_DH_INITIAL_RUNTIME_ENABLEMENT
#else
    #undef NO_DH
    #ifndef HAVE_DH
        #define HAVE_DH
    #endif
    #define WOLFSSL_DH_EXTRA
#endif

/* Support maximum-length salts and automatic salt discovery on verification. */
#define WOLFSSL_PSS_LONG_SALT
#define WOLFSSL_PSS_SALT_LEN_DISCOVER

/* Match the FIPS SP math build's sp_int layout after clearing OPENSSL_EXTRA. */
#define WOLFSSL_SP_INT_NEGATIVE

#ifdef _M_X64
#define WOLFSSL_X86_64_BUILD
#endif

#endif /* WOLFPROV_USER_SETTINGS_FIPS_H */
