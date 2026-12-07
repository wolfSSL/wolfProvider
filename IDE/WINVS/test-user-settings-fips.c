/* Preprocessor checks for the Windows FIPS overlay. */

#define HAVE_FIPS
#define OPENSSL_EXTRA
#ifdef WP_TEST_NO_DH
    /* Check that the overlay overrides a bundle that enabled DH. */
    #define HAVE_DH
    #define WOLFSSL_DH_EXTRA
    #define WC_DH_INITIAL_RUNTIME_ENABLEMENT 1
#else
    #define NO_DH
#endif

#include "user_settings-fips.h"

#if defined(OPENSSL_EXTRA) || !defined(OPENSSL_COEXIST) || \
    !defined(WOLFSSL_OLD_OID_SUM) || !defined(WOLFSSL_SP_INT_NEGATIVE)
    #error "Expected the wolfProvider FIPS compatibility settings"
#endif

#if !defined(WOLFSSL_PSS_LONG_SALT) || !defined(WOLFSSL_PSS_SALT_LEN_DISCOVER)
    #error "Expected RSA-PSS long salt and automatic salt discovery"
#endif

#ifdef WP_TEST_NO_DH
    #if !defined(NO_DH) || defined(HAVE_DH) || defined(WOLFSSL_DH_EXTRA) || \
        defined(WC_DH_INITIAL_RUNTIME_ENABLEMENT)
        #error "Expected finite-field DH disabled"
    #endif
#else
    #if defined(NO_DH) || !defined(HAVE_DH) || !defined(WOLFSSL_DH_EXTRA)
        #error "Expected finite-field DH enabled"
    #endif
#endif

#if defined(_M_X64) != defined(WOLFSSL_X86_64_BUILD)
    #error "Expected the wolfCrypt x64 option only for x64"
#endif
