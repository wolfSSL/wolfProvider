/* test_fips_load_casts.c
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

/*
 * Loading the provider must run the quick FIPS CASTs and leave the slow ones,
 * and first use must not run the quick ones again.
 * Standalone because the shared unit.test process has already run them all.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <sys/wait.h>
#include <unistd.h>

#ifdef WOLFPROV_USER_SETTINGS
#include <user_settings.h>
#endif
#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/wc_port.h>

#include <openssl/evp.h>
#include <openssl/provider.h>

#include "test_common.h"

#ifdef HAVE_FIPS
#include <wolfssl/wolfcrypt/fips_test.h>
#include <wolfprovider/internal.h>
#endif

#if defined(HAVE_FIPS) && !defined(WP_SINGLE_THREADED)
#define FIRST_USE_PROCS     20
#define FIRST_USE_THREADS   8

static const struct {
    const char* name;
    int         cast;
    int         atLoad;
} casts[] = {
#ifdef WP_HAVE_AESCBC
    { "AES-CBC",         FIPS_CAST_AES_CBC,           1 },
#endif
#ifdef WP_HAVE_AESGCM
    { "AES-GCM",         FIPS_CAST_AES_GCM,           1 },
#endif
#ifdef WP_HAVE_SHA1
    { "HMAC-SHA1",       FIPS_CAST_HMAC_SHA1,         1 },
#endif
    { "HMAC-SHA2-256",   FIPS_CAST_HMAC_SHA2_256,     1 },
#ifdef WP_HAVE_SHA512
    { "HMAC-SHA2-512",   FIPS_CAST_HMAC_SHA2_512,     1 },
#endif
#ifdef WP_HAVE_SHA3
    { "HMAC-SHA3-256",   FIPS_CAST_HMAC_SHA3_256,     1 },
#endif
    { "RSA",             FIPS_CAST_RSA_SIGN_PKCS1v15, 0 },
    { "ECC primitive Z", FIPS_CAST_ECC_PRIMITIVE_Z,   0 },
    { "DH primitive Z",  FIPS_CAST_DH_PRIMITIVE_Z,    0 },
    { "ECDSA",           FIPS_CAST_ECDSA,             0 },
};

static int test_casts_after_load(void)
{
    int err = 0;
    int done;
    size_t i;

    for (i = 0; i < sizeof(casts) / sizeof(casts[0]); i++) {
        done = wc_GetCastStatus_fips(casts[i].cast) == FIPS_CAST_STATE_SUCCESS;
        if (done != casts[i].atLoad) {
            TEST_ERROR("%s CAST %s when the provider loaded", casts[i].name,
                done ? "ran" : "did not run");
            err = 1;
        }
    }

    return err;
}

static OSSL_PROVIDER* load_provider(OSSL_LIB_CTX* libCtx)
{
    /* Match unit.test: find libwolfprov in .libs. */
    OSSL_PROVIDER_set_default_search_path(libCtx, ".libs");
    return OSSL_PROVIDER_load(libCtx, "libwolfprov");
}

#ifdef WP_HAVE_AESCBC
static pthread_rwlock_t startLock = PTHREAD_RWLOCK_INITIALIZER;
static EVP_CIPHER* cipher = NULL;

static void* first_use_thread(void* arg)
{
    static const unsigned char key[32] = { 0 };
    static const unsigned char iv[16] = { 0 };
    int* err = (int*)arg;
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();

    pthread_rwlock_rdlock(&startLock);
    if (EVP_EncryptInit_ex2(ctx, cipher, key, iv, NULL) != 1) {
        *err = 1;
    }
    pthread_rwlock_unlock(&startLock);
    EVP_CIPHER_CTX_free(ctx);

    return NULL;
}

static int first_use_process(void)
{
    pthread_t tids[FIRST_USE_THREADS];
    int errs[FIRST_USE_THREADS] = { 0 };
    int err = 0;
    int started = 0;
    int i;
    OSSL_PROVIDER* prov = NULL;
    OSSL_LIB_CTX* libCtx = OSSL_LIB_CTX_new();

    if (libCtx != NULL) {
        prov = load_provider(libCtx);
    }
    if (prov != NULL) {
        cipher = EVP_CIPHER_fetch(libCtx, "AES-256-CBC", NULL);
    }
    if ((cipher == NULL) || (EVP_CIPHER_get0_provider(cipher) != prov) ||
            (pthread_rwlock_wrlock(&startLock) != 0)) {
        err = 1;
    }
    else {
        while ((started < FIRST_USE_THREADS) &&
                (pthread_create(&tids[started], NULL, first_use_thread,
                    &errs[started]) == 0)) {
            started++;
        }
        /* Let every thread reach the lock. */
        usleep(2000);
        pthread_rwlock_unlock(&startLock);
        err = started != FIRST_USE_THREADS;
        for (i = 0; i < started; i++) {
            pthread_join(tids[i], NULL);
            err |= errs[i];
        }
    }

    EVP_CIPHER_free(cipher);
    OSSL_PROVIDER_unload(prov);
    OSSL_LIB_CTX_free(libCtx);

    return err;
}

/* Must run before this process does any crypto. */
static int test_first_use_threads(void)
{
    int failed = 0;
    int status;
    int i;
    pid_t pid;

    for (i = 0; i < FIRST_USE_PROCS; i++) {
        pid = fork();
        if (pid == 0) {
            _exit(first_use_process());
        }
        if ((pid < 0) || (waitpid(pid, &status, 0) != pid) || (status != 0)) {
            failed++;
        }
    }
    if (failed != 0) {
        TEST_ERROR("First AES-CBC use by several threads failed in %d of %d "
            "processes", failed, FIRST_USE_PROCS);
    }

    return failed != 0;
}
#endif /* WP_HAVE_AESCBC */
#endif

int main(void)
{
#if !defined(HAVE_FIPS) || defined(WP_SINGLE_THREADED)
    TEST_INFO("SKIPPED - needs a multi-threaded FIPS build");
    return TEST_SUCCESS;
#else
    int ret = TEST_FAILURE;
    int err = 0;
    OSSL_PROVIDER* prov = NULL;
    OSSL_LIB_CTX* libCtx = NULL;

#ifdef WP_HAVE_AESCBC
    err = test_first_use_threads();
#endif

    libCtx = OSSL_LIB_CTX_new();
    if (libCtx != NULL) {
        prov = load_provider(libCtx);
    }
    if (prov == NULL) {
        TEST_ERROR("Failed to load wolfProvider");
    }
    else {
        err |= test_casts_after_load();
        if (err == 0) {
            TEST_INFO("PASSED");
            ret = TEST_SUCCESS;
        }
    }

    OSSL_PROVIDER_unload(prov);
    OSSL_LIB_CTX_free(libCtx);

    return ret;
#endif
}
