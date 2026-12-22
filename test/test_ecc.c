/* test_ecc.c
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

#include "unit.h"

#include <openssl/store.h>
#include <openssl/err.h>
#include <openssl/decoder.h>
#include <openssl/encoder.h>
#include <openssl/core_names.h>
#include <openssl/param_build.h>
#include <openssl/cms.h>
#include <openssl/pem.h>

#include <wolfprovider/internal.h>

#ifdef WP_HAVE_ECC

#if defined(WP_HAVE_ECDSA) || defined(WP_HAVE_ECDH)

#ifdef WP_HAVE_EC_P192
static const unsigned char ecc_key_der_192[] = {
    0x30, 0x5F, 0x02, 0x01, 0x01, 0x04, 0x18, 0xA8, 0x57, 0x41,
    0x64, 0xE3, 0xD3, 0xD4, 0xFB, 0xB4, 0x5F, 0x78, 0xF4, 0x81,
    0x04, 0xDE, 0x03, 0x64, 0x56, 0xDA, 0x0D, 0x9C, 0x14, 0xB2,
    0x35, 0xA0, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D,
    0x03, 0x01, 0x01, 0xA1, 0x34, 0x03, 0x32, 0x00, 0x04, 0x99,
    0x33, 0x7F, 0x79, 0xAC, 0x23, 0xC6, 0x75, 0x27, 0x67, 0x50,
    0xAE, 0xCC, 0xC2, 0x79, 0x06, 0x1D, 0x9C, 0xB2, 0x4E, 0x81,
    0xF4, 0xA4, 0xB7, 0xB7, 0xF9, 0xF6, 0xB8, 0xC8, 0x36, 0xF9,
    0x37, 0xB2, 0x1C, 0x79, 0x55, 0xE5, 0x60, 0x3C, 0x28, 0xE7,
    0x39, 0x39, 0x31, 0xD3, 0x16, 0xB8, 0x91
};
#endif /* WP_HAVE_EC_P192 */

#ifdef WP_HAVE_EC_P224
static const unsigned char ecc_key_der_224[] = {
    0x30, 0x68, 0x02, 0x01, 0x01, 0x04, 0x1C, 0x98, 0x0A, 0x89,
    0x49, 0x7C, 0x53, 0xED, 0x13, 0xFB, 0x29, 0x58, 0x17, 0xAE,
    0x7D, 0xFB, 0xCC, 0x60, 0x96, 0xC2, 0x22, 0x1B, 0xD4, 0x0A,
    0xE6, 0x9D, 0x88, 0x1F, 0x15, 0xA0, 0x07, 0x06, 0x05, 0x2B,
    0x81, 0x04, 0x00, 0x21, 0xA1, 0x3C, 0x03, 0x3A, 0x00, 0x04,
    0x77, 0x9A, 0xAF, 0x71, 0xA6, 0x5F, 0xC1, 0x26, 0x85, 0x9B,
    0x87, 0x6C, 0x5B, 0x89, 0x67, 0x35, 0xB4, 0x61, 0xBD, 0xA2,
    0x4E, 0xA2, 0x58, 0x8E, 0x9D, 0xE2, 0x7A, 0xFE, 0xFE, 0xF1,
    0x2F, 0x6A, 0xFB, 0x8C, 0x85, 0x4F, 0x99, 0xAE, 0x07, 0x67,
    0x97, 0x24, 0x12, 0xAF, 0x7E, 0x9D, 0x3F, 0x5C, 0x84, 0x54,
    0x78, 0x82, 0x7A, 0xD4, 0x83, 0x8C
};
#endif /* WP_HAVE_EC_P224 */

#ifdef WP_HAVE_EC_P256
/* prime256v1_EC_private_key*/
static const unsigned char ec_pder[] = {
    0x30, 0x41, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2A,
    0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A, 0x86,
    0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x04, 0x27, 0x30, 0x25,
    0x02, 0x01, 0x01, 0x04, 0x20, 0x8D, 0x06, 0x5C, 0xA7, 0xA8,
    0x0A, 0xA7, 0x61, 0x7B, 0x3A, 0xF7, 0xEF, 0x34, 0x32, 0x0A,
    0x99, 0x31, 0xD5, 0x7F, 0xAE, 0x74, 0x23, 0x8E, 0x3D, 0x0D,
    0x17, 0x48, 0x00, 0x74, 0x7A, 0x93, 0x89
};

static const unsigned char ecc_key_der_256[] = {
    0x30, 0x77, 0x02, 0x01, 0x01, 0x04, 0x20, 0x45, 0xB6, 0x69,
    0x02, 0x73, 0x9C, 0x6C, 0x85, 0xA1, 0x38, 0x5B, 0x72, 0xE8,
    0xE8, 0xC7, 0xAC, 0xC4, 0x03, 0x8D, 0x53, 0x35, 0x04, 0xFA,
    0x6C, 0x28, 0xDC, 0x34, 0x8D, 0xE1, 0xA8, 0x09, 0x8C, 0xA0,
    0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01,
    0x07, 0xA1, 0x44, 0x03, 0x42, 0x00, 0x04, 0xBB, 0x33, 0xAC,
    0x4C, 0x27, 0x50, 0x4A, 0xC6, 0x4A, 0xA5, 0x04, 0xC3, 0x3C,
    0xDE, 0x9F, 0x36, 0xDB, 0x72, 0x2D, 0xCE, 0x94, 0xEA, 0x2B,
    0xFA, 0xCB, 0x20, 0x09, 0x39, 0x2C, 0x16, 0xE8, 0x61, 0x02,
    0xE9, 0xAF, 0x4D, 0xD3, 0x02, 0x93, 0x9A, 0x31, 0x5B, 0x97,
    0x92, 0x21, 0x7F, 0xF0, 0xCF, 0x18, 0xDA, 0x91, 0x11, 0x02,
    0x34, 0x86, 0xE8, 0x20, 0x58, 0x33, 0x0B, 0x80, 0x34, 0x89,
    0xD8
};

/* Raw P256 group and priv key for EVP_PKEY_fromdata() */
static const char *ecc_p256_group_str = "prime256v1";
static const unsigned char ecc_p256_pub[] = {
    0x04, 0x29, 0x48, 0x87, 0x1D, 0x51, 0xEB, 0xC1, 0x20, 0x99,
    0x6B, 0x2C, 0x2E, 0xAA, 0xCE, 0x2F, 0x8D, 0x28, 0x52, 0x57,
    0xA6, 0x5D, 0x78, 0xD1, 0x90, 0xAB, 0xDB, 0xF8, 0xA3, 0x7D,
    0xF9, 0x77, 0x4F, 0x1F, 0x30, 0xE5, 0x67, 0xCF, 0x3F, 0x52,
    0xA0, 0x6F, 0x98, 0xDE, 0x98, 0x63, 0x88, 0xB2, 0xF1, 0x3F,
    0x1E, 0x41, 0xB9, 0x03, 0xCB, 0xB0, 0x83, 0x1C, 0x54, 0xA9,
    0xC4, 0xCA, 0x45, 0xA4, 0x9A
};
static const unsigned char ecc_p256_priv[] = {
    0x89, 0x93, 0x7A, 0x74, 0x00, 0x48, 0x17, 0x0D, 0x3D, 0x8E,
    0x23, 0x74, 0xAE, 0x7F, 0xD5, 0x31, 0x99, 0x0A, 0x32, 0x34,
    0xEF, 0xF7, 0x3A, 0x7B, 0x61, 0xA7, 0x0A, 0xA8, 0xA7, 0x5C,
    0x06, 0x8D
};
static const unsigned char ecc_p256_pub_lead_zero[] = {
    0x04, 0x00, 0x55, 0x43, 0x89, 0x4A, 0xF3, 0xD0, 0x0E, 0xD7,
    0xD7, 0x40, 0xAB, 0xDB, 0xD7, 0x5C, 0x96, 0xB0, 0x68, 0x77,
    0xB7, 0x87, 0xDB, 0x5F, 0x70, 0xEE, 0xA7, 0x8B, 0x90, 0xA8,
    0xD7, 0xC0, 0x0A, 0xBB, 0x4C, 0x85, 0xA3, 0xD8, 0xEA, 0x29,
    0xEF, 0xAA, 0xFA, 0x24, 0x40, 0x69, 0x12, 0xDD, 0x84, 0xD5,
    0xB1, 0x4D, 0xC3, 0x2B, 0xF6, 0x56, 0xEF, 0x6C, 0x6B, 0xD5,
    0x8A, 0x5D, 0x94, 0x3F, 0x92
};
#endif /* WP_HAVE_EC_P256 */

#ifdef WP_HAVE_EC_P384
static const unsigned char ecc_key_der_384[] = {
    0x30, 0x81, 0xA4, 0x02, 0x01, 0x01, 0x04, 0x30, 0x7B, 0x16,
    0xE3, 0xD6, 0xD2, 0x81, 0x94, 0x6C, 0x8A, 0xDD, 0xA8, 0x78,
    0xEE, 0xC7, 0x7E, 0xB3, 0xC5, 0xD1, 0xDB, 0x2E, 0xF3, 0xED,
    0x0E, 0x48, 0x85, 0xB1, 0xF2, 0xE1, 0x7A, 0x39, 0x56, 0xC0,
    0xF1, 0x62, 0x12, 0x0F, 0x35, 0xB7, 0x39, 0xBC, 0x9C, 0x25,
    0xC0, 0x76, 0xEB, 0xFE, 0x55, 0x70, 0xA0, 0x07, 0x06, 0x05,
    0x2B, 0x81, 0x04, 0x00, 0x22, 0xA1, 0x64, 0x03, 0x62, 0x00,
    0x04, 0xEE, 0x82, 0xD4, 0x39, 0x9A, 0xB1, 0x27, 0x82, 0xF4,
    0xD7, 0xEA, 0xC6, 0xBC, 0x03, 0x1D, 0x4D, 0x83, 0x61, 0xF4,
    0x03, 0xAE, 0x7E, 0xBD, 0xD8, 0x5A, 0xA5, 0xB9, 0xF0, 0x8E,
    0xA2, 0xA5, 0xDA, 0xCE, 0x87, 0x3B, 0x5A, 0xAB, 0x44, 0x16,
    0x9C, 0xF5, 0x9F, 0x62, 0xDD, 0xF6, 0x20, 0xCD, 0x9C, 0x76,
    0x3C, 0x40, 0xB1, 0x3F, 0x97, 0x17, 0xDF, 0x59, 0xF6, 0xCD,
    0xDE, 0xCD, 0x46, 0x35, 0xC0, 0xED, 0x5E, 0x2E, 0x48, 0xB6,
    0x66, 0x91, 0x71, 0x74, 0xB7, 0x0C, 0x3F, 0xB9, 0x9A, 0xB7,
    0x83, 0xBD, 0x93, 0x3F, 0x5F, 0x50, 0x2D, 0x70, 0x3F, 0xDE,
    0x35, 0x25, 0xE1, 0x90, 0x3B, 0x86, 0xE0
};
#endif /* WP_HAVE_EC_P384 */

#ifdef WP_HAVE_EC_P521
static const unsigned char ecc_key_der_521[] = {
    0x30, 0x81, 0xDC, 0x02, 0x01, 0x01, 0x04, 0x42, 0x01, 0x20,
    0x39, 0x65, 0x17, 0x39, 0xC7, 0xD5, 0x51, 0x2C, 0x38, 0x28,
    0x71, 0x44, 0xBC, 0x74, 0x65, 0x1F, 0x0F, 0x22, 0xEA, 0xF4,
    0xF4, 0xC0, 0xC0, 0xB6, 0x42, 0x6B, 0xF1, 0x8B, 0x59, 0xCF,
    0x9A, 0x0F, 0x99, 0x57, 0x9F, 0x64, 0x2F, 0x2C, 0x7A, 0x55,
    0xDA, 0x11, 0x7F, 0x07, 0xC9, 0x2A, 0x6B, 0xD4, 0x50, 0x67,
    0x17, 0x1E, 0x4A, 0x48, 0x5D, 0xD6, 0xEA, 0x94, 0x3A, 0x3C,
    0x17, 0x95, 0x22, 0x07, 0xA0, 0x07, 0x06, 0x05, 0x2B, 0x81,
    0x04, 0x00, 0x23, 0xA1, 0x81, 0x89, 0x03, 0x81, 0x86, 0x00,
    0x04, 0x01, 0x87, 0x6D, 0xF1, 0x43, 0x50, 0xB8, 0xA8, 0xD9,
    0x6F, 0x70, 0xBB, 0x0A, 0xEB, 0x42, 0x2B, 0xCE, 0x31, 0x33,
    0xF6, 0x15, 0xD0, 0xD5, 0x95, 0x42, 0x44, 0x87, 0xF1, 0x3D,
    0xB7, 0x5F, 0x17, 0x69, 0xBE, 0xEF, 0xDF, 0x8D, 0xB7, 0xCF,
    0x73, 0xAA, 0xF3, 0x34, 0xD1, 0xEA, 0xEA, 0x1B, 0x74, 0xCC,
    0x64, 0x12, 0x17, 0xEF, 0x56, 0x77, 0xED, 0xC0, 0x83, 0xF9,
    0xA8, 0x1F, 0x4C, 0x01, 0xC5, 0x05, 0x7A, 0x01, 0x31, 0xF6,
    0x84, 0xAB, 0x6A, 0xB8, 0x9B, 0x94, 0xFB, 0xFE, 0x42, 0xAF,
    0x50, 0x46, 0x8B, 0x00, 0x8F, 0xE2, 0xB1, 0x94, 0xB8, 0xC2,
    0xFF, 0x57, 0x2D, 0x90, 0x77, 0xB5, 0x09, 0x9A, 0x36, 0xEB,
    0x14, 0xB8, 0x5B, 0x89, 0x73, 0xA9, 0x8C, 0x0B, 0x04, 0xB4,
    0xDC, 0xDF, 0xA7, 0x3B, 0x60, 0xD6, 0x8E, 0x89, 0x0C, 0xCB,
    0x48, 0x4B, 0xB0, 0xDC, 0x0B, 0x9E, 0x31, 0x44, 0x58, 0x54,
    0x2D, 0xF4, 0x15
};
#endif /* WP_HAVE_EC_P521 */
#endif /* WP_HAVE_ECDSA || WP_HAVE_ECDH */
#ifdef WP_HAVE_ECDH

#ifdef WP_HAVE_EC_P192
static const unsigned char ecc_peerkey_der_192[] = {
    0x30, 0x5F, 0x02, 0x01, 0x01, 0x04, 0x18, 0x7D, 0x26, 0xEB,
    0x62, 0x0A, 0xE8, 0x75, 0x13, 0xE0, 0xBC, 0x3F, 0x35, 0xEB,
    0x07, 0x59, 0x1E, 0x48, 0xF1, 0x09, 0xAE, 0xEC, 0x1B, 0x1C,
    0x1F, 0xA0, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D,
    0x03, 0x01, 0x01, 0xA1, 0x34, 0x03, 0x32, 0x00, 0x04, 0x4B,
    0x14, 0xE6, 0x8B, 0x18, 0xEC, 0x44, 0x63, 0xB6, 0x79, 0xB8,
    0x67, 0x32, 0xD3, 0x21, 0x96, 0x06, 0x27, 0x78, 0x5B, 0x24,
    0xC0, 0xCA, 0x52, 0xAF, 0xE5, 0x55, 0x59, 0x5E, 0xC1, 0x22,
    0xD2, 0x0B, 0xBB, 0xBE, 0xA7, 0x1C, 0x99, 0x92, 0x95, 0xA2,
    0x56, 0x5B, 0x34, 0x7B, 0xD9, 0x6D, 0xC3
};

static const unsigned char ecc_derived_192[] = {
    0xE2, 0x5D, 0x04, 0x8E, 0x6D, 0x0C, 0xBD, 0x4E, 0x38, 0xBB,
    0x23, 0x1C, 0x0B, 0xF3, 0x22, 0x8D, 0x5E, 0x7C, 0x21, 0x71,
    0x39, 0xEB, 0x8E, 0x37
};
#endif /* WP_HAVE_EC_P192 */

#ifdef WP_HAVE_EC_P224
static const unsigned char ecc_peerkey_der_224[] = {
    0x30, 0x68, 0x02, 0x01, 0x01, 0x04, 0x1C, 0xC4, 0xAB, 0x52,
    0x75, 0xAA, 0x54, 0xA8, 0x7D, 0x1C, 0x0C, 0x25, 0xE9, 0xE9,
    0x4B, 0x3D, 0x75, 0xEB, 0xB2, 0xEF, 0x65, 0x17, 0x11, 0x05,
    0x17, 0x74, 0xDF, 0xCF, 0xDA, 0xA0, 0x07, 0x06, 0x05, 0x2B,
    0x81, 0x04, 0x00, 0x21, 0xA1, 0x3C, 0x03, 0x3A, 0x00, 0x04,
    0xBA, 0x62, 0x06, 0x6E, 0xC3, 0x8F, 0x30, 0x48, 0xBF, 0x13,
    0x14, 0xE9, 0x3E, 0xD7, 0x68, 0x67, 0xBB, 0x22, 0x97, 0x97,
    0x8E, 0xB1, 0x7B, 0xF5, 0x12, 0xE7, 0x9A, 0x27, 0x61, 0x92,
    0x9B, 0x1C, 0x70, 0xF2, 0x9D, 0x7E, 0x20, 0x5B, 0x3F, 0xCB,
    0x69, 0xE3, 0xF5, 0x3B, 0xBB, 0x97, 0xA3, 0x25, 0x31, 0xA7,
    0xBB, 0xB0, 0x8A, 0xBE, 0xF2, 0x35
};

static const unsigned char ecc_derived_224[] = {
    0xF5, 0x68, 0x43, 0x92, 0xC6, 0x0E, 0x16, 0x5A, 0x5D, 0xDF,
    0x89, 0xDA, 0xB1, 0x7E, 0x01, 0x50, 0xCD, 0x83, 0x59, 0xFD,
    0x3A, 0x7B, 0xA7, 0x82, 0xA4, 0xF5, 0xB0, 0x5F
};
#endif /* WP_HAVE_EC_P224 */

#ifdef WP_HAVE_EC_P256
static const unsigned char ecc_peerkey_der_256[] = {
    0x30, 0x77, 0x02, 0x01, 0x01, 0x04, 0x20, 0xF8, 0xCF, 0x92,
    0x6B, 0xBD, 0x1E, 0x28, 0xF1, 0xA8, 0xAB, 0xA1, 0x23, 0x4F,
    0x32, 0x74, 0x18, 0x88, 0x50, 0xAD, 0x7E, 0xC7, 0xEC, 0x92,
    0xF8, 0x8F, 0x97, 0x4D, 0xAF, 0x56, 0x89, 0x65, 0xC7, 0xA0,
    0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01,
    0x07, 0xA1, 0x44, 0x03, 0x42, 0x00, 0x04, 0x55, 0xBF, 0xF4,
    0x0F, 0x44, 0x50, 0x9A, 0x3D, 0xCE, 0x9B, 0xB7, 0xF0, 0xC5,
    0x4D, 0xF5, 0x70, 0x7B, 0xD4, 0xEC, 0x24, 0x8E, 0x19, 0x80,
    0xEC, 0x5A, 0x4C, 0xA2, 0x24, 0x03, 0x62, 0x2C, 0x9B, 0xDA,
    0xEF, 0xA2, 0x35, 0x12, 0x43, 0x84, 0x76, 0x16, 0xC6, 0x56,
    0x95, 0x06, 0xCC, 0x01, 0xA9, 0xBD, 0xF6, 0x75, 0x1A, 0x42,
    0xF7, 0xBD, 0xA9, 0xB2, 0x36, 0x22, 0x5F, 0xC7, 0x5D, 0x7F,
    0xB4
};

static const unsigned char ecc_derived_256[] = {
    0x18, 0x5b, 0x4d, 0x35, 0x8b, 0x70, 0x0e, 0x3c, 0xfa, 0xd1,
    0xd8, 0x8c, 0x9e, 0xcc, 0xf6, 0xb3, 0xf6, 0xf5, 0x46, 0x56,
    0xdc, 0x53, 0xea, 0x06, 0x59, 0x8e, 0xfa, 0x44, 0xd8, 0xba,
    0x2d, 0x7b
};
#endif /* WP_HAVE_EC_P256 */

#ifdef WP_HAVE_EC_P384
static const unsigned char ecc_peerkey_der_384[] = {
    0x30, 0x81, 0xA4, 0x02, 0x01, 0x01, 0x04, 0x30, 0x29, 0xf9,
    0x59, 0x0c, 0xa7, 0x03, 0x3b, 0xb8, 0x22, 0x56, 0x93, 0xe7,
    0xe8, 0x6d, 0x2c, 0x4b, 0xb6, 0x21, 0x76, 0x9d, 0xdf, 0xf8,
    0x60, 0x32, 0x72, 0xd8, 0x88, 0xce, 0xf8, 0x88, 0xf3, 0xa0,
    0x40, 0xc6, 0x24, 0x1e, 0x04, 0x92, 0xbd, 0x40, 0x1b, 0x16,
    0x26, 0x89, 0x2e, 0x7b, 0x21, 0x55, 0xA0, 0x07, 0x06, 0x05,
    0x2B, 0x81, 0x04, 0x00, 0x22, 0xA1, 0x64, 0x03, 0x62, 0x00,
    0x04, 0xbf, 0xe2, 0xf7, 0xd8, 0xe5, 0x80, 0x5d, 0x76, 0xf7,
    0x09, 0xb3, 0xcd, 0x55, 0x5e, 0xf9, 0xb7, 0x82, 0xac, 0x08,
    0xbf, 0x3c, 0x9c, 0x36, 0xd4, 0xf8, 0xf1, 0x94, 0x3d, 0x6e,
    0xa1, 0x89, 0x04, 0x44, 0x4c, 0x01, 0x79, 0x26, 0x3a, 0x0c,
    0xcf, 0x57, 0x3e, 0x1c, 0x48, 0x8a, 0xf7, 0xdc, 0xa7, 0xc8,
    0x28, 0x68, 0x5f, 0x82, 0x35, 0x4a, 0xc5, 0x20, 0x28, 0xad,
    0x42, 0x9f, 0x73, 0x47, 0x16, 0x7f, 0x47, 0x59, 0x66, 0x1d,
    0xd4, 0xc6, 0x95, 0xde, 0x37, 0x5c, 0x77, 0x77, 0x1b, 0x4a,
    0xde, 0x11, 0x03, 0xd7, 0x2f, 0x29, 0x7a, 0x6c, 0x2e, 0xcf,
    0x7b, 0x58, 0xba, 0xe3, 0x81, 0x6e, 0xdc
};

static const unsigned char ecc_derived_384[] = {
    0xf4, 0x7e, 0xe7, 0xdb, 0x13, 0x98, 0xb8, 0xce, 0xd0, 0x41,
    0xfa, 0xd8, 0x7a, 0xfd, 0x07, 0x77, 0x6d, 0x2c, 0x76, 0x0b,
    0x42, 0xed, 0x89, 0xdf, 0x7e, 0x24, 0xfd, 0xaf, 0x47, 0x94,
    0x6c, 0xab, 0x0f, 0x7f, 0x60, 0x3e, 0xc4, 0xc8, 0xf3, 0x0e,
    0xd1, 0x73, 0x7d, 0x3a, 0x11, 0x91, 0x6e, 0x3c
};
#endif /* WP_HAVE_EC_P384 */

#ifdef WP_HAVE_EC_P521
static const unsigned char ecc_peerkey_der_521[] = {
    0x30, 0x81, 0xDC, 0x02, 0x01, 0x01, 0x04, 0x42, 0x00, 0x17,
    0xD2, 0x97, 0xF9, 0xBE, 0x0E, 0x1A, 0xF3, 0x1A, 0x36, 0xC0,
    0xAE, 0x24, 0xFD, 0x96, 0x35, 0x31, 0x21, 0xD4, 0xB1, 0x95,
    0x1B, 0xA8, 0x9E, 0x1D, 0xB0, 0xA6, 0x54, 0x4B, 0x3D, 0x33,
    0x76, 0x88, 0x9A, 0x4C, 0x1A, 0x8B, 0xEC, 0x96, 0x7E, 0xEC,
    0x4E, 0xC8, 0xC9, 0xDE, 0x7B, 0xCA, 0x0D, 0x87, 0x92, 0xD2,
    0xA9, 0x3F, 0x19, 0xA5, 0x31, 0x34, 0x6E, 0xD1, 0x6F, 0x1B,
    0x46, 0x9A, 0x6F, 0x00, 0xA0, 0x07, 0x06, 0x05, 0x2B, 0x81,
    0x04, 0x00, 0x23, 0xA1, 0x81, 0x89, 0x03, 0x81, 0x86, 0x00,
    0x04, 0x00, 0x71, 0x53, 0x4C, 0x65, 0x53, 0xEA, 0xD4, 0x4A,
    0x5F, 0x47, 0xD6, 0x48, 0xBA, 0xED, 0x1C, 0xC6, 0xF6, 0xC3,
    0xF0, 0x3E, 0x22, 0xB6, 0x3C, 0x84, 0x6A, 0xF6, 0xE4, 0x22,
    0x64, 0xF0, 0xFB, 0xF2, 0xB3, 0xAD, 0x99, 0x31, 0x45, 0x2C,
    0xC4, 0x1A, 0x18, 0xF6, 0x97, 0xCD, 0x22, 0xDA, 0xD3, 0xAA,
    0x3F, 0x64, 0x8C, 0x2C, 0xAE, 0x87, 0xE3, 0xE0, 0xD7, 0xE8,
    0x41, 0x05, 0x84, 0xA0, 0xDE, 0x0C, 0xD8, 0x00, 0x3B, 0x6F,
    0x2B, 0x94, 0x8F, 0x75, 0xC1, 0x39, 0x93, 0xDE, 0xD9, 0xB7,
    0x6D, 0x45, 0x6C, 0xDE, 0xCA, 0xCB, 0x65, 0x6E, 0xBA, 0x60,
    0x3F, 0x36, 0x70, 0xD1, 0x08, 0x28, 0x86, 0x49, 0x7F, 0x79,
    0x17, 0x57, 0x7B, 0x71, 0x2F, 0xCB, 0xB2, 0x3C, 0xBA, 0xE1,
    0xFF, 0xAA, 0x27, 0x29, 0xB7, 0x70, 0x2F, 0x4E, 0x32, 0x4B,
    0x86, 0xE7, 0x38, 0x66, 0x7B, 0xA5, 0x48, 0xB1, 0xA0, 0x08,
    0xD4, 0x20, 0x9A
};

static const unsigned char ecc_derived_521[] = {
    0x00, 0xD6, 0x7C, 0x04, 0xAC, 0xF7, 0x70, 0x65, 0x82, 0xA5,
    0x34, 0x87, 0x67, 0x23, 0x5F, 0xD5, 0xD0, 0x1F, 0x7F, 0x28,
    0x3B, 0xF3, 0x01, 0xBE, 0x77, 0x0F, 0x50, 0x73, 0xF3, 0x6E,
    0x70, 0x4D, 0xC6, 0x35, 0x0D, 0x8D, 0xBA, 0xC2, 0x8C, 0x37,
    0xA0, 0x79, 0x49, 0x54, 0xBF, 0x52, 0xCA, 0xF4, 0x60, 0x2B,
    0xC2, 0xCD, 0x3E, 0xED, 0xDA, 0x5F, 0xB5, 0xFE, 0x53, 0xDD,
    0x1A, 0xA5, 0xDB, 0x71, 0x4A, 0xCD
};
#endif /* WP_HAVE_EC_P384 */

#endif /* WP_HAVE_ECDH */

#ifdef WP_HAVE_ECKEYGEN

static int test_eckeygen_name_ex(const char *name, int setEncoding, int expectFail) {
    int err;
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *key = NULL;
    (void)expectFail;

    PRINT_MSG("Create public key context");
    err = (ctx = EVP_PKEY_CTX_new_from_name(wpLibCtx, "EC", NULL)) == NULL;
    if (err == 0) {
        PRINT_MSG("Initialize key generation");
        err = EVP_PKEY_keygen_init(ctx) != 1;
    }
    if (err == 0) {
        PRINT_MSG("Set named curve");
        err = EVP_PKEY_CTX_ctrl_str(ctx, "ec_paramgen_curve", name) != 1;
    }
    if (err == 0 && setEncoding) {
        /* For now only testing explicitly setting named curve encoding */
        err = EVP_PKEY_CTX_ctrl_str(ctx, "ec_param_enc",
                OSSL_PKEY_EC_ENCODING_GROUP) != 1;
    }
    if (err == 0) {
        PRINT_MSG("Generate key");
        err = EVP_PKEY_keygen(ctx, &key) != 1;
    #if defined(HAVE_FIPS) || defined(HAVE_FIPS_VERSION)
        if (expectFail) {
            err = err != 1;
            if (err == 0) {
                PRINT_MSG("Key gen failed, expected"
                          "(P-192 not allowed w/ FIPS)");
            }
            else {
                PRINT_MSG("Key gen succeeded, unexpected"
                          "(P-192 not allowed w/FIPS)");
            }
        }
    #endif /* HAVE_FIPS || HAVE_FIPS_VERSION */
    }

    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(ctx);

    return err;
}

int test_eckeygen_name(void *data) {
    int err = 0;
    (void)data;
#ifdef WP_HAVE_EC_P192
#if defined(HAVE_FIPS) || defined(HAVE_FIPS_VERSION)
    err = test_eckeygen_name_ex("P-192", 0, 1);
#else
    err = test_eckeygen_name_ex("P-192", 0, 0);
    if (err == 0) {
        err = test_eckeygen_name_ex("P-192", 1, 0);
    }
    if (err == 0) {
        err = test_eckeygen_name_ex(SN_X9_62_prime192v1, 1, 0);
    }
#endif
#endif
#ifdef WP_HAVE_EC_P224
    if (err == 0) {
        err = test_eckeygen_name_ex("P-224", 0, 0);
    }
    if (err == 0) {
        err = test_eckeygen_name_ex("P-224", 1, 0);
    }
    if (err == 0) {
        err = test_eckeygen_name_ex(SN_secp224r1, 1, 0);
    }
#endif
#ifdef WP_HAVE_EC_P256
    if (err == 0) {
        err = test_eckeygen_name_ex("P-256", 0, 0);
    }
    if (err == 0) {
        err = test_eckeygen_name_ex("P-256", 1, 0);
    }
    if (err == 0) {
        err = test_eckeygen_name_ex(SN_X9_62_prime256v1, 1, 0);
    }
#endif
#ifdef WP_HAVE_EC_P384
    if (err == 0) {
        err = test_eckeygen_name_ex("P-384", 0, 0);
    }
    if (err == 0) {
        err = test_eckeygen_name_ex("P-384", 1, 0);
    }
    if (err == 0) {
        err = test_eckeygen_name_ex(SN_secp384r1, 1, 0);
    }
#endif
#ifdef WP_HAVE_EC_P521
    if (err == 0) {
        err = test_eckeygen_name_ex("P-521", 0, 0);
    }
    if (err == 0) {
        err = test_eckeygen_name_ex("P-521", 1, 0);
    }
    if (err == 0) {
        err = test_eckeygen_name_ex(SN_secp521r1, 1, 0);
    }
#endif

    return err;
}

#ifdef WP_HAVE_EC_P192
int test_eckeygen_p192(void *data)
{
    int err;
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *key = NULL;

    (void)data;

    PRINT_MSG("Create public key context");
    err = (ctx = EVP_PKEY_CTX_new_from_name(wpLibCtx, "EC", NULL)) == NULL;
    if (err == 0) {
        PRINT_MSG("Initialize key generation");
        err = EVP_PKEY_keygen_init(ctx) != 1;
    }
    if (err == 0) {
        PRINT_MSG("Set named curve NID");
        err = EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx,
                                                     NID_X9_62_prime192v1) != 1;
    }
    if (err == 0) {
        PRINT_MSG("Generate key");
        err = EVP_PKEY_keygen(ctx, &key) != 1;
    #if defined(HAVE_FIPS) || defined(HAVE_FIPS_VERSION)
        err = err != 1;
        if (err == 0) {
            PRINT_MSG("Key gen failed, expected (P-192 not allowed w/ FIPS)");
        }
        else {
            PRINT_MSG("Key gen succeeded, unexpected (P-192 not allowed w/  "
                "FIPS)");
        }
    #endif /* HAVE_FIPS || HAVE_FIPS_VERSION */
    }

    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(ctx);

    return err;
}
#endif /* WP_HAVE_EC_P192 */

#ifdef WP_HAVE_EC_P224
int test_eckeygen_p224(void *data)
{
    int err;
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *key = NULL;

    (void)data;

    PRINT_MSG("Create public key context");
    err = (ctx = EVP_PKEY_CTX_new_from_name(wpLibCtx, "EC", NULL)) == NULL;
    if (err == 0) {
        PRINT_MSG("Initialize key generation");
        err = EVP_PKEY_keygen_init(ctx) != 1;
    }
    if (err == 0) {
        PRINT_MSG("Set named curve NID");
        err = EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx,
                                                     NID_secp224r1) != 1;
    }
    if (err == 0) {
        PRINT_MSG("Generate key");
        err = EVP_PKEY_keygen(ctx, &key) != 1;
    }

    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(ctx);

    return err;
}
#endif /* WP_HAVE_EC_P224 */

#ifdef WP_HAVE_EC_P256
int test_eckeygen_p256(void *data)
{
    int err;
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *key = NULL;

    (void)data;

    PRINT_MSG("Create public key context");
    err = (ctx = EVP_PKEY_CTX_new_from_name(wpLibCtx, "EC", NULL)) == NULL;
    if (err == 0) {
        PRINT_MSG("Initialize key generation");
        err = EVP_PKEY_keygen_init(ctx) != 1;
    }
    if (err == 0) {
        PRINT_MSG("Set named curve NID");
        err = EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx,
                                                     NID_X9_62_prime256v1) != 1;
    }
    if (err == 0) {
        PRINT_MSG("Generate key");
        err = EVP_PKEY_keygen(ctx, &key) != 1;
    }

    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(ctx);

    return err;
}

/* get_params for the ECC encoded public key must size the export buffer from
 * data_size, not a stale/zero return_size. Compare a stale-return_size export
 * against a known-good fresh export of the same key. */
int test_ecc_p256_get_params_stale_ret(void *data)
{
    int err = 0;
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *key = NULL;
    unsigned char ref[128];
    unsigned char readback[128];
    size_t refLen = 0;
    OSSL_PARAM params[2];

    (void)data;

    PRINT_MSG("P-256 encoded pub key get_params with stale return_size");

    err = (ctx = EVP_PKEY_CTX_new_from_name(wpLibCtx, "EC", NULL)) == NULL;
    if (err == 0) {
        err = EVP_PKEY_keygen_init(ctx) != 1;
    }
    if (err == 0) {
        err = EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx,
                                                     NID_X9_62_prime256v1) != 1;
    }
    if (err == 0) {
        err = EVP_PKEY_keygen(ctx, &key) != 1;
    }

    /* Reference export via a fresh param. Its return_size defaults to
     * OSSL_PARAM_UNMODIFIED, so this block succeeds even with the bug; the
     * stale-return_size query below is the actual regression check. */
    if (err == 0) {
        params[0] = OSSL_PARAM_construct_octet_string(
            OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, ref, sizeof(ref));
        params[1] = OSSL_PARAM_construct_end();
        if (EVP_PKEY_get_params(key, params) != 1) {
            PRINT_ERR_MSG("reference encoded pub key get_params failed");
            err = 1;
        }
        else {
            refLen = params[0].return_size;
        }
    }
    if (err == 0 && (refLen == 0 || refLen > sizeof(ref))) {
        PRINT_ERR_MSG("unexpected encoded pub key length: %zu", refLen);
        err = 1;
    }

    /* Same query with return_size forced to 0 to mimic a reused param. */
    if (err == 0) {
        memset(readback, 0, sizeof(readback));
        params[0] = OSSL_PARAM_construct_octet_string(
            OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, readback, sizeof(readback));
        params[0].return_size = 0;
        params[1] = OSSL_PARAM_construct_end();
        if (EVP_PKEY_get_params(key, params) != 1) {
            PRINT_ERR_MSG("encoded pub key get_params failed with stale "
                          "return_size");
            err = 1;
        }
    }
    if (err == 0 && params[0].return_size != refLen) {
        PRINT_ERR_MSG("encoded pub key return_size wrong: %zu vs %zu",
                      params[0].return_size, refLen);
        err = 1;
    }
    if (err == 0 && memcmp(readback, ref, refLen) != 0) {
        PRINT_ERR_MSG("encoded pub key bytes not returned correctly");
        err = 1;
    }

    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(ctx);
    return err;
}

/* The order from wolfProvider must match the one from the OpenSSL default
 * provider. xmlsec reads it to size ECDSA signatures in XML. */
static int test_ecc_get_order_curve(const char* curve)
{
    int err = 0;
    EVP_PKEY* wpKey = NULL;
    EVP_PKEY* osslKey = NULL;
    BIGNUM* wpOrder = NULL;
    BIGNUM* osslOrder = NULL;
    BIGNUM* bufOrder = NULL;
    unsigned char buf[128];
    OSSL_PARAM params[2];

    PRINT_MSG("Get the order of %s", curve);

    wpKey = EVP_PKEY_Q_keygen(wpLibCtx, NULL, "EC", curve);
    osslKey = EVP_PKEY_Q_keygen(osslLibCtx, NULL, "EC", curve);
    if ((wpKey == NULL) || (osslKey == NULL)) {
        PRINT_ERR_MSG("Key generation failed for %s", curve);
        err = 1;
    }
    if ((err == 0) && (EVP_PKEY_get_bn_param(wpKey, OSSL_PKEY_PARAM_EC_ORDER,
            &wpOrder) != 1)) {
        PRINT_ERR_MSG("No order from wolfProvider for %s", curve);
        err = 1;
    }
    if ((err == 0) && (EVP_PKEY_get_bn_param(osslKey,
            OSSL_PKEY_PARAM_EC_ORDER, &osslOrder) != 1)) {
        PRINT_ERR_MSG("No order from OpenSSL for %s", curve);
        err = 1;
    }
    if ((err == 0) && (BN_cmp(wpOrder, osslOrder) != 0)) {
        PRINT_ERR_MSG("Order differs from OpenSSL for %s", curve);
        err = 1;
    }
    /* A larger buffer that was not cleared must still give the right order. */
    if (err == 0) {
        memset(buf, 0xff, sizeof(buf));
        params[0] = OSSL_PARAM_construct_BN(OSSL_PKEY_PARAM_EC_ORDER, buf,
            sizeof(buf));
        params[1] = OSSL_PARAM_construct_end();
        if ((EVP_PKEY_get_params(wpKey, params) != 1) ||
                (OSSL_PARAM_get_BN(&params[0], &bufOrder) != 1) ||
                (BN_cmp(bufOrder, osslOrder) != 0)) {
            PRINT_ERR_MSG("Order wrong in a larger uncleared buffer for %s",
                curve);
            err = 1;
        }
    }

    BN_free(bufOrder);
    BN_free(osslOrder);
    BN_free(wpOrder);
    EVP_PKEY_free(osslKey);
    EVP_PKEY_free(wpKey);
    return err;
}

int test_ecc_get_order(void *data)
{
    int err = 0;

    (void)data;

    err = test_ecc_get_order_curve("P-256");
#ifdef WP_HAVE_EC_P384
    if (err == 0) {
        err = test_ecc_get_order_curve("P-384");
    }
#endif
#ifdef WP_HAVE_EC_P521
    if (err == 0) {
        err = test_ecc_get_order_curve("P-521");
    }
#endif
    return err;
}
#endif /* WP_HAVE_EC_P256 */

#ifdef WP_HAVE_EC_P384
int test_eckeygen_p384(void *data)
{
    int err;
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *key = NULL;

    (void)data;

    PRINT_MSG("Create public key context");
    err = (ctx = EVP_PKEY_CTX_new_from_name(wpLibCtx, "EC", NULL)) == NULL;
    if (err == 0) {
        PRINT_MSG("Initialize key generation");
        err = EVP_PKEY_keygen_init(ctx) != 1;
    }
    if (err == 0) {
        PRINT_MSG("Set named curve NID");
        err = EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, NID_secp384r1) != 1;
    }
    if (err == 0) {
        PRINT_MSG("Generate key");
        err = EVP_PKEY_keygen(ctx, &key) != 1;
    }

    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(ctx);

    return err;
}
#endif /* WP_HAVE_EC_P384 */

#ifdef WP_HAVE_EC_P521
int test_eckeygen_p521(void *data)
{
    int err;
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *key = NULL;

    (void)data;

    PRINT_MSG("Create public key context");
    err = (ctx = EVP_PKEY_CTX_new_from_name(wpLibCtx, "EC", NULL)) == NULL;
    if (err == 0) {
        PRINT_MSG("Initialize key generation");
        err = EVP_PKEY_keygen_init(ctx) != 1;
    }
    if (err == 0) {
        PRINT_MSG("Set named curve NID");
        err = EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, NID_secp521r1) != 1;
    }
    if (err == 0) {
        PRINT_MSG("Generate key");
        err = EVP_PKEY_keygen(ctx, &key) != 1;
    }

    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(ctx);

    return err;
}
#endif /* WP_HAVE_EC_P521 */

#ifdef WP_HAVE_X25519
int test_eckeygen_x25519(void *data)
{
    int err;
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *key = NULL;

    (void)data;

    PRINT_MSG("Create public key context");
    err = (ctx = EVP_PKEY_CTX_new_from_name(wpLibCtx, "X25519", NULL)) == NULL;
    if (err == 0) {
        PRINT_MSG("Initialize key generation");
        err = EVP_PKEY_keygen_init(ctx) != 1;
    }
    if (err == 0) {
        PRINT_MSG("Generate key");
        err = EVP_PKEY_keygen(ctx, &key) != 1;
    }

    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(ctx);

    return err;
}
#endif /* WP_HAVE_X25519 */

#ifdef WP_HAVE_X448
int test_eckeygen_x448(void *data)
{
    int err;
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *key = NULL;

    (void)data;

    PRINT_MSG("Create public key context");
    err = (ctx = EVP_PKEY_CTX_new_from_name(wpLibCtx, "X448", NULL)) == NULL;
    if (err == 0) {
        PRINT_MSG("Initialize key generation");
        err = EVP_PKEY_keygen_init(ctx) != 1;
    }
    if (err == 0) {
        PRINT_MSG("Generate key");
        err = EVP_PKEY_keygen(ctx, &key) != 1;
    }

    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(ctx);

    return err;
}
#endif /* WP_HAVE_X448 */

#endif /* WP_HAVE_ECKEYGEN */

#ifdef WP_HAVE_ECDH

static int test_ecdh_derive(EVP_PKEY *key, EVP_PKEY *peerKey,
    unsigned char **pSecret, size_t expLen)
{
    int err;
    EVP_PKEY_CTX *ctx = NULL;
    unsigned char *secret = NULL;
    size_t outLen;

    err = (ctx = EVP_PKEY_CTX_new_from_pkey(wpLibCtx, key, NULL)) == NULL;
    if (err == 0) {
        err = EVP_PKEY_derive_init(ctx) != 1;
    }
    if (err == 0) {
        err = EVP_PKEY_derive_set_peer(ctx, peerKey) != 1;
    }
    if (err == 0) {
        err = EVP_PKEY_derive(ctx, NULL, &outLen) != 1;
    }
    if (err == 0) {
        err = (expLen == outLen) == 0;
    }
    if (err == 0) {
        err = (secret = (unsigned char*)OPENSSL_malloc(outLen)) == NULL;
    }
    if (err == 0) {
        err = EVP_PKEY_derive(ctx, secret, &outLen) != 1;
    }
    if (err == 0) {
        *pSecret = secret;
        secret = NULL;
    }

    OPENSSL_free(secret);
    EVP_PKEY_CTX_free(ctx);

    return err;
}

#ifdef WP_HAVE_ECKEYGEN
static int test_ecdh_keygen(int nid, const char* name, int len)
{
    int err;
    EVP_PKEY_CTX *kgCtx = NULL;
    EVP_PKEY *keyA = NULL;
    EVP_PKEY *keyB = NULL;
    unsigned char *secretA = NULL;
    unsigned char *secretB = NULL;

    err = (kgCtx = EVP_PKEY_CTX_new_from_name(wpLibCtx, name, NULL)) == NULL;
    if (err == 0) {
        err = EVP_PKEY_keygen_init(kgCtx) != 1;
    }
    if ((err == 0) && (nid != NID_undef)) {
        err = EVP_PKEY_CTX_set_ec_paramgen_curve_nid(kgCtx, nid) != 1;
    }
    if (err == 0) {
        err = EVP_PKEY_keygen(kgCtx, &keyA) != 1;
    }
    if (err == 0) {
        err = EVP_PKEY_keygen(kgCtx, &keyB) != 1;
    }
    if (err == 0) {
        PRINT_MSG("Derive secret A");
        err = test_ecdh_derive(keyA, keyB, &secretA, len);
    }
    if (err == 0) {
        PRINT_MSG("Derive secret B");
        err = test_ecdh_derive(keyB, keyA, &secretB, len);
    }
    if (err == 0) {
        PRINT_BUFFER("Secret A", secretA, len);
        PRINT_BUFFER("Secret B", secretB, len);
        err = memcmp(secretA, secretB, len) != 0;
        if (err != 0) {
            PRINT_ERR_MSG("Secrets do not match!");
        }
    }

    OPENSSL_free(secretA);
    OPENSSL_free(secretB);
    EVP_PKEY_free(keyB);
    EVP_PKEY_free(keyA);
    EVP_PKEY_CTX_free(kgCtx);

    return err;
}

#ifdef WP_HAVE_EC_P192
int test_ecdh_p192_keygen(void *data)
{
    int err;

    (void)data;

    err = test_ecdh_keygen(NID_X9_62_prime192v1, "EC", 24);
#if defined(HAVE_FIPS) || defined(HAVE_FIPS_VERSION)
    err = err != 1;
    if (err == 0) {
        PRINT_MSG("ECDH failed, expected (P-192 not allowed w/ FIPS)");
    }
    else {
        PRINT_MSG("ECDH succeeded, unexpected (P-192 not allowed w/ FIPS)");
    }
#endif /* HAVE_FIPS || HAVE_FIPS_VERSION */

    return err;
}
#endif /* WP_HAVE_EC_P192 */

#ifdef WP_HAVE_EC_P224
int test_ecdh_p224_keygen(void *data)
{
    (void)data;

    return test_ecdh_keygen(NID_secp224r1, "EC", 28);
}
#endif /* WP_HAVE_EC_P224 */

#ifdef WP_HAVE_EC_P256
int test_ecdh_p256_keygen(void *data)
{
    (void)data;

    return test_ecdh_keygen(NID_X9_62_prime256v1, "EC", 32);
}
#endif /* WP_HAVE_EC_P256 */

#ifdef WP_HAVE_EC_P384
int test_ecdh_p384_keygen(void *data)
{
    (void)data;

    return test_ecdh_keygen(NID_secp384r1, "EC", 48);
}
#endif /* WP_HAVE_EC_P384 */

#ifdef WP_HAVE_EC_P521
int test_ecdh_p521_keygen(void *data)
{
    (void)data;

    return test_ecdh_keygen(NID_secp521r1, "EC", 66);
}
#endif /* WP_HAVE_EC_P521 */

#ifdef WP_HAVE_X25519
int test_ecdh_x25519_keygen(void *data)
{
    (void)data;

    return test_ecdh_keygen(NID_undef, "X25519", 32);
}
#endif /* WP_HAVE_X25519 */

#ifdef WP_HAVE_X448
int test_ecdh_x448_keygen(void *data)
{
    (void)data;

    return test_ecdh_keygen(NID_undef, "X448", 56);
}
#endif /* WP_HAVE_X448 */
#endif /* WP_HAVE_ECKEYGEN */

static int test_ecdh(const unsigned char *privKey, size_t len,
    const unsigned char *peerPrivKey, size_t peerLen,
    const unsigned char *derived, size_t dLen,
    int pkeyType)
{
    int err = 0;
    EVP_PKEY_CTX *kgCtx = NULL;
    EVP_PKEY *keyA = NULL;
    EVP_PKEY *keyB = NULL;
    unsigned char *secretA = NULL;
    unsigned char *secretB = NULL;
    const unsigned char *p;

    p = privKey;
    keyA = d2i_PrivateKey(pkeyType, NULL, &p, len);
    if (keyA == NULL) {
        err = 1;
    }
    if (err == 0) {
        p = peerPrivKey;
        err = (keyB = d2i_PrivateKey(pkeyType, NULL, &p, peerLen)) == NULL;
    }
    if (err == 0) {
        PRINT_MSG("Derive secret A");
        err = test_ecdh_derive(keyA, keyB, &secretA, dLen);
    }
    if (err == 0) {
        PRINT_MSG("Derive secret B");
        err = test_ecdh_derive(keyB, keyA, &secretB, dLen);
    }
    if (err == 0) {
        PRINT_BUFFER("Secret A", secretA, dLen);
        PRINT_BUFFER("Secret B", secretB, dLen);
        err = memcmp(secretA, secretB, dLen) != 0;
        if (err != 0) {
            PRINT_ERR_MSG("Secrets do not match!");
        }
    }
    if (err == 0) {
        err = memcmp(secretA, derived, dLen) != 0;
        if (err != 0) {
            PRINT_ERR_MSG("Secret does not match, expected!");
        }
    }

    OPENSSL_free(secretA);
    OPENSSL_free(secretB);
    EVP_PKEY_free(keyB);
    EVP_PKEY_free(keyA);
    EVP_PKEY_CTX_free(kgCtx);

    return err;
}

#ifdef WP_HAVE_EC_P256
#ifdef WP_HAVE_EPKI_TEST
int test_ecc_encode_epki(void *data)
{
    int err = 0;
    const unsigned char* p = ecc_key_der_256;
    const unsigned char* op = ecc_key_der_256;
    EVP_PKEY* pkey = NULL;
    EVP_PKEY* osslKey = NULL;
    OSSL_ENCODER_CTX* typeEctx = NULL;
    unsigned char* typeData = NULL;
    size_t typeLen = 0;

    (void)data;

    /* Load a P-256 key into a wolfProvider-backed EVP_PKEY. */
    pkey = d2i_PrivateKey_ex(EVP_PKEY_EC, NULL, &p, sizeof(ecc_key_der_256),
        wpLibCtx, NULL);
    err = (pkey == NULL);

    if (err == 0) {
        /* Type-specific ECC encoding must reject a cipher rather than emit
         * an unencrypted private key. */
        typeEctx = OSSL_ENCODER_CTX_new_for_pkey(pkey, EVP_PKEY_KEYPAIR,
            "DER", "type-specific", "provider=libwolfprov");
        err = (typeEctx == NULL);
        if (err) {
            PRINT_ERR_MSG("Failed to create type-specific ECC encoder");
        }
    }
    if (err == 0) {
        err = OSSL_ENCODER_CTX_set_cipher(typeEctx, "AES-256-CBC", NULL) != 1;
        if (err) {
            PRINT_ERR_MSG("Failed to configure the ECC encoder cipher");
        }
    }
    if (err == 0) {
        err = OSSL_ENCODER_to_data(typeEctx, &typeData, &typeLen) == 1;
        if (err) {
            PRINT_ERR_MSG("Type-specific ECC encoder accepted a cipher");
        }
    }
    ERR_clear_error();
    OSSL_ENCODER_CTX_free(typeEctx);
    OPENSSL_free(typeData);

    if (err == 0) {
        PRINT_MSG("EncryptedPrivateKeyInfo DER: wolfProvider -> OpenSSL");
        err = test_epki_encode_decode(pkey, "DER", "provider=libwolfprov",
            osslLibCtx);
    }
    if (err == 0) {
        PRINT_MSG("EncryptedPrivateKeyInfo DER: wolfProvider -> wolfProvider");
        err = test_epki_encode_decode(pkey, "DER", "provider=libwolfprov",
            wpLibCtx);
    }
    if (err == 0) {
        PRINT_MSG("EncryptedPrivateKeyInfo PEM: wolfProvider -> OpenSSL");
        err = test_epki_encode_decode(pkey, "PEM", "provider=libwolfprov",
            osslLibCtx);
    }
    if (err == 0) {
        PRINT_MSG("EncryptedPrivateKeyInfo PEM: wolfProvider -> wolfProvider");
        err = test_epki_encode_decode(pkey, "PEM", "provider=libwolfprov",
            wpLibCtx);
    }

    /* Decode an OpenSSL-produced blob (foreign PBES2 params). */
    if (err == 0) {
        osslKey = d2i_PrivateKey_ex(EVP_PKEY_EC, NULL, &op,
            sizeof(ecc_key_der_256), osslLibCtx, NULL);
        err = (osslKey == NULL);
    }
    if (err == 0) {
        PRINT_MSG("EncryptedPrivateKeyInfo DER: OpenSSL -> wolfProvider");
        err = test_epki_encode_decode(osslKey, "DER", "provider=default",
            wpLibCtx);
    }
    if (err == 0) {
        PRINT_MSG("EncryptedPrivateKeyInfo PEM: OpenSSL -> wolfProvider");
        err = test_epki_encode_decode(osslKey, "PEM", "provider=default",
            wpLibCtx);
    }

    EVP_PKEY_free(osslKey);
    if (err == 0) {
        PRINT_MSG("PrivateKeyInfo DER with cipher set must encrypt");
        err = test_pki_cipher_encrypts(pkey, "DER", "provider=libwolfprov",
            wpLibCtx, 1);
    }
    if (err == 0) {
        PRINT_MSG("PrivateKeyInfo PEM with cipher set must encrypt");
        err = test_pki_cipher_encrypts(pkey, "PEM", "provider=libwolfprov",
            wpLibCtx, 1);
    }
    if (err == 0) {
        PRINT_MSG("PrivateKeyInfo PEM with cipher set: wolfProvider -> OpenSSL");
        err = test_pki_cipher_encrypts(pkey, "PEM", "provider=libwolfprov",
            osslLibCtx, 0);
    }

    EVP_PKEY_free(pkey);

    return err;
}
#endif /* WP_HAVE_EPKI_TEST */

int test_ecdh_invalid_kdf_strings(void *data)
{
    int err = 0;
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *key = NULL;
    const unsigned char *p = ecc_key_der_256;
    char *invalidKdfs[] = {
        (char *)"X",
        (char *)"X942",
        (char *)"X942KDF",
        (char *)"X942KDF-AS",
        (char *)OSSL_KDF_NAME_X942KDF_ASN1,
#ifndef HAVE_X963_KDF
        (char *)OSSL_KDF_NAME_X963KDF,
#endif
    };
    size_t i;

    (void)data;

    PRINT_MSG("Reject invalid ECDH KDF type strings");

    key = d2i_PrivateKey_ex(EVP_PKEY_EC, NULL, &p, sizeof(ecc_key_der_256),
        wpLibCtx, NULL);
    err = key == NULL;
    if (err == 0) {
        ctx = EVP_PKEY_CTX_new_from_pkey(wpLibCtx, key, NULL);
        err = ctx == NULL;
    }
    if (err == 0) {
        err = EVP_PKEY_derive_init(ctx) != 1;
    }
    for (i = 0; (err == 0) && (i < (sizeof(invalidKdfs) / sizeof(*invalidKdfs)));
            i++) {
        OSSL_PARAM params[2];

        params[0] = OSSL_PARAM_construct_utf8_string(
            OSSL_EXCHANGE_PARAM_KDF_TYPE, invalidKdfs[i], 0);
        params[1] = OSSL_PARAM_construct_end();

        err = EVP_PKEY_CTX_set_params(ctx, params) > 0;
        if (err != 0) {
            PRINT_ERR_MSG("Accepted invalid ECDH KDF type: %s", invalidKdfs[i]);
        }
    }

    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(key);

    return err;
}

#ifdef USE_ECC_B_PARAM
/* Build a P-256 public key from raw X and Y ordinates. */
static EVP_PKEY* test_ecdh_peer_from_xy(const BIGNUM* x, const BIGNUM* y)
{
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *key = NULL;
    OSSL_PARAM_BLD *bld = NULL;
    OSSL_PARAM *params = NULL;

    bld = OSSL_PARAM_BLD_new();
    if (bld != NULL) {
        if ((OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME,
                 "prime256v1", 0) == 1) &&
            (OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_EC_PUB_X, x) == 1) &&
            (OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_EC_PUB_Y, y) == 1)) {
            params = OSSL_PARAM_BLD_to_param(bld);
        }
        OSSL_PARAM_BLD_free(bld);
    }
    if (params != NULL) {
        ctx = EVP_PKEY_CTX_new_from_name(wpLibCtx, "EC", NULL);
    }
    if (ctx != NULL) {
        if ((EVP_PKEY_fromdata_init(ctx) != 1) ||
            (EVP_PKEY_fromdata(ctx, &key, EVP_PKEY_PUBLIC_KEY, params) != 1)) {
            EVP_PKEY_free(key);
            key = NULL;
        }
        EVP_PKEY_CTX_free(ctx);
    }
    OSSL_PARAM_free(params);

    return key;
}

/* Set raw X and Y ordinates on an existing key. */
static int test_ecdh_set_xy(EVP_PKEY* key, const BIGNUM* x, const BIGNUM* y)
{
    int rc = 0;
    OSSL_PARAM_BLD *bld = NULL;
    OSSL_PARAM *params = NULL;

    bld = OSSL_PARAM_BLD_new();
    if (bld != NULL) {
        if ((OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_EC_PUB_X, x) == 1) &&
            (OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_EC_PUB_Y, y) == 1)) {
            params = OSSL_PARAM_BLD_to_param(bld);
        }
        OSSL_PARAM_BLD_free(bld);
    }
    if (params != NULL) {
        rc = EVP_PKEY_set_params(key, params);
    }
    OSSL_PARAM_free(params);

    return rc;
}

/* A public key that is not on the named curve must be rejected wherever it can
 * be supplied - a key exchange against one leaks our private key. Rejecting it
 * must also leave a key that already held a good point alone. */
int test_ecdh_invalid_curve_peer(void *data)
{
    int err;
    EVP_PKEY *key = NULL;
    EVP_PKEY *peer = NULL;
    EVP_PKEY *onCurve = NULL;
    EVP_PKEY *offCurve = NULL;
    BIGNUM *x = NULL;
    BIGNUM *y = NULL;
    BIGNUM *badY = NULL;
    unsigned char *secret = NULL;
    const unsigned char *p;

    (void)data;

    PRINT_MSG("Reject ECDH peer key that is not on the curve");

    p = ecc_key_der_256;
    key = d2i_PrivateKey_ex(EVP_PKEY_EC, NULL, &p, sizeof(ecc_key_der_256),
        wpLibCtx, NULL);
    err = key == NULL;
    if (err == 0) {
        p = ecc_peerkey_der_256;
        peer = d2i_PrivateKey_ex(EVP_PKEY_EC, NULL, &p,
            sizeof(ecc_peerkey_der_256), wpLibCtx, NULL);
        err = peer == NULL;
    }
    if (err == 0) {
        err = EVP_PKEY_get_bn_param(peer, OSSL_PKEY_PARAM_EC_PUB_X, &x) != 1;
    }
    if (err == 0) {
        err = EVP_PKEY_get_bn_param(peer, OSSL_PKEY_PARAM_EC_PUB_Y, &y) != 1;
    }
    if (err == 0) {
        /* (X, Y + 1) satisfies X != 0 but is not on P-256. */
        err = (badY = BN_dup(y)) == NULL;
    }
    if (err == 0) {
        err = BN_add_word(badY, 1) != 1;
    }

    if (err == 0) {
        PRINT_MSG("Import of an off-curve point must fail");
        offCurve = test_ecdh_peer_from_xy(x, badY);
        err = offCurve != NULL;
        if (err != 0) {
            PRINT_ERR_MSG("Imported public key not on the curve");
        }
    }
    if (err == 0) {
        PRINT_MSG("Setting an off-curve point on a live key must fail");
        err = test_ecdh_set_xy(peer, x, badY) == 1;
        if (err != 0) {
            PRINT_ERR_MSG("Set public key not on the curve");
        }
    }
    if (err == 0) {
        PRINT_MSG("Rejected point must leave the peer key as it was");
        err = test_ecdh_derive(key, peer, &secret, sizeof(ecc_derived_256));
        if (err != 0) {
            PRINT_ERR_MSG("Rejected point destroyed the peer's public key");
        }
    }
    if (err == 0) {
        err = memcmp(secret, ecc_derived_256, sizeof(ecc_derived_256)) != 0;
        if (err != 0) {
            PRINT_ERR_MSG("Secret does not match, expected!");
        }
        OPENSSL_free(secret);
        secret = NULL;
    }

    if (err == 0) {
        PRINT_MSG("Ordinates of a real point are still accepted");
        onCurve = test_ecdh_peer_from_xy(x, y);
        err = onCurve == NULL;
    }
    if (err == 0) {
        err = test_ecdh_derive(key, onCurve, &secret, sizeof(ecc_derived_256));
    }
    if (err == 0) {
        err = memcmp(secret, ecc_derived_256, sizeof(ecc_derived_256)) != 0;
        if (err != 0) {
            PRINT_ERR_MSG("Secret does not match, expected!");
        }
    }

    OPENSSL_free(secret);
    BN_free(badY);
    BN_free(y);
    BN_free(x);
    EVP_PKEY_free(offCurve);
    EVP_PKEY_free(onCurve);
    EVP_PKEY_free(peer);
    EVP_PKEY_free(key);

    return err;
}
#endif /* USE_ECC_B_PARAM */

#if defined(HAVE_X963_KDF) && defined(WP_HAVE_SHA256)
/* ECDH derive with X9.63 KDF set the way CMS does (cms_ec.c). */
static int test_ecdh_derive_with_x963(OSSL_LIB_CTX* libCtx, EVP_PKEY *key,
    EVP_PKEY *peerKey, const char* mdName, size_t outLen,
    const unsigned char* ukm, size_t ukmLen, unsigned char *out)
{
    int err = 0;
    EVP_PKEY_CTX *ctx = NULL;
    OSSL_PARAM params[4];
    OSSL_PARAM *p = params;
    size_t derivedLen = 1;

    ctx = EVP_PKEY_CTX_new_from_pkey(libCtx, key, NULL);
    err = ctx == NULL;
    if (err == 0) {
        err = EVP_PKEY_derive_init(ctx) != 1;
    }
    if (err == 0) {
        err = EVP_PKEY_derive_set_peer(ctx, peerKey) != 1;
    }
    if (err == 0) {
        err = EVP_PKEY_CTX_set_ecdh_kdf_type(ctx,
            EVP_PKEY_ECDH_KDF_X9_63) != 1;
    }
    if (err == 0) {
        *p++ = OSSL_PARAM_construct_utf8_string(OSSL_EXCHANGE_PARAM_KDF_DIGEST,
            (char*)mdName, 0);
        if (outLen != 0) {
            *p++ = OSSL_PARAM_construct_size_t(OSSL_EXCHANGE_PARAM_KDF_OUTLEN,
                &outLen);
        }
        if (ukm != NULL && ukmLen > 0) {
            *p++ = OSSL_PARAM_construct_octet_string(
                OSSL_EXCHANGE_PARAM_KDF_UKM, (unsigned char*)ukm, ukmLen);
        }
        *p = OSSL_PARAM_construct_end();

        err = EVP_PKEY_CTX_set_params(ctx, params) != 1;
    }
    if (err == 0) {
        err = EVP_PKEY_CTX_get_ecdh_kdf_type(ctx) != EVP_PKEY_ECDH_KDF_X9_63;
    }
    if (err == 0) {
        err = (EVP_PKEY_derive(ctx, NULL, &derivedLen) != 1) ||
            (derivedLen != outLen);
    }
    if ((err == 0) && (outLen == 0)) {
        err = EVP_PKEY_derive(ctx, out, &derivedLen) > 0;
        ERR_clear_error();
    }
    else if (err == 0) {
        err = EVP_PKEY_derive(ctx, out, &derivedLen) != 1;
    }
    if (err == 0 && derivedLen != outLen) {
        PRINT_ERR_MSG("KDF output length %zu != requested %zu", derivedLen,
            outLen);
        err = 1;
    }

    EVP_PKEY_CTX_free(ctx);
    return err;
}

int test_ecdh_x963_kdf(void *data)
{
    int err = 0;
    EVP_PKEY *keyA = NULL;
    EVP_PKEY *keyB = NULL;
    EVP_PKEY *osslKeyA = NULL;
    EVP_PKEY *osslKeyB = NULL;
    const unsigned char *p;
    unsigned char wpOut[64];
    unsigned char refOut[64];
    static const unsigned char ukm[] = {
        0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18,
        0x29, 0x3a, 0x4b, 0x5c, 0x6d, 0x7e, 0x8f, 0x90
    };
    /* The X9.63 KDF requires (outLen + hashLen - 1)/hashLen counter blocks; we
     * cover outLen < hashLen, outLen == hashLen, and outLen > hashLen so more
     * than one counter iteration runs. */
    static const struct {
        const char* md;
        size_t outLen;
        int withUkm;
    } cases[] = {
        { "SHA256", 16, 0 },
        { "SHA256", 32, 0 },
        { "SHA256", 48, 0 },
        { "SHA256", 32, 1 },
    };
    size_t i;

    (void)data;

    PRINT_MSG("ECDH X9.63 KDF derivation");

    p = ecc_key_der_256;
    keyA = d2i_PrivateKey_ex(EVP_PKEY_EC, NULL, &p, sizeof(ecc_key_der_256),
        wpLibCtx, NULL);
    err = keyA == NULL;
    if (err == 0) {
        p = ecc_peerkey_der_256;
        keyB = d2i_PrivateKey_ex(EVP_PKEY_EC, NULL, &p,
            sizeof(ecc_peerkey_der_256), wpLibCtx, NULL);
        err = keyB == NULL;
    }
    if (err == 0) {
        p = ecc_key_der_256;
        osslKeyA = d2i_PrivateKey_ex(EVP_PKEY_EC, NULL, &p,
            sizeof(ecc_key_der_256), osslLibCtx, NULL);
        err = osslKeyA == NULL;
    }
    if (err == 0) {
        p = ecc_peerkey_der_256;
        osslKeyB = d2i_PrivateKey_ex(EVP_PKEY_EC, NULL, &p,
            sizeof(ecc_peerkey_der_256), osslLibCtx, NULL);
        err = osslKeyB == NULL;
    }

    for (i = 0; (err == 0) && (i < sizeof(cases) / sizeof(cases[0])); ++i) {
        const unsigned char *ukmPtr = cases[i].withUkm ? ukm : NULL;
        size_t ukmLen = cases[i].withUkm ? sizeof(ukm) : 0;

        memset(wpOut, 0, sizeof(wpOut));
        memset(refOut, 0, sizeof(refOut));

        err = test_ecdh_derive_with_x963(wpLibCtx, keyA, keyB, cases[i].md,
            cases[i].outLen, ukmPtr, ukmLen, wpOut);
        if (err == 0) {
            err = test_ecdh_derive_with_x963(osslLibCtx, osslKeyA,
                osslKeyB, cases[i].md, cases[i].outLen, ukmPtr, ukmLen,
                refOut);
        }
        if (err == 0 && memcmp(wpOut, refOut, cases[i].outLen) != 0) {
            PRINT_ERR_MSG("X9.63 KDF output mismatch (md=%s outLen=%zu ukm=%d)",
                cases[i].md, cases[i].outLen, cases[i].withUkm);
            PRINT_BUFFER("wolfProvider", wpOut, cases[i].outLen);
            PRINT_BUFFER("OpenSSL", refOut, cases[i].outLen);
            err = 1;
        }
        /* Any tail bytes beyond outLen must remain untouched - guards against
         * the derive writing past the requested length. */
        if (err == 0) {
            size_t j;
            for (j = cases[i].outLen; j < sizeof(wpOut); ++j) {
                if (wpOut[j] != 0) {
                    PRINT_ERR_MSG("KDF wrote past requested length at byte %zu",
                        j);
                    err = 1;
                    break;
                }
            }
        }
    }

    if (err == 0) {
        PRINT_MSG("X9.63 KDF output length must be set before deriving");
        err = test_ecdh_derive_with_x963(osslLibCtx, osslKeyA, osslKeyB,
            "SHA256", 0, NULL, 0, refOut) ||
            test_ecdh_derive_with_x963(wpLibCtx, keyA, keyB, "SHA256", 0,
                NULL, 0, wpOut);
    }

    EVP_PKEY_free(keyA);
    EVP_PKEY_free(keyB);
    EVP_PKEY_free(osslKeyA);
    EVP_PKEY_free(osslKeyB);

    return err;
}
#endif /* HAVE_X963_KDF && WP_HAVE_SHA256 */

#if defined(HAVE_X963_KDF) && defined(HAVE_AES_KEYWRAP) && \
    defined(WP_HAVE_AESCBC) && defined(WP_HAVE_SHA1) && !defined(OPENSSL_NO_CMS)
/* CMS EC recipient (cms_kari.c): encrypt in encCtx, decrypt in decCtx. */
static int test_ecdh_cms_kari_dir(OSSL_LIB_CTX *encCtx, OSSL_LIB_CTX *decCtx)
{
    static const char msg[] = "CMS EC key agreement";
    int err;
    const unsigned char *p = ecc_key_der_256;
    X509 *cert = NULL;
    EVP_PKEY *key = NULL;
    STACK_OF(X509) *recips = NULL;
    EVP_CIPHER *cipher = NULL;
    CMS_ContentInfo *cms = NULL;
    CMS_ContentInfo *dec = NULL;
    BIO *in = NULL;
    BIO *der = NULL;
    BIO *out = NULL;
    char *outData = NULL;

    in = BIO_new_file(CERTS_DIR "/server-ecc.pem", "r");
    cert = X509_new_ex(encCtx, NULL);
    err = (in == NULL) || (cert == NULL) ||
        (PEM_read_bio_X509(in, &cert, NULL, NULL) == NULL);
    BIO_free(in);
    in = NULL;
    if (err == 0) {
        recips = sk_X509_new_null();
        err = (recips == NULL) || (sk_X509_push(recips, cert) != 1);
    }
    if (err == 0) {
        cipher = EVP_CIPHER_fetch(encCtx, "AES-128-CBC", NULL);
        in = BIO_new_mem_buf(msg, sizeof(msg) - 1);
        der = BIO_new(BIO_s_mem());
        out = BIO_new(BIO_s_mem());
        err = (cipher == NULL) || (in == NULL) || (der == NULL) ||
            (out == NULL);
    }
    if (err == 0) {
        cms = CMS_encrypt_ex(recips, in, cipher, CMS_BINARY, encCtx, NULL);
        err = (cms == NULL) || (i2d_CMS_bio(der, cms) != 1);
    }
    if (err == 0) {
        key = d2i_PrivateKey_ex(EVP_PKEY_EC, NULL, &p,
            sizeof(ecc_key_der_256), decCtx, NULL);
        dec = CMS_ContentInfo_new_ex(decCtx, NULL);
        err = (key == NULL) || (dec == NULL) ||
            (d2i_CMS_bio(der, &dec) == NULL);
    }
    if (err == 0) {
        err = CMS_decrypt(dec, key, NULL, NULL, out, CMS_BINARY) != 1;
    }
    if (err == 0) {
        err = (BIO_get_mem_data(out, &outData) != (long)(sizeof(msg) - 1)) ||
            (memcmp(outData, msg, sizeof(msg) - 1) != 0);
    }

    BIO_free(out);
    BIO_free(der);
    BIO_free(in);
    CMS_ContentInfo_free(dec);
    CMS_ContentInfo_free(cms);
    EVP_CIPHER_free(cipher);
    sk_X509_free(recips);
    EVP_PKEY_free(key);
    X509_free(cert);

    return err;
}

int test_ecdh_cms_kari(void *data)
{
    int err;

    (void)data;

    PRINT_MSG("CMS EC recipient: wolfProvider encrypt, OpenSSL decrypt");
    err = test_ecdh_cms_kari_dir(wpLibCtx, osslLibCtx);
    if (err == 0) {
        PRINT_MSG("CMS EC recipient: OpenSSL encrypt, wolfProvider decrypt");
        err = test_ecdh_cms_kari_dir(osslLibCtx, wpLibCtx);
    }

    return err;
}
#endif /* HAVE_X963_KDF && HAVE_AES_KEYWRAP && WP_HAVE_AESCBC ... */
#endif /* WP_HAVE_EC_P256 */

#ifdef WP_HAVE_EC_P192
int test_ecdh_p192(void *data)
{
    int err;

    (void)data;

    err = test_ecdh(ecc_key_der_192, sizeof(ecc_key_der_192),
                    ecc_peerkey_der_192, sizeof(ecc_peerkey_der_192),
                    ecc_derived_192, sizeof(ecc_derived_192),
                    EVP_PKEY_EC);
#if defined(HAVE_FIPS) || defined(HAVE_FIPS_VERSION)
    err = err != 1;
    if (err == 0) {
        PRINT_MSG("ECDH failed, expected (P-192 not allowed w/ FIPS)");
    }
    else {
        PRINT_MSG("ECDH succeeded, unexpected (P-192 not allowed w/ FIPS)");
    }
#endif /* HAVE_FIPS || HAVE_FIPS_VERSION */

    return err;
}
#endif /* WP_HAVE_EC_P192 */

#ifdef WP_HAVE_EC_P224
int test_ecdh_p224(void *data)
{
    (void)data;
    return test_ecdh(ecc_key_der_224, sizeof(ecc_key_der_224),
                     ecc_peerkey_der_224, sizeof(ecc_peerkey_der_224),
                     ecc_derived_224, sizeof(ecc_derived_224),
                     EVP_PKEY_EC);
}
#endif /* WP_HAVE_EC_P224 */

#ifdef WP_HAVE_EC_P256
int test_ecdh_p256(void *data)
{
    (void)data;
    return test_ecdh(ecc_key_der_256, sizeof(ecc_key_der_256),
                     ecc_peerkey_der_256, sizeof(ecc_peerkey_der_256),
                     ecc_derived_256, sizeof(ecc_derived_256),
                     EVP_PKEY_EC);
}
#endif /* WP_HAVE_EC_P256 */

#ifdef WP_HAVE_EC_P384
int test_ecdh_p384(void *data)
{
    (void)data;
    return test_ecdh(ecc_key_der_384, sizeof(ecc_key_der_384),
                     ecc_peerkey_der_384, sizeof(ecc_peerkey_der_384),
                     ecc_derived_384, sizeof(ecc_derived_384),
                     EVP_PKEY_EC);
}
#endif /* WP_HAVE_EC_P384 */

#ifdef WP_HAVE_EC_P521
int test_ecdh_p521(void *data)
{
    (void)data;
    return test_ecdh(ecc_key_der_521, sizeof(ecc_key_der_521),
                     ecc_peerkey_der_521, sizeof(ecc_peerkey_der_521),
                     ecc_derived_521, sizeof(ecc_derived_521),
                     EVP_PKEY_EC);
}
#endif /* WP_HAVE_EC_P521 */

#ifdef WP_HAVE_X25519
#ifndef WOLFSSL_CURVE25519_BLINDING
/* RFC 7748 Section 6.1 X25519 test vectors. */
static const unsigned char x25519_alice_priv[] = {
    0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d,
    0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45,
    0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a,
    0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a
};
static const unsigned char x25519_bob_priv[] = {
    0x5d, 0xab, 0x08, 0x7e, 0x62, 0x4a, 0x8a, 0x4b,
    0x79, 0xe1, 0x7f, 0x8b, 0x83, 0x80, 0x0e, 0xe6,
    0x6f, 0x3b, 0xb1, 0x29, 0x26, 0x18, 0xb6, 0xfd,
    0x1c, 0x2f, 0x8b, 0x27, 0xff, 0x88, 0xe0, 0xeb
};
static const unsigned char x25519_shared_secret[] = {
    0x4a, 0x5d, 0x9d, 0x5b, 0xa4, 0xce, 0x2d, 0xe1,
    0x72, 0x8e, 0x3b, 0xf4, 0x80, 0x35, 0x0f, 0x25,
    0xe0, 0x7e, 0x21, 0xc9, 0x47, 0xd1, 0x9e, 0x33,
    0x76, 0xf0, 0x9b, 0x3c, 0x1e, 0x16, 0x17, 0x42
};
#endif

/*
 * X25519 known-answer ECDH test using RFC 7748 Section 6.1 vectors.
 * Validates order-reduction and endian-swap logic in wp_x25519_derive by
 * comparing the derived shared secret against the expected RFC output.
 */
int test_ecdh_x25519_vector(void *data)
{
#ifdef WOLFSSL_CURVE25519_BLINDING
    /* Blinded curve25519 needs an RNG attached with wc_curve25519_set_rng(),
     * which wolfProvider does not do yet. Gated on the macro rather than
     * _WIN32 so builds without blinding keep the coverage. */
    PRINT_MSG("X25519 ECDH KAT skipped - curve25519 blinding enabled");
    (void)data;
    return 0;
#else
    int err = 0;
    EVP_PKEY *keyA = NULL;
    EVP_PKEY *keyB = NULL;
    unsigned char *secret = NULL;

    (void)data;

    PRINT_MSG("X25519 ECDH known-answer test (RFC 7748 Sec 6.1)");

    keyA = EVP_PKEY_new_raw_private_key_ex(wpLibCtx, "X25519", NULL,
        x25519_alice_priv, sizeof(x25519_alice_priv));
    if (keyA == NULL) {
        PRINT_ERR_MSG("Failed to import X25519 Alice private key");
        err = 1;
    }
    if (err == 0) {
        keyB = EVP_PKEY_new_raw_private_key_ex(wpLibCtx, "X25519", NULL,
            x25519_bob_priv, sizeof(x25519_bob_priv));
        if (keyB == NULL) {
            PRINT_ERR_MSG("Failed to import X25519 Bob private key");
            err = 1;
        }
    }
    if (err == 0) {
        err = test_ecdh_derive(keyA, keyB, &secret, 32);
    }
    if (err == 0) {
        if (memcmp(secret, x25519_shared_secret, 32) != 0) {
            PRINT_ERR_MSG("X25519 shared secret does not match expected");
            PRINT_BUFFER("Got", secret, 32);
            PRINT_BUFFER("Expected",
                (unsigned char *)x25519_shared_secret, 32);
            err = 1;
        }
    }

    OPENSSL_free(secret);
    EVP_PKEY_free(keyB);
    EVP_PKEY_free(keyA);

    return err;
#endif
}
#endif /* WP_HAVE_X25519 */

#ifdef WP_HAVE_X448
/* RFC 7748 Section 6.2 X448 test vectors (from OpenSSL evppkey_ecx.txt). */
static const unsigned char x448_alice_priv[] = {
    0x9a, 0x8f, 0x49, 0x25, 0xd1, 0x51, 0x9f, 0x57,
    0x75, 0xcf, 0x46, 0xb0, 0x4b, 0x58, 0x00, 0xd4,
    0xee, 0x9e, 0xe8, 0xba, 0xe8, 0xbc, 0x55, 0x65,
    0xd4, 0x98, 0xc2, 0x8d, 0xd9, 0xc9, 0xba, 0xf5,
    0x74, 0xa9, 0x41, 0x97, 0x44, 0x89, 0x73, 0x91,
    0x00, 0x63, 0x82, 0xa6, 0xf1, 0x27, 0xab, 0x1d,
    0x9a, 0xc2, 0xd8, 0xc0, 0xa5, 0x98, 0x72, 0x6b
};
static const unsigned char x448_bob_priv[] = {
    0x1c, 0x30, 0x6a, 0x7a, 0xc2, 0xa0, 0xe2, 0xe0,
    0x99, 0x0b, 0x29, 0x44, 0x70, 0xcb, 0xa3, 0x39,
    0xe6, 0x45, 0x37, 0x72, 0xb0, 0x75, 0x81, 0x1d,
    0x8f, 0xad, 0x0d, 0x1d, 0x69, 0x27, 0xc1, 0x20,
    0xbb, 0x5e, 0xe8, 0x97, 0x2b, 0x0d, 0x3e, 0x21,
    0x37, 0x4c, 0x9c, 0x92, 0x1b, 0x09, 0xd1, 0xb0,
    0x36, 0x6f, 0x10, 0xb6, 0x51, 0x73, 0x99, 0x2d
};
static const unsigned char x448_shared_secret[] = {
    0x07, 0xff, 0xf4, 0x18, 0x1a, 0xc6, 0xcc, 0x95,
    0xec, 0x1c, 0x16, 0xa9, 0x4a, 0x0f, 0x74, 0xd1,
    0x2d, 0xa2, 0x32, 0xce, 0x40, 0xa7, 0x75, 0x52,
    0x28, 0x1d, 0x28, 0x2b, 0xb6, 0x0c, 0x0b, 0x56,
    0xfd, 0x24, 0x64, 0xc3, 0x35, 0x54, 0x39, 0x36,
    0x52, 0x1c, 0x24, 0x40, 0x30, 0x85, 0xd5, 0x9a,
    0x44, 0x9a, 0x50, 0x37, 0x51, 0x4a, 0x87, 0x9d
};

/*
 * X448 known-answer ECDH test using RFC 7748 Section 6.2 vectors.
 * Validates endian-swap logic in wp_x448_derive by comparing the
 * derived shared secret against the expected RFC output.
 */
int test_ecdh_x448_vector(void *data)
{
    int err = 0;
    EVP_PKEY *keyA = NULL;
    EVP_PKEY *keyB = NULL;
    unsigned char *secret = NULL;

    (void)data;

    PRINT_MSG("X448 ECDH known-answer test (RFC 7748 Sec 6.2)");

    keyA = EVP_PKEY_new_raw_private_key_ex(wpLibCtx, "X448", NULL,
        x448_alice_priv, sizeof(x448_alice_priv));
    if (keyA == NULL) {
        PRINT_ERR_MSG("Failed to import X448 Alice private key");
        err = 1;
    }
    if (err == 0) {
        keyB = EVP_PKEY_new_raw_private_key_ex(wpLibCtx, "X448", NULL,
            x448_bob_priv, sizeof(x448_bob_priv));
        if (keyB == NULL) {
            PRINT_ERR_MSG("Failed to import X448 Bob private key");
            err = 1;
        }
    }
    if (err == 0) {
        err = test_ecdh_derive(keyA, keyB, &secret, 56);
    }
    if (err == 0) {
        if (memcmp(secret, x448_shared_secret, 56) != 0) {
            PRINT_ERR_MSG("X448 shared secret does not match expected");
            PRINT_BUFFER("Got", secret, 56);
            PRINT_BUFFER("Expected",
                (unsigned char *)x448_shared_secret, 56);
            err = 1;
        }
    }

    OPENSSL_free(secret);
    EVP_PKEY_free(keyB);
    EVP_PKEY_free(keyA);

    return err;
}
#endif /* WP_HAVE_X448 */

#endif /* WP_HAVE_ECDH */

#ifdef WP_HAVE_EC_P256
/* Sink BIO that accepts one byte per write and keeps every byte it is given.
 * It reproduces a short-writing BIO so a truncated encoding is detectable. */
typedef struct {
    unsigned char buf[4096];
    size_t len;
} ShortWriteSink;

static int short_write_bio_write(BIO* b, const char* data, int len)
{
    ShortWriteSink* sink = (ShortWriteSink*)BIO_get_data(b);

    BIO_clear_retry_flags(b);
    if ((sink == NULL) || (len <= 0) || (sink->len >= sizeof(sink->buf))) {
        return 0;
    }
    /* Take a single byte so the writer must loop to make progress. */
    sink->buf[sink->len++] = (unsigned char)data[0];
    return 1;
}

static long short_write_bio_ctrl(BIO* b, int cmd, long num, void* ptr)
{
    (void)b;
    (void)num;
    (void)ptr;
    return (cmd == BIO_CTRL_FLUSH) ? 1 : 0;
}

static int short_write_bio_create(BIO* b)
{
    BIO_set_init(b, 1);
    return 1;
}

/* Encode pkey twice with the same wolfProvider encoder: once via
 * OSSL_ENCODER_to_data (a normal full-writing sink) for a reference, and once
 * through a one-byte-at-a-time BIO. The two encodings must be identical. */
static int test_ecc_encode_short_write(EVP_PKEY* pkey, int selection,
    const char* format, const char* structure)
{
    int err = 0;
    OSSL_ENCODER_CTX* ectx = NULL;
    unsigned char* refData = NULL;
    size_t refLen = 0;
    BIO_METHOD* meth = NULL;
    BIO* bio = NULL;
    ShortWriteSink sink;

    memset(&sink, 0, sizeof(sink));

    ectx = OSSL_ENCODER_CTX_new_for_pkey(pkey, selection, format, structure,
        "provider=libwolfprov");
    err = (ectx == NULL);
    if (err == 0) {
        err = (OSSL_ENCODER_to_data(ectx, &refData, &refLen) != 1);
    }
    OSSL_ENCODER_CTX_free(ectx);
    ectx = NULL;
    if (err == 0) {
        err = (refLen == 0);
    }

    if (err == 0) {
        meth = BIO_meth_new(BIO_get_new_index() | BIO_TYPE_SOURCE_SINK,
            "short-write");
        err = (meth == NULL);
    }
    if (err == 0) {
        BIO_meth_set_write(meth, short_write_bio_write);
        BIO_meth_set_ctrl(meth, short_write_bio_ctrl);
        BIO_meth_set_create(meth, short_write_bio_create);
        bio = BIO_new(meth);
        err = (bio == NULL);
    }
    if (err == 0) {
        BIO_set_data(bio, &sink);
        ectx = OSSL_ENCODER_CTX_new_for_pkey(pkey, selection, format, structure,
            "provider=libwolfprov");
        err = (ectx == NULL);
    }
    if (err == 0) {
        err = (OSSL_ENCODER_to_bio(ectx, bio) != 1);
    }
    if (err == 0) {
        err = (sink.len != refLen);
        if (err) {
            PRINT_ERR_MSG("Short write truncated output: %lu of %lu bytes",
                (unsigned long)sink.len, (unsigned long)refLen);
        }
    }
    if (err == 0) {
        err = (memcmp(sink.buf, refData, refLen) != 0);
        if (err) {
            PRINT_ERR_MSG("Short-write output does not match the reference");
        }
    }

    OSSL_ENCODER_CTX_free(ectx);
    BIO_free(bio);
    BIO_meth_free(meth);
    OPENSSL_free(refData);

    return err;
}

int test_ecc_encode_short_write_bio(void *data)
{
    int err = 0;
    const unsigned char* p = ecc_key_der_256;
    EVP_PKEY* pkey = NULL;

    (void)data;

    pkey = d2i_PrivateKey_ex(EVP_PKEY_EC, NULL, &p, sizeof(ecc_key_der_256),
        wpLibCtx, NULL);
    err = (pkey == NULL);

    if (err == 0) {
        PRINT_MSG("SubjectPublicKeyInfo DER survives a short-writing BIO");
        err = test_ecc_encode_short_write(pkey, EVP_PKEY_PUBLIC_KEY, "DER",
            "SubjectPublicKeyInfo");
    }
    if (err == 0) {
        PRINT_MSG("SubjectPublicKeyInfo PEM survives a short-writing BIO");
        err = test_ecc_encode_short_write(pkey, EVP_PKEY_PUBLIC_KEY, "PEM",
            "SubjectPublicKeyInfo");
    }

    EVP_PKEY_free(pkey);

    return err;
}
#endif /* WP_HAVE_EC_P256 */

#ifdef WP_HAVE_ECDSA

/* Convenience function for calling test_pkey_sign without RSA-specific
   parameters. */
static int test_pkey_sign_ecc(EVP_PKEY *pkey, OSSL_LIB_CTX* libCtx,
    unsigned char *hash, size_t hashLen, unsigned char *sig, size_t *sigLen)
{
    return test_pkey_sign(pkey, libCtx, hash, hashLen, sig, sigLen, 0, NULL, NULL);
}

/* Convenience function for calling test_pkey_verify without RSA-specific
   parameters. */
static int test_pkey_verify_ecc(EVP_PKEY *pkey, OSSL_LIB_CTX* libCtx,
    unsigned char *hash, size_t hashLen, unsigned char *sig, size_t sigLen)
{
    return test_pkey_verify(pkey, libCtx, hash, hashLen, sig, sigLen, 0, NULL, NULL);
}

/* As test_pkey_verify_ecc, but sets signature_md before verifying. */
static int test_pkey_verify_ecc_md(EVP_PKEY *pkey, OSSL_LIB_CTX* libCtx,
    const EVP_MD *md, unsigned char *hash, size_t hashLen,
    unsigned char *sig, size_t sigLen)
{
    int err;
    EVP_PKEY_CTX *ctx = NULL;

    err = (ctx = EVP_PKEY_CTX_new_from_pkey(libCtx, pkey, NULL)) == NULL;
    if (err == 0) {
        err = EVP_PKEY_verify_init(ctx) != 1;
    }
    if (err == 0) {
        err = EVP_PKEY_CTX_set_signature_md(ctx, md) <= 0;
    }
    if (err == 0) {
        err = EVP_PKEY_verify(ctx, sig, sigLen, hash, hashLen) != 1;
    }
    if (err == 0) {
        PRINT_MSG("Signature verified");
    }
    else {
        PRINT_MSG("Signature not verified");
    }

    EVP_PKEY_CTX_free(ctx);

    return err;
}

#ifdef WP_HAVE_EC_P192
int test_ecdsa_p192_pkey(void *data)
{
    int err;
    int res;
    EVP_PKEY *pkey = NULL;
    unsigned char ecdsaSig[64];
    size_t ecdsaSigLen;
    unsigned char buf[20];
    const unsigned char *p = ecc_key_der_192;

    (void)data;

    err = RAND_bytes(buf, sizeof(buf)) == 0;
    if (err == 0) {
        pkey = d2i_PrivateKey(EVP_PKEY_EC, NULL, &p, sizeof(ecc_key_der_192));
        err = pkey == NULL;
    }
    if (err == 0) {
        PRINT_MSG("Sign with OpenSSL");
        ecdsaSigLen = sizeof(ecdsaSig);
        err = test_pkey_sign_ecc(pkey, osslLibCtx, buf, sizeof(buf), ecdsaSig,
                                 &ecdsaSigLen);
    }
    if (err == 0) {
        PRINT_MSG("Verify with wolfprovider");
        err = test_pkey_verify_ecc(pkey, wpLibCtx, buf, sizeof(buf), ecdsaSig,
                                   ecdsaSigLen);
    }
    if (err == 0) {
        PRINT_MSG("Verify bad signature with wolfprovider");
        ecdsaSig[1] ^= 0x80;
        res = test_pkey_verify_ecc(pkey, wpLibCtx, buf, sizeof(buf), ecdsaSig,
                                   ecdsaSigLen);
        if (res != 1)
            err = 1;
    }
    if (err == 0) {
        PRINT_MSG("Sign with wolfprovider");
        ecdsaSigLen = sizeof(ecdsaSig);
        err = test_pkey_sign_ecc(pkey, wpLibCtx, buf, sizeof(buf), ecdsaSig,
                                 &ecdsaSigLen);
#if defined(HAVE_FIPS) || defined(HAVE_FIPS_VERSION)
        err = err != 1;
        if (err == 0) {
            PRINT_MSG("ECDSA failed, expected (P-192 not allowed w/ FIPS)");
        }
        else {
            PRINT_MSG("ECDSA succeeded, unexpected (P-192 not allowed w/ "
                "FIPS)");
        }
    }
#else
    }
    if (err == 0) {
        PRINT_MSG("Verify with OpenSSL");
        err = test_pkey_verify_ecc(pkey, osslLibCtx, buf, sizeof(buf), ecdsaSig,
                                   ecdsaSigLen);
    }
#endif /* HAVE_FIPS || HAVE_FIPS_VERSION */

    EVP_PKEY_free(pkey);

    return err;
}
#endif /* WP_HAVE_EC_P192 */

#ifdef WP_HAVE_EC_P224
int test_ecdsa_p224_pkey(void *data)
{
    int err;
    int res;
    EVP_PKEY *pkey = NULL;
    unsigned char ecdsaSig[64];
    size_t ecdsaSigLen;
    unsigned char buf[20];
    const unsigned char *p = ecc_key_der_224;

    (void)data;

    err = RAND_bytes(buf, sizeof(buf)) == 0;
    if (err == 0) {
        pkey = d2i_PrivateKey(EVP_PKEY_EC, NULL, &p, sizeof(ecc_key_der_224));
        err = pkey == NULL;
    }
    if (err == 0) {
        PRINT_MSG("Sign with OpenSSL");
        ecdsaSigLen = sizeof(ecdsaSig);
        err = test_pkey_sign_ecc(pkey, osslLibCtx, buf, sizeof(buf), ecdsaSig,
                                 &ecdsaSigLen);
    }
    if (err == 0) {
        PRINT_MSG("Verify with wolfprovider");
        err = test_pkey_verify_ecc(pkey, wpLibCtx, buf, sizeof(buf), ecdsaSig,
                                   ecdsaSigLen);
    }
    if (err == 0) {
        PRINT_MSG("Verify bad signature with wolfprovider");
        ecdsaSig[1] ^= 0x80;
        res = test_pkey_verify_ecc(pkey, wpLibCtx, buf, sizeof(buf), ecdsaSig,
                                   ecdsaSigLen);
        if (res != 1)
            err = 1;
    }
    if (err == 0) {
        PRINT_MSG("Sign with wolfprovider");
        ecdsaSigLen = sizeof(ecdsaSig);
        err = test_pkey_sign_ecc(pkey, wpLibCtx, buf, sizeof(buf), ecdsaSig,
                                 &ecdsaSigLen);
    }
    if (err == 0) {
        PRINT_MSG("Verify with OpenSSL");
        err = test_pkey_verify_ecc(pkey, osslLibCtx, buf, sizeof(buf),
                                   ecdsaSig, ecdsaSigLen);
    }

    EVP_PKEY_free(pkey);

    return err;
}
#endif /* WP_HAVE_EC_P224 */

#ifdef WP_HAVE_EC_P256
int test_ecdsa_p256_pkey(void *data)
{
    int err;
    int res;
    EVP_PKEY *pkey = NULL;
    unsigned char ecdsaSig[80];
    size_t ecdsaSigLen;
    unsigned char buf[20];
    const unsigned char *p = ecc_key_der_256;

    (void)data;

    err = RAND_bytes(buf, sizeof(buf)) == 0;
    if (err == 0) {
        pkey = d2i_PrivateKey(EVP_PKEY_EC, NULL, &p, sizeof(ecc_key_der_256));
        err = pkey == NULL;
    }
    if (err == 0) {
        PRINT_MSG("Sign with OpenSSL");
        ecdsaSigLen = sizeof(ecdsaSig);
        err = test_pkey_sign_ecc(pkey, osslLibCtx, buf, sizeof(buf), ecdsaSig,
                                 &ecdsaSigLen);
    }
    if (err == 0) {
        PRINT_MSG("Verify with wolfprovider");
        err = test_pkey_verify_ecc(pkey, wpLibCtx, buf, sizeof(buf), ecdsaSig,
                                   ecdsaSigLen);
    }
    if (err == 0) {
        PRINT_MSG("Verify bad signature with wolfprovider");
        ecdsaSig[1] ^= 0x80;
        res = test_pkey_verify_ecc(pkey, wpLibCtx, buf, sizeof(buf), ecdsaSig,
                                   ecdsaSigLen);
        if (res != 1)
            err = 1;
    }
    if (err == 0) {
        PRINT_MSG("Sign with wolfprovider");
        ecdsaSigLen = sizeof(ecdsaSig);
        err = test_pkey_sign_ecc(pkey, wpLibCtx, buf, sizeof(buf), ecdsaSig,
                                 &ecdsaSigLen);
    }
    if (err == 0) {
        PRINT_MSG("Verify with OpenSSL");
        err = test_pkey_verify_ecc(pkey, osslLibCtx, buf, sizeof(buf),
                                   ecdsaSig, ecdsaSigLen);
    }

    EVP_PKEY_free(pkey);

    return err;
}

#if defined(HAVE_FIPS) && FIPS_VERSION_GE(7,0) && \
    defined(WC_HAVE_FIPS_INDICATOR) && !defined(FIPS_NO_WRAPPERS)
#define TEST_ECDSA_FIPS_INDICATOR
/* OpenSSL names the parameter from 3.4; the provider always has it. */
#ifdef OSSL_SIGNATURE_PARAM_FIPS_APPROVED_INDICATOR
    #define TEST_ECDSA_PARAM_FIPS_IND \
        OSSL_SIGNATURE_PARAM_FIPS_APPROVED_INDICATOR
#else
    #define TEST_ECDSA_PARAM_FIPS_IND "fips-indicator"
#endif

/* Read the FIPS indicator of the context and compare it. */
static int test_ecdsa_sha1_indicator_check(EVP_PKEY_CTX *ctx, int expected)
{
    int err;
    int ind = -1;
    OSSL_PARAM params[2];

    params[0] = OSSL_PARAM_construct_int(TEST_ECDSA_PARAM_FIPS_IND, &ind);
    params[1] = OSSL_PARAM_construct_end();
    err = EVP_PKEY_CTX_get_params(ctx, params) != 1;
    if ((err == 0) && (ind != expected)) {
        PRINT_MSG("FIPS indicator is %d", ind);
        err = 1;
    }

    return err;
}

/* Sign or verify a digest with wolfProvider and check the FIPS indicator.
 * The digest is named on the context when md is set. */
static int test_ecdsa_sha1_indicator_step(EVP_PKEY *pkey, const char *msg,
    int sign, const EVP_MD *md, size_t hashLen, int expected)
{
    int err;
    unsigned char buf[32];
    unsigned char sig[80];
    size_t sigLen = sizeof(sig);
    EVP_PKEY_CTX *ctx;

    PRINT_MSG("%s", msg);
    ctx = EVP_PKEY_CTX_new_from_pkey(wpLibCtx, pkey, NULL);
    err = (ctx == NULL) || (RAND_bytes(buf, sizeof(buf)) == 0);
    if ((err == 0) && sign) {
        err = EVP_PKEY_sign_init(ctx) != 1;
    }
    if ((err == 0) && (!sign)) {
        err = (EVP_PKEY_verify_init(ctx) != 1) ||
              (test_pkey_sign_ecc(pkey, osslLibCtx, buf, hashLen, sig,
                                  &sigLen) != 0);
    }
    if ((err == 0) && (md != NULL)) {
        err = EVP_PKEY_CTX_set_signature_md(ctx, md) <= 0;
    }
    if ((err == 0) && sign) {
        err = EVP_PKEY_sign(ctx, sig, &sigLen, buf, hashLen) != 1;
    }
    if ((err == 0) && (!sign)) {
        err = EVP_PKEY_verify(ctx, sig, sigLen, buf, hashLen) != 1;
    }
    if (err == 0) {
        err = test_ecdsa_sha1_indicator_check(ctx, expected);
    }
    EVP_PKEY_CTX_free(ctx);

    return err;
}

#ifdef WP_HAVE_EC_P192
/* P-192 reads as not approved, whether or not the module lets the
 * verification run. */
static int test_ecdsa_sha1_indicator_p192(void)
{
    int err;
    unsigned char buf[32];
    unsigned char sig[80];
    size_t sigLen = sizeof(sig);
    const unsigned char *p = ecc_key_der_192;
    EVP_PKEY *pkey;
    EVP_PKEY_CTX *ctx = NULL;

    PRINT_MSG("ECDSA verify on P-192 reads as not approved");
    pkey = d2i_PrivateKey(EVP_PKEY_EC, NULL, &p, sizeof(ecc_key_der_192));
    err = (pkey == NULL) || (RAND_bytes(buf, sizeof(buf)) == 0);
    if (err == 0) {
        err = test_pkey_sign_ecc(pkey, osslLibCtx, buf, sizeof(buf), sig,
                                 &sigLen) != 0;
    }
    if (err == 0) {
        ctx = EVP_PKEY_CTX_new_from_pkey(wpLibCtx, pkey, NULL);
        err = ctx == NULL;
    }
    if (err == 0) {
        err = (EVP_PKEY_verify_init(ctx) != 1) ||
              (EVP_PKEY_CTX_set_signature_md(ctx, EVP_sha256()) <= 0);
    }
    if (err == 0) {
        (void)EVP_PKEY_verify(ctx, sig, sigLen, buf, sizeof(buf));
        ERR_clear_error();
        err = test_ecdsa_sha1_indicator_check(ctx, 0);
    }

    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);

    return err;
}
#endif

/* FIPS v7 allows verification of a SHA-1 digest and reports not approved. */
static int test_ecdsa_sha1_indicator(EVP_PKEY *pkey)
{
    int err;

    err = test_ecdsa_sha1_indicator_step(pkey,
        "ECDSA verify with SHA-256 reads as approved",
        0, EVP_sha256(), 32, 1);
#ifdef WP_HAVE_SHA1
    if (err == 0) {
        err = test_ecdsa_sha1_indicator_step(pkey,
            "ECDSA verify with SHA-1 reads as not approved",
            0, EVP_sha1(), 20, 0);
    }
#endif
    if (err == 0) {
        err = test_ecdsa_sha1_indicator_step(pkey,
            "ECDSA verify with no digest named reads as not approved",
            0, NULL, 32, 0);
    }
    if (err == 0) {
        err = test_ecdsa_sha1_indicator_step(pkey,
            "ECDSA sign with SHA-256 reads as approved",
            1, EVP_sha256(), 32, 1);
    }
    if (err == 0) {
        err = test_ecdsa_sha1_indicator_step(pkey,
            "ECDSA sign with no digest named reads as not approved",
            1, NULL, 32, 0);
    }
#ifdef WP_HAVE_EC_P192
    if (err == 0) {
        err = test_ecdsa_sha1_indicator_p192();
    }
#endif

    return err;
}
#endif /* TEST_ECDSA_FIPS_INDICATOR */

/* Raw ECDSA sign and verify must reject inputs below wolfSSL's minimums. */
int test_ecdsa_verify_undersized_hash(void *data)
{
    /* Minimums vary with the hash set and FIPS level, e.g. 16 with MD5. */
    static const size_t verifySizes[] = { 0,
                                          WC_MIN_DIGEST_SIZE_FOR_VERIFY - 1,
                                          WC_MIN_DIGEST_SIZE_FOR_VERIFY,
                                          WC_MAX_DIGEST_SIZE };
    static const size_t signSizes[]   = { 0,
                                          WC_MIN_DIGEST_SIZE_FOR_SIGN - 1,
                                          WC_MIN_DIGEST_SIZE_FOR_SIGN,
                                          WC_MAX_DIGEST_SIZE };
    static const int    expectFail[]  = { 1, 1, 0, 0 };
    int err;
    size_t i;
    EVP_PKEY *pkey = NULL;
    unsigned char ecdsaSig[80];
    size_t ecdsaSigLen;
    unsigned char buf[WC_MAX_DIGEST_SIZE];
    const unsigned char *p = ecc_key_der_256;

    (void)data;

    err = RAND_bytes(buf, sizeof(buf)) == 0;
    if (err == 0) {
        pkey = d2i_PrivateKey(EVP_PKEY_EC, NULL, &p, sizeof(ecc_key_der_256));
        err = pkey == NULL;
    }

    for (i = 0; (err == 0) && (i < sizeof(verifySizes)/sizeof(verifySizes[0]));
            i++) {
        PRINT_MSG("verify tbsLen=%zu", verifySizes[i]);
        ecdsaSigLen = sizeof(ecdsaSig);
        err = test_pkey_sign_ecc(pkey, osslLibCtx, buf, verifySizes[i],
                                 ecdsaSig, &ecdsaSigLen);
        if (err == 0) {
            int verifyErr = test_pkey_verify_ecc(pkey, wpLibCtx, buf,
                                                 verifySizes[i], ecdsaSig,
                                                 ecdsaSigLen);
            err = (verifyErr != 0) != expectFail[i];
        }
    }

    /* The sign minimum is never below the verify minimum. */
    for (i = 0; (err == 0) && (i < sizeof(signSizes)/sizeof(signSizes[0]));
            i++) {
        int signErr;
        PRINT_MSG("sign tbsLen=%zu", signSizes[i]);
        ecdsaSigLen = sizeof(ecdsaSig);
        signErr = test_pkey_sign_ecc(pkey, wpLibCtx, buf, signSizes[i],
                                     ecdsaSig, &ecdsaSigLen);
        err = (signErr != 0) != expectFail[i];
    }
#ifdef TEST_ECDSA_FIPS_INDICATOR
    if (err == 0) {
        err = test_ecdsa_sha1_indicator(pkey);
    }
#endif

    EVP_PKEY_free(pkey);

    return err;
}

/* EVP_PKEY_verify with signature_md=SHA-256 must require tbsLen == 32. */
int test_ecdsa_verify_md_len_mismatch(void *data)
{
    static const size_t sizes[]      = { 19, 31, 32, 33 };
    static const int    expectFail[] = {  1,  1,  0,  1 };
    int err;
    size_t i;
    EVP_PKEY *pkey = NULL;
    unsigned char ecdsaSig[80];
    size_t ecdsaSigLen;
    unsigned char buf[64];
    const unsigned char *p = ecc_key_der_256;

    (void)data;

    err = RAND_bytes(buf, sizeof(buf)) == 0;
    if (err == 0) {
        pkey = d2i_PrivateKey(EVP_PKEY_EC, NULL, &p, sizeof(ecc_key_der_256));
        err = pkey == NULL;
    }

    for (i = 0; (err == 0) && (i < sizeof(sizes)/sizeof(sizes[0])); i++) {
        PRINT_MSG("tbsLen=%zu", sizes[i]);
        ecdsaSigLen = sizeof(ecdsaSig);
        err = test_pkey_sign_ecc(pkey, osslLibCtx, buf, sizes[i], ecdsaSig,
                                 &ecdsaSigLen);
        if (err == 0) {
            int verifyErr = test_pkey_verify_ecc_md(pkey, wpLibCtx, EVP_sha256(),
                                                    buf, sizes[i], ecdsaSig,
                                                    ecdsaSigLen);
            err = (verifyErr != 0) != expectFail[i];
        }
    }

    EVP_PKEY_free(pkey);

    return err;
}

/*
 * A digest rejected by wp_ecdsa_setup_md (e.g. MD5) must not overwrite the
 * previously configured digest. After the failed set, the context still
 * enforces SHA-256's 32-byte size, so a raw sign of a 16-byte input fails.
 */
int test_ecdsa_setup_md_reject_atomic(void *data)
{
    int err = 0;
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    const unsigned char *p = ecc_key_der_256;
    unsigned char digest[32];
    unsigned char sig[80];
    size_t sigLen = sizeof(sig);

    (void)data;

    memset(digest, 0x5A, sizeof(digest));

    pkey = d2i_PrivateKey(EVP_PKEY_EC, NULL, &p, sizeof(ecc_key_der_256));
    if (pkey == NULL) {
        err = 1;
    }
    if (err == 0) {
        ctx = EVP_PKEY_CTX_new_from_pkey(wpLibCtx, pkey, NULL);
        err = ctx == NULL;
    }
    if (err == 0) {
        err = EVP_PKEY_sign_init(ctx) <= 0;
    }
    if (err == 0) {
        err = EVP_PKEY_CTX_set_signature_md(ctx, EVP_sha256()) <= 0;
    }
    if (err == 0 && EVP_PKEY_CTX_set_signature_md(ctx, EVP_md5()) > 0) {
        PRINT_ERR_MSG("MD5 unexpectedly accepted for ECDSA");
        err = 1;
    }
    if (err == 0 && EVP_PKEY_sign(ctx, sig, &sigLen, digest, 16) > 0) {
        PRINT_ERR_MSG("ECDSA signed a 16-byte input after a rejected digest");
        err = 1;
    }

    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);

    return err;
}
#endif /* WP_HAVE_EC_P256 */

#ifdef WP_HAVE_EC_P384
int test_ecdsa_p384_pkey(void *data)
{
    int err;
    int res;
    EVP_PKEY *pkey = NULL;
    unsigned char ecdsaSig[120];
    size_t ecdsaSigLen;
    unsigned char buf[20];
    const unsigned char *p = ecc_key_der_384;

    (void)data;

    err = RAND_bytes(buf, sizeof(buf)) == 0;
    if (err == 0) {
        pkey = d2i_PrivateKey(EVP_PKEY_EC, NULL, &p, sizeof(ecc_key_der_384));
        err = pkey == NULL;
    }
    if (err == 0) {
        PRINT_MSG("Sign with OpenSSL");
        ecdsaSigLen = sizeof(ecdsaSig);
        err = test_pkey_sign_ecc(pkey, osslLibCtx, buf, sizeof(buf), ecdsaSig,
                                 &ecdsaSigLen);
    }
    if (err == 0) {
        PRINT_MSG("Verify with wolfprovider");
        err = test_pkey_verify_ecc(pkey, wpLibCtx, buf, sizeof(buf), ecdsaSig,
                                   ecdsaSigLen);
    }
    if (err == 0) {
        PRINT_MSG("Verify bad signature with wolfprovider");
        ecdsaSig[1] ^= 0x80;
        res = test_pkey_verify_ecc(pkey, wpLibCtx, buf, sizeof(buf), ecdsaSig,
                                   ecdsaSigLen);
        if (res != 1)
            err = 1;
    }
    if (err == 0) {
        PRINT_MSG("Sign with wolfprovider");
        ecdsaSigLen = sizeof(ecdsaSig);
        err = test_pkey_sign_ecc(pkey, wpLibCtx, buf, sizeof(buf), ecdsaSig,
                                 &ecdsaSigLen);
    }
    if (err == 0) {
        PRINT_MSG("Verify with OpenSSL");
        err = test_pkey_verify_ecc(pkey, osslLibCtx, buf, sizeof(buf),
                                   ecdsaSig, ecdsaSigLen);
    }

    EVP_PKEY_free(pkey);

    return err;
}
#endif /* WP_HAVE_EC_P384 */

#ifdef WP_HAVE_EC_P521
int test_ecdsa_p521_pkey(void *data)
{
    int err;
    int res;
    EVP_PKEY *pkey = NULL;
    unsigned char ecdsaSig[163];
    size_t ecdsaSigLen;
    unsigned char buf[20];
    const unsigned char *p = ecc_key_der_521;

    (void)data;

    err = RAND_bytes(buf, sizeof(buf)) == 0;
    if (err == 0) {
        pkey = d2i_PrivateKey(EVP_PKEY_EC, NULL, &p, sizeof(ecc_key_der_521));
        err = pkey == NULL;
    }
    if (err == 0) {
        PRINT_MSG("Sign with OpenSSL");
        ecdsaSigLen = sizeof(ecdsaSig);
        err = test_pkey_sign_ecc(pkey, osslLibCtx, buf, sizeof(buf), ecdsaSig,
                                 &ecdsaSigLen);
    }
    if (err == 0) {
        PRINT_MSG("Verify with wolfprovider");
        err = test_pkey_verify_ecc(pkey, wpLibCtx, buf, sizeof(buf), ecdsaSig,
                                   ecdsaSigLen);
    }
    if (err == 0) {
        PRINT_MSG("Verify bad signature with wolfprovider");
        ecdsaSig[1] ^= 0x80;
        res = test_pkey_verify_ecc(pkey, wpLibCtx, buf, sizeof(buf), ecdsaSig,
                                   ecdsaSigLen);
        if (res != 1)
            err = 1;
    }
    if (err == 0) {
        PRINT_MSG("Sign with wolfprovider");
        ecdsaSigLen = sizeof(ecdsaSig);
        err = test_pkey_sign_ecc(pkey, wpLibCtx, buf, sizeof(buf), ecdsaSig,
                                 &ecdsaSigLen);
    }
    if (err == 0) {
        PRINT_MSG("Verify with OpenSSL");
        err = test_pkey_verify_ecc(pkey, osslLibCtx, buf, sizeof(buf),
                                   ecdsaSig, ecdsaSigLen);
    }

    EVP_PKEY_free(pkey);

    return err;
}
#endif /* WP_HAVE_EC_P521 */

#ifdef WP_HAVE_EC_P192
int test_ecdsa_p192(void *data)
{
    int err;
    int res;
    EVP_PKEY *pkey = NULL;
    unsigned char ecdsaSig[64];
    size_t ecdsaSigLen;
    unsigned char buf[128];
    const unsigned char *p = ecc_key_der_192;
#ifdef WP_HAVE_SHA224
    const char* md = "SHA-224";
#else
    const char* md = "SHA-256";
#endif

    (void)data;

    err = RAND_bytes(buf, sizeof(buf)) == 0;
    if (err == 0) {
        pkey = d2i_PrivateKey(EVP_PKEY_EC, NULL, &p, sizeof(ecc_key_der_192));
        err = pkey == NULL;
    }
    if (err == 0) {
        PRINT_MSG("Sign with OpenSSL");
        ecdsaSigLen = sizeof(ecdsaSig);
        err = test_digest_sign(pkey, osslLibCtx, buf, sizeof(buf), md, NULL,
                              ecdsaSig, &ecdsaSigLen, 0, 0);
    }
    if (err == 0) {
        PRINT_MSG("Verify with wolfprovider");
        err = test_digest_verify(pkey, wpLibCtx, buf, sizeof(buf), md, NULL,
                                ecdsaSig, ecdsaSigLen, 0, 0);
    }
    if (err == 0) {
        PRINT_MSG("Verify bad signature with wolfprovider");
        ecdsaSig[1] ^= 0x80;
        res = test_digest_verify(pkey, wpLibCtx, buf, sizeof(buf), md, NULL,
                                ecdsaSig, ecdsaSigLen, 0, 0);
        if (res != 1)
            err = 1;
    }

    if (err == 0) {
        PRINT_MSG("Sign with wolfprovider");
        ecdsaSigLen = sizeof(ecdsaSig);
        err = test_digest_sign(pkey, wpLibCtx, buf, sizeof(buf), md, NULL,
                              ecdsaSig, &ecdsaSigLen, 0, 0);
#if defined(HAVE_FIPS) || defined(HAVE_FIPS_VERSION)
        err = err != 1;
        if (err == 0) {
            PRINT_MSG("ECDSA failed, expected (P-192 not allowed w/ FIPS)");
        }
        else {
            PRINT_MSG("ECDSA succeeded, unexpected (P-192 not allowed w/ "
                "FIPS)");
        }
    }
#else
    }
    if (err == 0) {
        PRINT_MSG("Verify with OpenSSL");
        err = test_digest_verify(pkey, osslLibCtx, buf, sizeof(buf), md, NULL,
                                ecdsaSig, ecdsaSigLen, 0, 0);
    }
#endif /* HAVE_FIPS || HAVE_FIPS_VERSION */

    EVP_PKEY_free(pkey);

    return err;
}
#endif /* WP_HAVE_EC_P192 */

#ifdef WP_HAVE_EC_P224
int test_ecdsa_p224(void *data)
{
    int err;
    int res;
    EVP_PKEY *pkey = NULL;
    unsigned char ecdsaSig[64];
    size_t ecdsaSigLen;
    unsigned char buf[128];
    const unsigned char *p = ecc_key_der_224;
#ifdef WP_HAVE_SHA224
    const char* md = "SHA-224";
#else
    const char* md = "SHA-256";
#endif

    (void)data;

    err = RAND_bytes(buf, sizeof(buf)) == 0;
    if (err == 0) {
        pkey = d2i_PrivateKey(EVP_PKEY_EC, NULL, &p, sizeof(ecc_key_der_224));
        err = pkey == NULL;
    }
    if (err == 0) {
        PRINT_MSG("Sign with OpenSSL");
        ecdsaSigLen = sizeof(ecdsaSig);
        err = test_digest_sign(pkey, osslLibCtx, buf, sizeof(buf), md, NULL,
                              ecdsaSig, &ecdsaSigLen, 0, 0);
    }
    if (err == 0) {
        PRINT_MSG("Verify with wolfprovider");
        err = test_digest_verify(pkey, wpLibCtx, buf, sizeof(buf), md, NULL,
                                ecdsaSig, ecdsaSigLen, 0, 0);
    }
    if (err == 0) {
        PRINT_MSG("Verify bad signature with wolfprovider");
        ecdsaSig[1] ^= 0x80;
        res = test_digest_verify(pkey, wpLibCtx, buf, sizeof(buf), md, NULL,
                                ecdsaSig, ecdsaSigLen, 0, 0);
        if (res != 1)
            err = 1;
    }
    if (err == 0) {
        PRINT_MSG("Sign with wolfprovider");
        ecdsaSigLen = sizeof(ecdsaSig);
        err = test_digest_sign(pkey, wpLibCtx, buf, sizeof(buf), md, NULL,
                              ecdsaSig, &ecdsaSigLen, 0, 0);
    }
    if (err == 0) {
        PRINT_MSG("Verify with OpenSSL");
        err = test_digest_verify(pkey, osslLibCtx, buf, sizeof(buf), md, NULL,
                                ecdsaSig, ecdsaSigLen, 0, 0);
    }

    EVP_PKEY_free(pkey);

    return err;
}
#endif /* WP_HAVE_EC_P224 */

#ifdef WP_HAVE_EC_P256
int test_ecdsa_p256(void *data)
{
    int err;
    int res;
    EVP_PKEY *pkey = NULL;
    unsigned char ecdsaSig[80];
    size_t ecdsaSigLen;
    unsigned char buf[128];
    const unsigned char *p = ecc_key_der_256;

    (void)data;

    err = RAND_bytes(buf, sizeof(buf)) == 0;
    if (err == 0) {
        pkey = d2i_PrivateKey(EVP_PKEY_EC, NULL, &p, sizeof(ecc_key_der_256));
        err = pkey == NULL;
    }
    if (err == 0) {
        PRINT_MSG("Sign with OpenSSL");
        ecdsaSigLen = sizeof(ecdsaSig);
        err = test_digest_sign(pkey, osslLibCtx, buf, sizeof(buf), "SHA-256",
                              NULL, ecdsaSig, &ecdsaSigLen, 0, 0);
    }
    if (err == 0) {
        PRINT_MSG("Verify with wolfprovider");
        err = test_digest_verify(pkey, wpLibCtx, buf, sizeof(buf), "SHA-256",
                                NULL, ecdsaSig, ecdsaSigLen, 0, 0);
    }
    if (err == 0) {
        PRINT_MSG("Verify bad signature with wolfprovider");
        ecdsaSig[1] ^= 0x80;
        res = test_digest_verify(pkey, wpLibCtx, buf, sizeof(buf), "SHA-256",
                                NULL, ecdsaSig, ecdsaSigLen, 0, 0);
        if (res != 1)
            err = 1;
    }
    if (err == 0) {
        PRINT_MSG("Sign with wolfprovider");
        ecdsaSigLen = sizeof(ecdsaSig);
        err = test_digest_sign(pkey, wpLibCtx, buf, sizeof(buf), "SHA-256",
                              NULL, ecdsaSig, &ecdsaSigLen, 0, 0);
    }
    if (err == 0) {
        PRINT_MSG("Verify with OpenSSL");
        err = test_digest_verify(pkey, osslLibCtx, buf, sizeof(buf), "SHA-256",
                                NULL, ecdsaSig, ecdsaSigLen, 0, 0);
    }

    EVP_PKEY_free(pkey);

    return err;
}
#endif /* WP_HAVE_EC_P256 */

#ifdef WP_HAVE_EC_P384
int test_ecdsa_p384(void *data)
{
    int err;
    int res;
    EVP_PKEY *pkey = NULL;
    unsigned char ecdsaSig[120];
    size_t ecdsaSigLen;
    unsigned char buf[128];
    const unsigned char *p = ecc_key_der_384;
#ifdef WP_HAVE_SHA384
    const char* md = "SHA-384";
#else
    const char* md = "SHA-256";
#endif

    (void)data;

    err = RAND_bytes(buf, sizeof(buf)) == 0;
    if (err == 0) {
        pkey = d2i_PrivateKey(EVP_PKEY_EC, NULL, &p, sizeof(ecc_key_der_384));
        err = pkey == NULL;
    }
    if (err == 0) {
        PRINT_MSG("Sign with OpenSSL");
        ecdsaSigLen = sizeof(ecdsaSig);
        err = test_digest_sign(pkey, osslLibCtx, buf, sizeof(buf), md, NULL,
                              ecdsaSig, &ecdsaSigLen, 0, 0);
    }
    if (err == 0) {
        PRINT_MSG("Verify with wolfprovider");
        err = test_digest_verify(pkey, wpLibCtx, buf, sizeof(buf), md, NULL,
                                ecdsaSig, ecdsaSigLen, 0, 0);
    }
    if (err == 0) {
        PRINT_MSG("Verify bad signature with wolfprovider");
        ecdsaSig[1] ^= 0x80;
        res = test_digest_verify(pkey, wpLibCtx, buf, sizeof(buf), md, NULL,
                                ecdsaSig, ecdsaSigLen, 0, 0);
        if (res != 1)
            err = 1;
    }
    if (err == 0) {
        PRINT_MSG("Sign with wolfprovider");
        ecdsaSigLen = sizeof(ecdsaSig);
        err = test_digest_sign(pkey, wpLibCtx, buf, sizeof(buf), md, NULL,
                              ecdsaSig, &ecdsaSigLen, 0, 0);
    }
    if (err == 0) {
        PRINT_MSG("Verify with OpenSSL");
        err = test_digest_verify(pkey, osslLibCtx, buf, sizeof(buf), md, NULL,
                                ecdsaSig, ecdsaSigLen, 0, 0);
    }

    EVP_PKEY_free(pkey);

    return err;
}
#endif /* WP_HAVE_EC_P384 */

#ifdef WP_HAVE_EC_P521
int test_ecdsa_p521(void *data)
{
    int err;
    int res;
    EVP_PKEY *pkey = NULL;
    unsigned char ecdsaSig[163];
    size_t ecdsaSigLen;
    unsigned char buf[128];
    const unsigned char *p = ecc_key_der_521;
#ifdef WP_HAVE_SHA512
    const char* md = "SHA-512";
#else
    const char* md = "SHA-256";
#endif

    (void)data;

    err = RAND_bytes(buf, sizeof(buf)) == 0;
    if (err == 0) {
        pkey = d2i_PrivateKey(EVP_PKEY_EC, NULL, &p, sizeof(ecc_key_der_521));
        err = pkey == NULL;
    }
    if (err == 0) {
        PRINT_MSG("Sign with OpenSSL");
        ecdsaSigLen = sizeof(ecdsaSig);
        err = test_digest_sign(pkey, osslLibCtx, buf, sizeof(buf), md, NULL,
                              ecdsaSig, &ecdsaSigLen, 0, 0);
    }
    if (err == 0) {
        PRINT_MSG("Verify with wolfprovider");
        err = test_digest_verify(pkey, wpLibCtx, buf, sizeof(buf), md, NULL,
                                ecdsaSig, ecdsaSigLen, 0, 0);
    }
    if (err == 0) {
        PRINT_MSG("Verify bad signature with wolfprovider");
        ecdsaSig[1] ^= 0x80;
        res = test_digest_verify(pkey, wpLibCtx, buf, sizeof(buf), md, NULL,
                                ecdsaSig, ecdsaSigLen, 0, 0);
        if (res != 1)
            err = 1;
    }
    if (err == 0) {
        PRINT_MSG("Sign with wolfprovider");
        ecdsaSigLen = sizeof(ecdsaSig);
        err = test_digest_sign(pkey, wpLibCtx, buf, sizeof(buf), md, NULL,
                              ecdsaSig, &ecdsaSigLen, 0, 0);
    }
    if (err == 0) {
        PRINT_MSG("Verify with OpenSSL");
        err = test_digest_verify(pkey, osslLibCtx, buf, sizeof(buf), md, NULL,
                                ecdsaSig, ecdsaSigLen, 0, 0);
    }

    EVP_PKEY_free(pkey);

    return err;
}
#endif /* WP_HAVE_EC_P521 */

int test_ec_load_key(void* data)
{
    int err;
    OSSL_PARAM params[2];
    OSSL_STORE_CTX* ctx = NULL;
    OSSL_STORE_INFO* info = NULL;
    EVP_PKEY* pkey = NULL;

    (void)data;

    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_STORE_PARAM_INPUT_TYPE,
        (char *)"key", 0);
    params[0] = OSSL_PARAM_construct_end();

    PRINT_MSG("Open ECC private key");
    ctx = OSSL_STORE_open_ex(CERTS_DIR "/ecc-key.pem", wpLibCtx, NULL, NULL, NULL,
        params, NULL, NULL);
    err = ctx == NULL;
    if (err == 0) {
        PRINT_MSG("Load ECC private key");
        info = OSSL_STORE_load(ctx);
        err = info == NULL;
    }
    if (err == 0) {
        PRINT_MSG("Get ECC private key as an EVP_PKEY");
        pkey = OSSL_STORE_INFO_get1_PKEY(info);
        err = pkey == NULL;
    }

    EVP_PKEY_free(pkey);
    OSSL_STORE_INFO_free(info);
    OSSL_STORE_close(ctx);
    return err;
}

int test_ec_load_cert(void* data)
{
    int err;
    OSSL_PARAM params[2];
    OSSL_STORE_CTX* ctx = NULL;
    OSSL_STORE_INFO* info = NULL;
    X509* cert = NULL;

    (void)data;

    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_STORE_PARAM_INPUT_TYPE,
        (char *)"cert", 0);
    params[0] = OSSL_PARAM_construct_end();

    PRINT_MSG("Open certificate with ECC public key");
    ctx = OSSL_STORE_open_ex(CERTS_DIR "/server-ecc.pem", wpLibCtx, NULL, NULL,
        NULL, params, NULL, NULL);
    err = ctx == NULL;
    if (err == 0) {
        PRINT_MSG("Load certificate with ECC public key");
        info = OSSL_STORE_load(ctx);
        err = info == NULL;
    }
    if (err == 0) {
        PRINT_MSG("Get certificate as an X509");
        cert = OSSL_STORE_INFO_get1_CERT(info);
        err = cert == NULL;
    }

    X509_free(cert);
    OSSL_STORE_INFO_free(info);
    OSSL_STORE_close(ctx);
    return err;
}
#endif /* WP_HAVE_ECDSA */

static int test_ec_pubkey_match_ex(EVP_PKEY *pkey1, EVP_PKEY *pkey2,
                                   const char *key)
{
    int err = 0;
    size_t len1 = 0;
    size_t len2 = 0;
    unsigned char *pubkey1 = NULL;
    unsigned char *pubkey2 = NULL;

    if (err == 0) {
        if (EVP_PKEY_get_octet_string_param(pkey1,
                                key, NULL, 0, &len1) != 1) {
            err = 1;
        }
        if (len1 <= 0){
            err = 1;
        }
    }
    if (err == 0) {
        pubkey1 = OPENSSL_malloc(len1);
        err = pubkey1 == NULL;
    }
    if (err == 0) {
        if (EVP_PKEY_get_octet_string_param(pkey1,
                                key, pubkey1, len1, &len1) != 1) {
            err = 1;
        }
    }
    if (err == 0) {
        if (EVP_PKEY_get_octet_string_param(pkey2,
                                key, NULL, 0, &len2) != 1) {
            err = 1;
        }
        if (len2 <= 0){
            err = 1;
        }
    }
    if (err == 0) {
        pubkey2 = OPENSSL_malloc(len2);
        err = pubkey2 == NULL;
    }
    if (err == 0) {
        if (EVP_PKEY_get_octet_string_param(pkey2,
                                key, pubkey2, len2, &len2) != 1) {
            err = 1;
        }
        if (len1 != len2) {
            err = 1;
        }
    }
    if (err == 0) {
        err = memcmp(pubkey1, pubkey2, len1) != 0;
        if (err != 0) {
            PRINT_ERR_MSG("ECC public key values do not match!");
        }
    }

    OPENSSL_free(pubkey1);
    OPENSSL_free(pubkey2);
    return err;
}

static int test_ec_pubkey_match(EVP_PKEY *pkey1, EVP_PKEY *pkey2) {
    int err = 0;
    /* Older versions of OpenSSL use a different format for raw pub key */
#if OPENSSL_VERSION_NUMBER >= 0x30008000L
    err = test_ec_pubkey_match_ex(pkey1, pkey2, OSSL_PKEY_PARAM_PUB_KEY);
#endif
    if (err == 0) {
        err = test_ec_pubkey_match_ex(pkey1, pkey2,
                                      OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY);
    }

    return err;
}

static int test_ec_decode1(void)
{
    int err = 0;
    EVP_PKEY_CTX *ctx = NULL;
    PKCS8_PRIV_KEY_INFO* p8inf = NULL;
    const unsigned char *p = NULL;
    size_t len = 0;
    EVP_PKEY* pkey1 = NULL;
    EC_KEY* eckey1 = NULL;
    const EC_GROUP* grp1 = NULL;
    const BIGNUM* pk1 = NULL;
    EVP_PKEY* pkey2 = NULL;
    EC_KEY* eckey2 = NULL;
    const EC_GROUP* grp2 = NULL;
    const BIGNUM* pk2 = NULL;

    p = &ec_pder[0];
    len = sizeof(ec_pder);
    p8inf = d2i_PKCS8_PRIV_KEY_INFO(NULL, (const unsigned char **)&p, len);
    err = p8inf == NULL;

    if (err == 0) {
        PRINT_MSG("Decode with OpenSSL and Wolfprovider");
        pkey1 = EVP_PKCS82PKEY_ex(p8inf, osslLibCtx, NULL);
        pkey2 = EVP_PKCS82PKEY_ex(p8inf, wpLibCtx, NULL);
        PKCS8_PRIV_KEY_INFO_free(p8inf);
        err = (pkey1 == NULL || pkey2 == NULL);
    }

    /* Pull an old style EC_KEY structure from the decoded pkey */
    if (err == 0) {
        eckey1 = EVP_PKEY_get1_EC_KEY(pkey1);
        eckey2 = EVP_PKEY_get1_EC_KEY(pkey2);
        err = (eckey1 == NULL || eckey2 == NULL);
    }
    if (err == 0) {
        grp1 = EC_KEY_get0_group(eckey1);
        err = grp1 == NULL;
    }
    if (err == 0) {
        pk1 = EC_KEY_get0_private_key(eckey1);
        err = pk1 == NULL;
    }
    if (err == 0) {
        grp2 = EC_KEY_get0_group(eckey2);
        err = grp2 == NULL;
    }
    if (err == 0) {
        pk2 = EC_KEY_get0_private_key(eckey2);
        err = pk2 == NULL;
    }

    /* Ensure we filled out the structure the same as openssl */
    if (err == 0) {
        err = EC_GROUP_cmp(grp1, grp2, NULL) != 0;
    }
    if (err == 0) {
        err = BN_cmp(pk1, pk2) != 0;
    }

    EC_KEY_free(eckey1);
    EC_KEY_free(eckey2);
    EVP_PKEY_free(pkey1);
    EVP_PKEY_free(pkey2);
    EVP_PKEY_CTX_free(ctx);

    return err;
}

static int test_ec_decode2(void)
{
    int err = 0;
    EVP_PKEY_CTX *ctx = NULL;
    PKCS8_PRIV_KEY_INFO* p8inf = NULL;
    const unsigned char *p = NULL;
    EVP_PKEY* pkey1 = NULL;
    EVP_PKEY* pkey2 = NULL;
    BIGNUM* x1 = NULL;
    BIGNUM* x2 = NULL;
    BIGNUM* y1 = NULL;
    BIGNUM* y2 = NULL;
    int len = 0;

    p = &ec_pder[0];
    len = sizeof(ec_pder);
    p8inf = d2i_PKCS8_PRIV_KEY_INFO(NULL, (const unsigned char **)&p, len);
    err = p8inf == NULL;

    if (err == 0) {
        PRINT_MSG("Decode with OpenSSL and Wolfprovider");
        pkey1 = EVP_PKCS82PKEY_ex(p8inf, osslLibCtx, NULL);
        pkey2 = EVP_PKCS82PKEY_ex(p8inf, wpLibCtx, NULL);
        PKCS8_PRIV_KEY_INFO_free(p8inf);
        err = (pkey1 == NULL || pkey2 == NULL);
    }

    /* For decoded keys, get bn params should work */
    if (err == 0) {
        err = EVP_PKEY_get_bn_param(pkey1, OSSL_PKEY_PARAM_EC_PUB_X, &x1) != 1;
    }
    if (err == 0) {
        err = EVP_PKEY_get_bn_param(pkey2, OSSL_PKEY_PARAM_EC_PUB_X, &x2) != 1;
    }
    if (err == 0) {
        err = BN_cmp(x1, x2) != 0;
    }
    if (err == 0) {
        err = EVP_PKEY_get_bn_param(pkey1, OSSL_PKEY_PARAM_EC_PUB_Y, &y1) != 1;
    }
    if (err == 0) {
        err = EVP_PKEY_get_bn_param(pkey2, OSSL_PKEY_PARAM_EC_PUB_Y, &y2) != 1;
    }
    if (err == 0) {
        err = BN_cmp(y1, y2) != 0;
    }

    /* Get public key should work for decoded keys */
    err = test_ec_pubkey_match(pkey1, pkey2);

    BN_free(x1);
    BN_free(x2);
    BN_free(y1);
    BN_free(y2);
    EVP_PKEY_free(pkey1);
    EVP_PKEY_free(pkey2);
    EVP_PKEY_CTX_free(ctx);

    return err;
}

int test_ec_decode(void* data)
{
    int err = 0;
    (void)data;

    err = test_ec_decode1();
    if (err == 0) {
        err = test_ec_decode2();
    }

    return err;
}

static int test_ec_import_priv(void)
{
    int err = 0;
    EVP_PKEY_CTX *ctx1 = NULL;
    EVP_PKEY_CTX *ctx2 = NULL;
    EVP_PKEY* pkey1 = NULL;
    EVP_PKEY* pkey2 = NULL;
    BIGNUM* x1 = NULL;
    BIGNUM* x2 = NULL;
    BIGNUM* y1 = NULL;
    BIGNUM* y2 = NULL;
    OSSL_PARAM *params = NULL;
    OSSL_PARAM_BLD *bld = NULL;
    BIGNUM* priv = NULL;

    /* Hand construct ECC private only key simulating bind9 flow */
    err = (bld = OSSL_PARAM_BLD_new()) == NULL;
    if (err == 0) {
        err = OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME,
                ecc_p256_group_str, 0) != 1;
    }
    if (err == 0) {
        err = (priv = BN_bin2bn(ecc_p256_priv,
                    sizeof(ecc_p256_priv), NULL)) == NULL;
    }
    if (err == 0) {
        err = OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PRIV_KEY, priv) != 1;
    }
    if (err == 0) {
        err = (params = OSSL_PARAM_BLD_to_param(bld)) == NULL;
    }
    /* Create openssl and wolfprovider backed pkey */
    if (err == 0) {
        err = (ctx1 = EVP_PKEY_CTX_new_from_name(osslLibCtx, "EC", NULL)) == NULL;
    }
    if (err == 0) {
        err = EVP_PKEY_fromdata_init(ctx1) != 1;
    }
    if (err == 0) {
        err = EVP_PKEY_fromdata(ctx1, &pkey1, EVP_PKEY_KEYPAIR, params) != 1;
    }
    if (err == 0) {
        err = (ctx2 = EVP_PKEY_CTX_new_from_name(wpLibCtx, "EC", NULL)) == NULL;
    }
    if (err == 0) {
        err = EVP_PKEY_fromdata_init(ctx2) != 1;
    }
    if (err == 0) {
        err = EVP_PKEY_fromdata(ctx2, &pkey2, EVP_PKEY_KEYPAIR, params) != 1;
    }

    /* For imported private only keys, public key params behavior depends on
     * OpenSSL version. OpenSSL 4.0.0+ auto-derives public keys from private
     * keys during fromdata() - see https://github.com/openssl/openssl/pull/29054 */
#if OPENSSL_VERSION_NUMBER >= 0x40000000L
    /* OpenSSL 4.0.0+ auto-derives public keys from private keys */
    {
        int ossl_x = EVP_PKEY_get_bn_param(pkey1, OSSL_PKEY_PARAM_EC_PUB_X, &x1);
        int wp_x = EVP_PKEY_get_bn_param(pkey2, OSSL_PKEY_PARAM_EC_PUB_X, &x2);
        if (err == 0 && ossl_x != 1) err = 1;
        if (err == 0 && wp_x != 1) err = 1;
    }
    {
        int ossl_y = EVP_PKEY_get_bn_param(pkey1, OSSL_PKEY_PARAM_EC_PUB_Y, &y1);
        int wp_y = EVP_PKEY_get_bn_param(pkey2, OSSL_PKEY_PARAM_EC_PUB_Y, &y2);
        if (err == 0 && ossl_y != 1) err = 1;
        if (err == 0 && wp_y != 1) err = 1;
    }

    /* Verify public key is available */
    {
        size_t len1 = 0, len2 = 0;
        int ossl_pub = EVP_PKEY_get_octet_string_param(pkey1, OSSL_PKEY_PARAM_PUB_KEY, NULL, 0, &len1);
        int wp_pub = EVP_PKEY_get_octet_string_param(pkey2, OSSL_PKEY_PARAM_PUB_KEY, NULL, 0, &len2);
        if (err == 0 && ossl_pub != 1) err = 1;
        if (err == 0 && wp_pub != 1) err = 1;
    }

    /* Verify encoded public key is available */
    {
        size_t len1 = 0, len2 = 0;
        int ossl_enc = EVP_PKEY_get_octet_string_param(pkey1, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, NULL, 0, &len1);
        int wp_enc = EVP_PKEY_get_octet_string_param(pkey2, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, NULL, 0, &len2);
        if (err == 0 && ossl_enc != 1) err = 1;
        if (err == 0 && wp_enc != 1) err = 1;
    }
#else
    /* OpenSSL < 4.0.0: private-only keys should not have public components */
    {
        int ossl_x = EVP_PKEY_get_bn_param(pkey1, OSSL_PKEY_PARAM_EC_PUB_X, &x1);
        int wp_x = EVP_PKEY_get_bn_param(pkey2, OSSL_PKEY_PARAM_EC_PUB_X, &x2);
        if (err == 0 && ossl_x == 1) err = 1;
        if (err == 0 && wp_x == 1) err = 1;
    }
    {
        int ossl_y = EVP_PKEY_get_bn_param(pkey1, OSSL_PKEY_PARAM_EC_PUB_Y, &y1);
        int wp_y = EVP_PKEY_get_bn_param(pkey2, OSSL_PKEY_PARAM_EC_PUB_Y, &y2);
        if (err == 0 && ossl_y == 1) err = 1;
        if (err == 0 && wp_y == 1) err = 1;
    }

    /* Attempts to get the public key len should fail */
    {
        size_t len1 = 0, len2 = 0;
        int ossl_pub = EVP_PKEY_get_octet_string_param(pkey1, OSSL_PKEY_PARAM_PUB_KEY, NULL, 0, &len1);
        int wp_pub = EVP_PKEY_get_octet_string_param(pkey2, OSSL_PKEY_PARAM_PUB_KEY, NULL, 0, &len2);
        if (err == 0 && ossl_pub != 0) err = 1;
        if (err == 0 && wp_pub != 0) err = 1;
    }
    /* Older versions of OpenSSL will segfault on this */
#if OPENSSL_VERSION_NUMBER >= 0x30006000L
    {
        size_t len1 = 0, len2 = 0;
        int ossl_enc = EVP_PKEY_get_octet_string_param(pkey1, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, NULL, 0, &len1);
        int wp_enc = EVP_PKEY_get_octet_string_param(pkey2, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, NULL, 0, &len2);
        if (err == 0 && ossl_enc != 0) err = 1;
        if (err == 0 && wp_enc != 0) err = 1;
    }
#endif /* OPENSSL_VERSION_NUMBER >= 0x30006000L 3.0.6+ */
#endif /* OPENSSL_VERSION_NUMBER >= 0x40000000L */

    EVP_PKEY_free(pkey1);
    EVP_PKEY_free(pkey2);
    EVP_PKEY_CTX_free(ctx1);
    EVP_PKEY_CTX_free(ctx2);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
    BN_clear_free(priv);

    return err;
}

static int test_ec_import_pub(void)
{
    int err = 0;
    EVP_PKEY_CTX *ctx1 = NULL;
    EVP_PKEY_CTX *ctx2 = NULL;
    EVP_PKEY* pkey1 = NULL;
    EVP_PKEY* pkey2 = NULL;
    OSSL_PARAM *params = NULL;
    OSSL_PARAM_BLD *bld = NULL;
    BIGNUM* priv = NULL;

    /* Hand construct ECC public only key simulating bind9 flow */
    err = (bld = OSSL_PARAM_BLD_new()) == NULL;
    if (err == 0) {
        err = OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME,
                ecc_p256_group_str, 0) != 1;
    }
    if (err == 0) {
        err = OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY,
                ecc_p256_pub, sizeof(ecc_p256_pub)) != 1;
    }
    if (err == 0) {
        err = (params = OSSL_PARAM_BLD_to_param(bld)) == NULL;
    }
    /* Create openssl and wolfprovider backed pkey */
    if (err == 0) {
        err = (ctx1 = EVP_PKEY_CTX_new_from_name(osslLibCtx, "EC", NULL)) == NULL;
    }
    if (err == 0) {
        err = EVP_PKEY_fromdata_init(ctx1) != 1;
    }
    if (err == 0) {
        err = EVP_PKEY_fromdata(ctx1, &pkey1, EVP_PKEY_KEYPAIR, params) != 1;
    }
    if (err == 0) {
        err = (ctx2 = EVP_PKEY_CTX_new_from_name(wpLibCtx, "EC", NULL)) == NULL;
    }
    if (err == 0) {
        err = EVP_PKEY_fromdata_init(ctx2) != 1;
    }
    if (err == 0) {
        err = EVP_PKEY_fromdata(ctx2, &pkey2, EVP_PKEY_KEYPAIR, params) != 1;
    }

    /* Perform standard validation of public key data */
    err = test_ec_pubkey_match(pkey1, pkey2);

    /* Ensure that attempts to get the private key fail appropriately */
    if (err == 0) {
        err = EVP_PKEY_get_bn_param(pkey1, OSSL_PKEY_PARAM_PRIV_KEY, &priv) != 0;
    }
    if (err == 0) {
        err = EVP_PKEY_get_bn_param(pkey2, OSSL_PKEY_PARAM_PRIV_KEY, &priv) != 0;
    }

    EVP_PKEY_free(pkey1);
    EVP_PKEY_free(pkey2);
    EVP_PKEY_CTX_free(ctx1);
    EVP_PKEY_CTX_free(ctx2);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
    BN_clear_free(priv);

    return err;
}

/*
 * A private scalar equal to the curve order n is outside [1, n-1] and must be
 * rejected on import (FIPS 186-4).
 */
static int test_ec_import_priv_out_of_range(void)
{
    int err = 0;
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *pkey = NULL;
    OSSL_PARAM *params = NULL;
    OSSL_PARAM_BLD *bld = NULL;
    BIGNUM *priv = NULL;
    /* P-256 group order n. */
    static const unsigned char p256_order[] = {
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84,
        0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51
    };

    err = (bld = OSSL_PARAM_BLD_new()) == NULL;
    if (err == 0) {
        err = OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME,
                ecc_p256_group_str, 0) != 1;
    }
    if (err == 0) {
        err = (priv = BN_bin2bn(p256_order, sizeof(p256_order), NULL)) == NULL;
    }
    if (err == 0) {
        err = OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PRIV_KEY, priv) != 1;
    }
    if (err == 0) {
        err = (params = OSSL_PARAM_BLD_to_param(bld)) == NULL;
    }
    if (err == 0) {
        err = (ctx = EVP_PKEY_CTX_new_from_name(wpLibCtx, "EC", NULL)) == NULL;
    }
    if (err == 0) {
        err = EVP_PKEY_fromdata_init(ctx) != 1;
    }
    if (err == 0 &&
            EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_KEYPAIR, params) == 1) {
        PRINT_ERR_MSG("EC import accepted private scalar d == n");
        err = 1;
    }

    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(ctx);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
    BN_free(priv);

    return err;
}

/*
 * A non-NUL-terminated GROUP_NAME UTF8_STRING param must not cause an
 * out-of-bounds read in the group-name comparison.
 */
static int test_ec_import_group_no_nul(void)
{
    int err = 0;
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *pkey = NULL;
    OSSL_PARAM params[2];
    char *name = NULL;

    /* "prime256v1" with no NUL terminator, sized exactly. */
    name = OPENSSL_malloc(10);
    if (name == NULL) {
        err = 1;
    }
    if (err == 0) {
        memcpy(name, "prime256v1", 10);
        ctx = EVP_PKEY_CTX_new_from_name(wpLibCtx, "EC", NULL);
        err = ctx == NULL;
    }
    if (err == 0) {
        err = EVP_PKEY_fromdata_init(ctx) != 1;
    }
    if (err == 0) {
        params[0].key = OSSL_PKEY_PARAM_GROUP_NAME;
        params[0].data_type = OSSL_PARAM_UTF8_STRING;
        params[0].data = name;
        params[0].data_size = 10;
        params[0].return_size = 0;
        params[1] = OSSL_PARAM_construct_end();
        if (EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_KEY_PARAMETERS,
                params) != 1) {
            PRINT_ERR_MSG("EC group import failed for valid curve name");
            err = 1;
        }
    }

    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(ctx);
    OPENSSL_free(name);
    return err;
}

/*
 * Import one X9.63 encoded P-256 point as EC_PUB_X/EC_PUB_Y and compare the
 * result against OpenSSL, which is handed the same point encoded as it does
 * not import ordinates itself.
 */
static int test_ec_import_pub_xy_point(const unsigned char *point, size_t len)
{
    int err = 0;
    EVP_PKEY_CTX *ctx1 = NULL;
    EVP_PKEY_CTX *ctx2 = NULL;
    EVP_PKEY *pkey1 = NULL;
    EVP_PKEY *pkey2 = NULL;
    OSSL_PARAM *params1 = NULL;
    OSSL_PARAM *params2 = NULL;
    OSSL_PARAM_BLD *bld1 = NULL;
    OSSL_PARAM_BLD *bld2 = NULL;
    BIGNUM *x = NULL;
    BIGNUM *y = NULL;
    size_t ordLen = (len - 1) / 2;

    /* OpenSSL side - the encoded point. */
    err = (bld1 = OSSL_PARAM_BLD_new()) == NULL;
    if (err == 0) {
        err = OSSL_PARAM_BLD_push_utf8_string(bld1, OSSL_PKEY_PARAM_GROUP_NAME,
                ecc_p256_group_str, 0) != 1;
    }
    if (err == 0) {
        err = OSSL_PARAM_BLD_push_octet_string(bld1, OSSL_PKEY_PARAM_PUB_KEY,
                point, len) != 1;
    }
    if (err == 0) {
        err = (params1 = OSSL_PARAM_BLD_to_param(bld1)) == NULL;
    }

    /* wolfProvider side. */
    if (err == 0) {
        err = (bld2 = OSSL_PARAM_BLD_new()) == NULL;
    }
    if (err == 0) {
        err = OSSL_PARAM_BLD_push_utf8_string(bld2, OSSL_PKEY_PARAM_GROUP_NAME,
                ecc_p256_group_str, 0) != 1;
    }
    if (err == 0) {
        err = (x = BN_bin2bn(point + 1, (int)ordLen, NULL)) == NULL;
    }
    if (err == 0) {
        err = (y = BN_bin2bn(point + 1 + ordLen, (int)ordLen, NULL)) == NULL;
    }
    if (err == 0) {
        err = OSSL_PARAM_BLD_push_BN(bld2, OSSL_PKEY_PARAM_EC_PUB_X, x) != 1;
    }
    if (err == 0) {
        err = OSSL_PARAM_BLD_push_BN(bld2, OSSL_PKEY_PARAM_EC_PUB_Y, y) != 1;
    }
    if (err == 0) {
        err = (params2 = OSSL_PARAM_BLD_to_param(bld2)) == NULL;
    }

    if (err == 0) {
        err = (ctx1 = EVP_PKEY_CTX_new_from_name(osslLibCtx, "EC",
                NULL)) == NULL;
    }
    if (err == 0) {
        err = EVP_PKEY_fromdata_init(ctx1) != 1;
    }
    if (err == 0) {
        err = EVP_PKEY_fromdata(ctx1, &pkey1, EVP_PKEY_PUBLIC_KEY,
                params1) != 1;
    }
    if (err == 0) {
        err = (ctx2 = EVP_PKEY_CTX_new_from_name(wpLibCtx, "EC",
                NULL)) == NULL;
    }
    if (err == 0) {
        err = EVP_PKEY_fromdata_init(ctx2) != 1;
    }
    if (err == 0 && EVP_PKEY_fromdata(ctx2, &pkey2, EVP_PKEY_PUBLIC_KEY,
            params2) != 1) {
        PRINT_ERR_MSG("EC import refused a valid EC_PUB_X/EC_PUB_Y point");
        err = 1;
    }
    /* The point that comes back has to be the one that went in. */
    if (err == 0) {
        err = test_ec_pubkey_match(pkey1, pkey2);
    }

    EVP_PKEY_free(pkey1);
    EVP_PKEY_free(pkey2);
    EVP_PKEY_CTX_free(ctx1);
    EVP_PKEY_CTX_free(ctx2);
    OSSL_PARAM_free(params1);
    OSSL_PARAM_free(params2);
    OSSL_PARAM_BLD_free(bld1);
    OSSL_PARAM_BLD_free(bld2);
    BN_free(x);
    BN_free(y);

    return err;
}

/*
 * A valid EC_PUB_X/EC_PUB_Y point must be accepted on import, and must still
 * be the right point afterwards.
 */
static int test_ec_import_pub_xy(void)
{
    int err;

    PRINT_MSG("Import EC_PUB_X/EC_PUB_Y");
    err = test_ec_import_pub_xy_point(ecc_p256_pub, sizeof(ecc_p256_pub));
    if (err == 0) {
        PRINT_MSG("Import EC_PUB_X/EC_PUB_Y with a short X");
        err = test_ec_import_pub_xy_point(ecc_p256_pub_lead_zero,
                sizeof(ecc_p256_pub_lead_zero));
    }

    return err;
}

/*
 * Import an off-curve P-256 EC_PUB_X/EC_PUB_Y point, returning 1 when accepted
 * (and setting *pkey), 0 when refused and -1 when the setup failed.
 */
static int test_ec_import_off_curve_xy(EVP_PKEY **pkey)
{
    int ret = -1;
    int err = 0;
    EVP_PKEY_CTX *ctx = NULL;
    OSSL_PARAM *params = NULL;
    OSSL_PARAM_BLD *bld = NULL;
    BIGNUM *x = NULL;
    BIGNUM *y = NULL;
    unsigned char offCurveY[32];

    memcpy(offCurveY, ecc_p256_pub + 1 + sizeof(offCurveY), sizeof(offCurveY));
    offCurveY[sizeof(offCurveY) - 1] ^= 0x01;

    err = (bld = OSSL_PARAM_BLD_new()) == NULL;
    if (err == 0) {
        err = OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME,
                ecc_p256_group_str, 0) != 1;
    }
    if (err == 0) {
        err = (x = BN_bin2bn(ecc_p256_pub + 1, 32, NULL)) == NULL;
    }
    if (err == 0) {
        err = (y = BN_bin2bn(offCurveY, sizeof(offCurveY), NULL)) == NULL;
    }
    if (err == 0) {
        err = OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_EC_PUB_X, x) != 1;
    }
    if (err == 0) {
        err = OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_EC_PUB_Y, y) != 1;
    }
    if (err == 0) {
        err = (params = OSSL_PARAM_BLD_to_param(bld)) == NULL;
    }
    if (err == 0) {
        err = (ctx = EVP_PKEY_CTX_new_from_name(wpLibCtx, "EC", NULL)) == NULL;
    }
    if (err == 0) {
        err = EVP_PKEY_fromdata_init(ctx) != 1;
    }
    if (err == 0) {
        ret = EVP_PKEY_fromdata(ctx, pkey, EVP_PKEY_PUBLIC_KEY, params) == 1;
    }

    EVP_PKEY_CTX_free(ctx);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
    BN_free(x);
    BN_free(y);

    return ret;
}

/*
 * An EC_PUB_X/EC_PUB_Y point that is not on the curve must be rejected on
 * import.
 */
static int test_ec_import_pub_xy_off_curve(void)
{
    int err = 0;
    int rc;
    EVP_PKEY *pkey = NULL;

    rc = test_ec_import_off_curve_xy(&pkey);
    if (rc < 0) {
        err = 1;
    }
    else if (rc == 1) {
        PRINT_ERR_MSG("EC import accepted an off-curve EC_PUB_X/EC_PUB_Y point");
        err = 1;
    }

    EVP_PKEY_free(pkey);

    return err;
}

/*
 * EC_PUB_X with no EC_PUB_Y is not a public key and must be rejected on
 * import.
 */
static int test_ec_import_pub_x_only(void)
{
    int err = 0;
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *pkey = NULL;
    OSSL_PARAM *params = NULL;
    OSSL_PARAM_BLD *bld = NULL;
    BIGNUM *x = NULL;

    err = (bld = OSSL_PARAM_BLD_new()) == NULL;
    if (err == 0) {
        err = OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME,
                ecc_p256_group_str, 0) != 1;
    }
    if (err == 0) {
        err = (x = BN_bin2bn(ecc_p256_pub + 1, 32, NULL)) == NULL;
    }
    if (err == 0) {
        err = OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_EC_PUB_X, x) != 1;
    }
    if (err == 0) {
        err = (params = OSSL_PARAM_BLD_to_param(bld)) == NULL;
    }
    if (err == 0) {
        err = (ctx = EVP_PKEY_CTX_new_from_name(wpLibCtx, "EC", NULL)) == NULL;
    }
    if (err == 0) {
        err = EVP_PKEY_fromdata_init(ctx) != 1;
    }
    if (err == 0 &&
            EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_PUBLIC_KEY, params) == 1) {
        PRINT_ERR_MSG("EC import accepted EC_PUB_X with no EC_PUB_Y");
        err = 1;
    }

    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(ctx);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
    BN_free(x);

    return err;
}

/*
 * Build a P-256 key holding the private scalar only, as EVP_PKEY_set_params()
 * needs a provider side key that already has a private key in it.
 */
static int test_ec_priv_only_key(EVP_PKEY **pkey)
{
    int err = 0;
    EVP_PKEY_CTX *ctx = NULL;
    OSSL_PARAM *params = NULL;
    OSSL_PARAM_BLD *bld = NULL;
    BIGNUM *d = NULL;

    err = (bld = OSSL_PARAM_BLD_new()) == NULL;
    if (err == 0) {
        err = OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME,
                ecc_p256_group_str, 0) != 1;
    }
    if (err == 0) {
        err = (d = BN_bin2bn(ecc_p256_priv, sizeof(ecc_p256_priv),
                NULL)) == NULL;
    }
    if (err == 0) {
        err = OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PRIV_KEY, d) != 1;
    }
    if (err == 0) {
        err = (params = OSSL_PARAM_BLD_to_param(bld)) == NULL;
    }
    if (err == 0) {
        err = (ctx = EVP_PKEY_CTX_new_from_name(wpLibCtx, "EC", NULL)) == NULL;
    }
    if (err == 0) {
        err = EVP_PKEY_fromdata_init(ctx) != 1;
    }
    if (err == 0) {
        err = EVP_PKEY_fromdata(ctx, pkey, EVP_PKEY_KEYPAIR, params) != 1;
    }

    EVP_PKEY_CTX_free(ctx);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
    BN_clear_free(d);

    return err;
}

/* Check the key still holds the expected private scalar. */
static int test_ec_priv_intact(EVP_PKEY *pkey)
{
    int err = 0;
    BIGNUM *d = NULL;
    BIGNUM *expected = NULL;

    err = (expected = BN_bin2bn(ecc_p256_priv, sizeof(ecc_p256_priv),
            NULL)) == NULL;
    if (err == 0 &&
            EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_PRIV_KEY, &d) != 1) {
        PRINT_ERR_MSG("Private key is gone");
        err = 1;
    }
    if (err == 0 && BN_cmp(d, expected) != 0) {
        PRINT_ERR_MSG("Private key changed");
        err = 1;
    }

    BN_clear_free(d);
    BN_free(expected);

    return err;
}

/*
 * Setting a public key through EVP_PKEY_set_params() must leave an existing
 * private key alone. wc_ecc_import_x963_ex() re-initializes the private scalar
 * and forces the key type to public, so the point has to be imported into a
 * scratch key first.
 */
static int test_ec_set_params_pub_keeps_priv(void)
{
    int err = 0;
    EVP_PKEY *pkey = NULL;
    OSSL_PARAM *params = NULL;
    OSSL_PARAM_BLD *bld = NULL;
    BIGNUM *x = NULL;
    BIGNUM *y = NULL;

    err = test_ec_priv_only_key(&pkey);
    if (err == 0) {
        err = test_ec_priv_intact(pkey);
    }

    /* EC_PUB_X and EC_PUB_Y, which have to be set together. */
    if (err == 0) {
        err = (bld = OSSL_PARAM_BLD_new()) == NULL;
    }
    if (err == 0) {
        err = (x = BN_bin2bn(ecc_p256_pub + 1, 32, NULL)) == NULL;
    }
    if (err == 0) {
        err = (y = BN_bin2bn(ecc_p256_pub + 33, 32, NULL)) == NULL;
    }
    if (err == 0) {
        err = OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_EC_PUB_X, x) != 1;
    }
    if (err == 0) {
        err = OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_EC_PUB_Y, y) != 1;
    }
    if (err == 0) {
        err = (params = OSSL_PARAM_BLD_to_param(bld)) == NULL;
    }
    if (err == 0 && EVP_PKEY_set_params(pkey, params) != 1) {
        PRINT_ERR_MSG("Setting EC_PUB_X/EC_PUB_Y failed");
        err = 1;
    }
    if (err == 0) {
        PRINT_MSG("Private key survives EC_PUB_X/EC_PUB_Y");
        err = test_ec_priv_intact(pkey);
    }

    /* Same again through the encoded point. */
    if (err == 0 && EVP_PKEY_set_octet_string_param(pkey,
            OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, ecc_p256_pub,
            sizeof(ecc_p256_pub)) != 1) {
        PRINT_ERR_MSG("Setting ENCODED_PUBLIC_KEY failed");
        err = 1;
    }
    if (err == 0) {
        PRINT_MSG("Private key survives ENCODED_PUBLIC_KEY");
        err = test_ec_priv_intact(pkey);
    }

    EVP_PKEY_free(pkey);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
    BN_free(x);
    BN_free(y);

    return err;
}

#ifdef WP_HAVE_ECDH
/*
 * An off-curve peer key must never reach wc_ecc_shared_secret(), checked with
 * validate_peer = 0 so that the provider and not OpenSSL is under test.
 */
static int test_ec_derive_off_curve_peer(void)
{
    int err = 0;
    int rc;
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY_CTX *dctx = NULL;
    EVP_PKEY *priv = NULL;
    EVP_PKEY *peer = NULL;
    OSSL_PARAM *params = NULL;
    OSSL_PARAM_BLD *bld = NULL;
    BIGNUM *d = NULL;
    unsigned char secret[32];
    size_t secretLen = sizeof(secret);

    rc = test_ec_import_off_curve_xy(&peer);
    if (rc < 0) {
        err = 1;
    }
    else if (rc == 0) {
        /* Import already rejects the point - nothing left to derive with. */
        PRINT_MSG("Off-curve point rejected on import, skipping derive");
        return 0;
    }

    /* Our own private key: group plus private scalar only. */
    if (err == 0) {
        err = (bld = OSSL_PARAM_BLD_new()) == NULL;
    }
    if (err == 0) {
        err = OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME,
                ecc_p256_group_str, 0) != 1;
    }
    if (err == 0) {
        err = (d = BN_bin2bn(ecc_p256_priv, sizeof(ecc_p256_priv),
                NULL)) == NULL;
    }
    if (err == 0) {
        err = OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PRIV_KEY, d) != 1;
    }
    if (err == 0) {
        err = (params = OSSL_PARAM_BLD_to_param(bld)) == NULL;
    }
    if (err == 0) {
        err = (ctx = EVP_PKEY_CTX_new_from_name(wpLibCtx, "EC", NULL)) == NULL;
    }
    if (err == 0) {
        err = EVP_PKEY_fromdata_init(ctx) != 1;
    }
    if (err == 0) {
        err = EVP_PKEY_fromdata(ctx, &priv, EVP_PKEY_KEYPAIR, params) != 1;
    }

    if (err == 0) {
        err = (dctx = EVP_PKEY_CTX_new_from_pkey(wpLibCtx, priv,
                NULL)) == NULL;
    }
    if (err == 0) {
        err = EVP_PKEY_derive_init(dctx) != 1;
    }
    if (err == 0 && EVP_PKEY_derive_set_peer_ex(dctx, peer, 0) > 0 &&
            EVP_PKEY_derive(dctx, secret, &secretLen) > 0) {
        size_t i;
        int allZero = 1;

        for (i = 0; i < secretLen; i++) {
            if (secret[i] != 0) {
                allZero = 0;
                break;
            }
        }
        PRINT_ERR_MSG("ECDH derived a secret from an off-curve peer key");
        if (allZero) {
            /* pubkey.z left at 0 makes the point behave as infinity. */
            PRINT_ERR_MSG("Derived secret is all zeros");
        }
        err = 1;
    }

    EVP_PKEY_CTX_free(dctx);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(priv);
    EVP_PKEY_free(peer);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
    BN_clear_free(d);

    return err;
}
#endif /* WP_HAVE_ECDH */

/*
 * Reject truncated PEM without reading past the input. The longer cases
 * reach the footer search in wp_pem2der_convert rather than the header guard.
 */
int test_ec_decode_short_pem(void *data)
{
    int err = 0;
    static const char* shortPem[] = {
        "-----BEGIN EC PARAMETERS-----\n",
        "-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n",
        "-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END"
    };
    size_t i;

    (void)data;

    for (i = 0; !err && (i < sizeof(shortPem) / sizeof(shortPem[0])); i++) {
        OSSL_DECODER_CTX* dctx;
        EVP_PKEY* pkey = NULL;
        const unsigned char* p = (const unsigned char*)shortPem[i];
        size_t pLen = XSTRLEN(shortPem[i]);

        ERR_clear_error();
        dctx = OSSL_DECODER_CTX_new_for_pkey(&pkey, "PEM", NULL, "EC",
            EVP_PKEY_KEY_PARAMETERS, wpLibCtx, "provider=wolfprov");
        err = (dctx == NULL);
        if (!err && ((OSSL_DECODER_from_data(dctx, &p, &pLen) != 0) ||
                (pkey != NULL))) {
            PRINT_ERR_MSG("Truncated PEM unexpectedly decoded");
            err = 1;
        }
        OSSL_DECODER_CTX_free(dctx);
        EVP_PKEY_free(pkey);
        ERR_clear_error();
    }
    return err;
}

int test_ec_import(void* data)
{
    int err = 0;
    (void)data;

    err = test_ec_import_priv();
    if (err == 0) {
        err = test_ec_import_pub();
    }
    if (err == 0) {
        err = test_ec_import_priv_out_of_range();
    }
    if (err == 0) {
        err = test_ec_import_group_no_nul();
    }
    if (err == 0) {
        err = test_ec_import_pub_xy();
    }
    if (err == 0) {
        err = test_ec_import_pub_xy_off_curve();
    }
    if (err == 0) {
        err = test_ec_import_pub_x_only();
    }
    if (err == 0) {
        err = test_ec_set_params_pub_keeps_priv();
    }
#ifdef WP_HAVE_ECDH
    if (err == 0) {
        err = test_ec_derive_off_curve_peer();
    }
#endif

    return err;
}

static int test_ec_null_sign_init_ex(OSSL_LIB_CTX *libCtx)
{
#ifndef WP_HAVE_EC_P256
    (void)libCtx;
    PRINT_MSG("Skipping test - WP_HAVE_EC_P256 not defined");
    return 0;
#else
    int err = 0;
    EVP_MD_CTX *ctx = NULL;
    EVP_MD *md = NULL;
    EVP_PKEY *pkey = NULL;
    const unsigned char *p = ecc_key_der_256;

    err = (ctx = EVP_MD_CTX_new()) == NULL;
    if (err == 0) {
        md = EVP_MD_fetch(libCtx, "SHA256", NULL);
        err = md == NULL;
    }
    if (err == 0) {
        pkey = d2i_PrivateKey(EVP_PKEY_EC, NULL, &p, sizeof(ecc_key_der_256));
        err = pkey == NULL;
    }
    if (err == 0) {
        err = EVP_DigestSignInit_ex(ctx, NULL, "SHA256", libCtx, NULL, pkey, NULL) != 1;
    }
    if (err == 0) {
        err = EVP_DigestSignInit_ex(ctx, NULL, "SHA256", libCtx, NULL, NULL, NULL) != 1;
    }

    EVP_PKEY_free(pkey);
    EVP_MD_free(md);
    EVP_MD_CTX_free(ctx);

    return err;
#endif
}

int test_ec_null_init(void* data)
{
    int err = 0;
    (void)data;

    err = test_ec_null_sign_init_ex(osslLibCtx);
    if (err == 0) {
        err = test_ec_null_sign_init_ex(wpLibCtx);
    }

    return err;
}

#if OPENSSL_VERSION_NUMBER >= 0x40000000L
static int test_ec_auto_derive_pub(void)
{
    int err = 0;
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY* pkey = NULL;
    OSSL_PARAM *params = NULL;
    OSSL_PARAM_BLD *bld = NULL;
    BIGNUM* priv = NULL;
    BIGNUM* pub_x = NULL;
    BIGNUM* pub_y = NULL;
    unsigned char pub_key[65] = {0};
    size_t pub_key_len = sizeof(pub_key);

    /* Build params with private key only (no public key) */
    err = (bld = OSSL_PARAM_BLD_new()) == NULL;
    if (err == 0) {
        err = OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME,
                ecc_p256_group_str, 0) != 1;
    }
    if (err == 0) {
        err = (priv = BN_bin2bn(ecc_p256_priv, sizeof(ecc_p256_priv), NULL)) == NULL;
    }
    if (err == 0) {
        err = OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PRIV_KEY, priv) != 1;
    }
    if (err == 0) {
        err = (params = OSSL_PARAM_BLD_to_param(bld)) == NULL;
    }
    /* Import key using wolfProvider */
    if (err == 0) {
        err = (ctx = EVP_PKEY_CTX_new_from_name(wpLibCtx, "EC", NULL)) == NULL;
    }
    if (err == 0) {
        err = EVP_PKEY_fromdata_init(ctx) != 1;
    }
    if (err == 0) {
        err = EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_KEYPAIR, params) != 1;
    }
    /* Verify public X coordinate is available (auto-derived) */
    if (err == 0) {
        err = EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_EC_PUB_X, &pub_x) != 1;
    }
    /* Verify public Y coordinate is available (auto-derived) */
    if (err == 0) {
        err = EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_EC_PUB_Y, &pub_y) != 1;
    }
    /* Verify public key octet string is available */
    if (err == 0) {
        err = EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY,
                pub_key, pub_key_len, &pub_key_len) != 1;
    }
    if (err == 0) {
        if (pub_key_len == 0 || pub_key_len > sizeof(pub_key)) {
            err = 1;
        }
    }
    /* Verify encoded public key is available */
    if (err == 0) {
        pub_key_len = sizeof(pub_key);
        err = EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY,
                pub_key, pub_key_len, &pub_key_len) != 1;
    }
    if (err == 0) {
        if (pub_key_len == 0 || pub_key_len > sizeof(pub_key)) {
            err = 1;
        }
    }
    /* Verify the derived public key is valid (non-zero coordinates) */
    if (err == 0) {
        if (BN_is_zero(pub_x) || BN_is_zero(pub_y)) {
            err = 1;
        }
    }

    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(ctx);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
    BN_clear_free(priv);
    BN_free(pub_x);
    BN_free(pub_y);

    return err;
}
#endif /* OPENSSL_VERSION_NUMBER >= 0x40000000L */

int test_ec_auto_derive_pubkey(void* data)
{
    int err = 0;
    (void)data;

#if OPENSSL_VERSION_NUMBER >= 0x40000000L
    err = test_ec_auto_derive_pub();
#else
    err = 0;
#endif

    return err;
}

#ifdef WP_HAVE_EC_P256
int test_ec_print_public(void* data)
{
    int err = 0;
    EVP_PKEY *osslPkey = NULL;
    EVP_PKEY *wpPkey = NULL;
    BIO *osslBio = NULL;
    BIO *wpBio = NULL;
    const unsigned char *p;
    char *osslBuf = NULL;
    char *wpBuf = NULL;
    long osslLen = 0;
    long wpLen = 0;

    (void)data;

    /* First, load key and print with OpenSSL default provider */
    PRINT_MSG("Load ECC P-256 key with OpenSSL default provider");
    p = ecc_key_der_256;
    osslPkey = d2i_PrivateKey_ex(EVP_PKEY_EC, NULL, &p, sizeof(ecc_key_der_256),
                                 osslLibCtx, NULL);
    err = osslPkey == NULL;
    if (err == 0) {
        PRINT_MSG("Create BIO for OpenSSL output");
        err = (osslBio = BIO_new(BIO_s_mem())) == NULL;
    }
    if (err == 0) {
        PRINT_MSG("Print public key with OpenSSL default provider");
        err = EVP_PKEY_print_public(osslBio, osslPkey, 0, NULL) != 1;
        if (err != 0) {
            PRINT_ERR_MSG("EVP_PKEY_print_public failed for OpenSSL key");
        }
    }
    if (err == 0) {
        osslLen = BIO_get_mem_data(osslBio, &osslBuf);
        err = osslLen <= 0;
    }

    /* Now load key and print with wolfProvider */
    if (err == 0) {
        PRINT_MSG("Load ECC P-256 key with wolfProvider");
        p = ecc_key_der_256;
        wpPkey = d2i_PrivateKey_ex(EVP_PKEY_EC, NULL, &p,
                                   sizeof(ecc_key_der_256), wpLibCtx, NULL);
        err = wpPkey == NULL;
    }
    if (err == 0) {
        PRINT_MSG("Create BIO for wolfProvider output");
        err = (wpBio = BIO_new(BIO_s_mem())) == NULL;
    }
    if (err == 0) {
        PRINT_MSG("Print public key with wolfProvider");
        err = EVP_PKEY_print_public(wpBio, wpPkey, 0, NULL) != 1;
        if (err != 0) {
            PRINT_ERR_MSG("EVP_PKEY_print_public failed for wolfProvider key");
        }
    }
    if (err == 0) {
        wpLen = BIO_get_mem_data(wpBio, &wpBuf);
        err = wpLen <= 0;
    }

    /* Verify both outputs contain expected key content.
     * We check for key components rather than exact formatting to avoid
     * breaking when OpenSSL changes output format (e.g., adding security
     * level info to the header line).
     */
    if (err == 0) {
        PRINT_MSG("Verify both outputs contain public key header");
        if (strstr(osslBuf, "pub:") == NULL) {
            PRINT_ERR_MSG("OpenSSL output missing 'pub:' header");
            err = 1;
        }
        else if (strstr(wpBuf, "pub:") == NULL) {
            PRINT_ERR_MSG("wolfProvider output missing 'pub:' header");
            err = 1;
        }
    }
    if (err == 0) {
        PRINT_MSG("Verify both outputs contain curve identifier");
        if (strstr(osslBuf, "prime256v1") == NULL) {
            PRINT_ERR_MSG("OpenSSL output missing curve OID 'prime256v1'");
            err = 1;
        }
        else if (strstr(wpBuf, "prime256v1") == NULL) {
            PRINT_ERR_MSG("wolfProvider output missing curve OID 'prime256v1'");
            err = 1;
        }
    }

    BIO_free(wpBio);
    BIO_free(osslBio);
    EVP_PKEY_free(wpPkey);
    EVP_PKEY_free(osslPkey);

    return err;
}

/* Pass an oversize OSSL_PARAM (>1024 bytes) for the EC private key component
 * to EVP_PKEY_fromdata so wp_mp_read_unsigned_bin_le (wp_params.c) hits its
 * size-guard branch via wp_params_get_mp in wp_ecc_import_keypair. Expect
 * failure rather than the stack buffer overflow that would happen without
 * the guard. This path also covers ECDH, whose key import shares
 * wp_ecc_kmgmt. */
int test_ec_fromdata_oversize(void *data)
{
    int err = 0;
    EVP_PKEY_CTX *ctx_wolf = NULL;
    EVP_PKEY *pkey_wolf = NULL;
    unsigned char priv_oversize[2048];
    char group_name[] = "prime256v1";
    OSSL_PARAM params[3];
    int status;

    (void)data;
    memset(priv_oversize, 0xAA, sizeof(priv_oversize));

    PRINT_MSG("Testing EVP_PKEY_fromdata with oversize EC PRIV_KEY component");

    ctx_wolf = EVP_PKEY_CTX_new_from_name(wpLibCtx, "EC", NULL);
    if (ctx_wolf == NULL) {
        err = 1;
    }

    if (err == 0) {
        err |= EVP_PKEY_fromdata_init(ctx_wolf) != 1;
    }

    if (err == 0) {
        params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME,
                                                     group_name, 0);
        params[1] = OSSL_PARAM_construct_BN(OSSL_PKEY_PARAM_PRIV_KEY,
                                            priv_oversize,
                                            sizeof(priv_oversize));
        params[2] = OSSL_PARAM_construct_end();

        status = EVP_PKEY_fromdata(ctx_wolf, &pkey_wolf, EVP_PKEY_KEYPAIR,
                                   params);
        if (status == 1) {
            PRINT_MSG("EVP_PKEY_fromdata unexpectedly succeeded with 2048-byte"
                      " EC PRIV_KEY");
            err = 1;
        }
        EVP_PKEY_free(pkey_wolf);
    }

    EVP_PKEY_CTX_free(ctx_wolf);
    return err;
}
#endif /* WP_HAVE_EC_P256 */

/* Collected while walking the advertised TLS-GROUP capability list. */
typedef struct wp_group_scan {
    int total;           /* Number of groups advertised. */
    int foundP192;       /* "P-192" was advertised. */
    int foundSecp192r1;  /* "secp192r1" was advertised. */
    int foundP256;       /* "P-256" was advertised. */
} wp_group_scan;

/* Record whether the weak P-192 group is advertised. P-256 is always in the
 * table and anchors the name matching, so an absent P-192 is not confused
 * with a broken name lookup. */
static int wp_group_name_cb(const OSSL_PARAM params[], void *arg)
{
    wp_group_scan *scan = (wp_group_scan*)arg;
    const OSSL_PARAM *p;
    const char *name = NULL;

    p = OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_GROUP_NAME);
    if ((p != NULL) && OSSL_PARAM_get_utf8_string_ptr(p, &name) &&
            (name != NULL)) {
        scan->total++;
        if (strcmp(name, "P-192") == 0) {
            scan->foundP192 = 1;
        }
        else if (strcmp(name, "secp192r1") == 0) {
            scan->foundSecp192r1 = 1;
        }
        else if (strcmp(name, "P-256") == 0) {
            scan->foundP256 = 1;
        }
    }

    return 1;
}

/* P-192 gives only 80 bits of security and is not FIPS approved. Advertise it
 * as a TLS group only in non-FIPS builds where the curve is compiled in and
 * usable (WP_HAVE_EC_P192). */
int test_ec_tls_group_p192(void *data)
{
    int err = 0;
    wp_group_scan scan;

    (void)data;

    memset(&scan, 0, sizeof(scan));

    if (wpProv == NULL) {
        PRINT_ERR_MSG("wolfProvider not loaded");
        err = 1;
    }

    if (err == 0) {
        if (OSSL_PROVIDER_get_capabilities(wpProv, "TLS-GROUP",
                wp_group_name_cb, &scan) != 1) {
            PRINT_ERR_MSG("get_capabilities(TLS-GROUP) failed");
            err = 1;
        }
    }

    if (err == 0 && scan.total == 0) {
        PRINT_ERR_MSG("No TLS groups advertised");
        err = 1;
    }

    /* Anchor: proves name matching works, so an absent P-192 below is a real
     * absence rather than a broken lookup. */
    if (err == 0 && scan.foundP256 == 0) {
        PRINT_ERR_MSG("P-256 should always be advertised");
        err = 1;
    }

#if defined(WP_HAVE_EC_P192) && !defined(HAVE_FIPS) && \
    !defined(HAVE_FIPS_VERSION)
    if (err == 0 && (scan.foundP192 == 0 || scan.foundSecp192r1 == 0)) {
        PRINT_ERR_MSG("P-192 should be advertised when the curve is usable");
        err = 1;
    }
#else
    if (err == 0 && (scan.foundP192 != 0 || scan.foundSecp192r1 != 0)) {
        PRINT_ERR_MSG("P-192 must not be advertised (80-bit / non-FIPS only)");
        err = 1;
    }
#endif

    return err;
}


#ifdef WP_HAVE_EC_P256
int test_ecc_encoder_import_object(void *data)
{
    int err;
    EVP_PKEY* pkey;

    (void)data;

    pkey = EVP_PKEY_Q_keygen(osslLibCtx, NULL, "EC", "P-256");
    err = (pkey == NULL);
    if (err == 0) {
        err = test_encoder_import_object("EC", pkey);
    }
    EVP_PKEY_free(pkey);

#ifndef OPENSSL_NO_EC2M
    /* wolfSSL has no binary curves. */
    pkey = NULL;
    if (err == 0) {
        pkey = EVP_PKEY_Q_keygen(osslLibCtx, NULL, "EC", "sect233k1");
        err = (pkey == NULL);
    }
    if (err == 0) {
        err = test_encoder_import_object_rejected("EC", pkey);
    }
    EVP_PKEY_free(pkey);
#endif

    return err;
}

#endif /* WP_HAVE_EC_P256 */

#endif /* WP_HAVE_ECC */
