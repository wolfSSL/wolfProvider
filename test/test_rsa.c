/* test_rsa.c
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
#include <wolfprovider/wp_fips.h>
#include <wolfprovider/alg_funcs.h>
#include <wolfssl/wolfcrypt/asn.h>

#include <openssl/store.h>
#include <openssl/err.h>
#include <openssl/encoder.h>
#include <openssl/core_names.h>
#include <openssl/param_build.h>

#ifdef WP_HAVE_RSA

/* FIPS v7 refuses X9.31 and unpadded signatures: test_fips_v7_services. */
#if !defined(HAVE_FIPS) || FIPS_VERSION_LT(7,0) || \
    defined(WP_ALLOW_NON_FIPS)
    #define TEST_RSA_X931_NO_PAD_SIG
#endif

#ifndef ARRAY_SIZE
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#endif

static const unsigned char rsa_key_der_256[] =
{
    0x30, 0x81, 0xC1, 0x02, 0x01, 0x00, 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86,
    0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00, 0x04, 0x81, 0xAC,
    0x30, 0x81, 0xA9, 0x02, 0x01, 0x00, 0x02, 0x21, 0x00, 0xC0, 0xC8, 0x82,
    0x84, 0xCE, 0x8A, 0x43, 0xF3, 0x82, 0xCC, 0xA8, 0xA1, 0x3F, 0x4E, 0x83,
    0xD4, 0xDA, 0xC5, 0x3F, 0xB3, 0x6C, 0xE0, 0x61, 0xE1, 0x04, 0x3B, 0xCD,
    0xD4, 0x8D, 0xF1, 0x4E, 0x6B, 0x02, 0x03, 0x01, 0x00, 0x01, 0x02, 0x20,
    0x03, 0x32, 0x90, 0x2F, 0xA1, 0xB9, 0x5B, 0x5D, 0x2B, 0x9B, 0x37, 0x64,
    0xCD, 0x47, 0x01, 0x1A, 0xBC, 0x53, 0x7C, 0x2D, 0xB0, 0x99, 0xA1, 0x3C,
    0xDF, 0x09, 0x37, 0xBE, 0x67, 0x21, 0xD9, 0x51, 0x02, 0x11, 0x00, 0xE0,
    0xB6, 0xCE, 0xC7, 0x1C, 0x47, 0x23, 0xD4, 0xB7, 0xB8, 0xC8, 0x35, 0xBA,
    0xBE, 0x70, 0xE3, 0x02, 0x11, 0x00, 0xDB, 0x9F, 0xA1, 0xDE, 0x3C, 0x81,
    0x42, 0x2B, 0x52, 0x60, 0xEC, 0xBE, 0xE2, 0x36, 0x4A, 0xD9, 0x02, 0x10,
    0x7E, 0x89, 0x72, 0x56, 0xDC, 0xAD, 0x92, 0x97, 0xAD, 0xFC, 0xF7, 0x80,
    0x89, 0xEF, 0xC3, 0x51, 0x02, 0x10, 0x45, 0x2B, 0xBC, 0xCE, 0x82, 0xDD,
    0xEF, 0x1A, 0x37, 0xE2, 0xE1, 0x0D, 0xA9, 0xAF, 0x91, 0xD9, 0x02, 0x10,
    0x05, 0x3A, 0xB3, 0x03, 0x47, 0x47, 0x1E, 0x33, 0xC0, 0x4E, 0x67, 0xBD,
    0xFE, 0x6D, 0x27, 0xAD
};

static const unsigned char rsa_key_der_1024[] =
{
        0x30, 0x82, 0x02, 0x5D, 0x02, 0x01, 0x00, 0x02, 0x81, 0x81,
        0x00, 0xBE, 0x70, 0x70, 0xB8, 0x04, 0x18, 0xE5, 0x28, 0xFE,
        0x66, 0xD8, 0x90, 0x88, 0xE0, 0xF1, 0xB7, 0xC3, 0xD0, 0xD2,
        0x3E, 0xE6, 0x4B, 0x94, 0x74, 0xB0, 0xFF, 0xB0, 0xF7, 0x63,
        0xA5, 0xAB, 0x7E, 0xAF, 0xB6, 0x2B, 0xB7, 0x38, 0x16, 0x1A,
        0x50, 0xBF, 0xF1, 0xCA, 0x87, 0x3A, 0xD5, 0xB0, 0xDA, 0xF8,
        0x43, 0x7A, 0x15, 0xB9, 0x7E, 0xEA, 0x2A, 0x80, 0xD2, 0x51,
        0xB0, 0x35, 0xAF, 0x07, 0xF3, 0xF2, 0x5D, 0x24, 0x3A, 0x4B,
        0x87, 0x56, 0x48, 0x1B, 0x3C, 0x24, 0x9A, 0xDA, 0x70, 0x80,
        0xBD, 0x3C, 0x8B, 0x03, 0x4A, 0x0C, 0x83, 0x71, 0xDE, 0xE3,
        0x03, 0x70, 0xA2, 0xB7, 0x60, 0x09, 0x1B, 0x5E, 0xC7, 0x3D,
        0xA0, 0x64, 0x60, 0xE3, 0xA9, 0x06, 0x8D, 0xD3, 0xFF, 0x42,
        0xBB, 0x0A, 0x94, 0x27, 0x2D, 0x57, 0x42, 0x0D, 0xB0, 0x2D,
        0xE0, 0xBA, 0x18, 0x25, 0x60, 0x92, 0x11, 0x92, 0xF3, 0x02,
        0x03, 0x01, 0x00, 0x01, 0x02, 0x81, 0x80, 0x0E, 0xEE, 0x1D,
        0xC8, 0x2F, 0x7A, 0x0C, 0x2D, 0x44, 0x94, 0xA7, 0x91, 0xDD,
        0x49, 0x55, 0x6A, 0x04, 0xCE, 0x10, 0x4D, 0xA2, 0x1C, 0x76,
        0xCD, 0x17, 0x3B, 0x54, 0x92, 0x70, 0x9B, 0x82, 0x70, 0x72,
        0x32, 0x24, 0x07, 0x3F, 0x3C, 0x6C, 0x5F, 0xBC, 0x4C, 0xA6,
        0x86, 0x27, 0x94, 0xAD, 0x42, 0xDD, 0x87, 0xDC, 0xC0, 0x6B,
        0x44, 0x89, 0xF3, 0x3F, 0x1A, 0x3E, 0x11, 0x44, 0x84, 0x2E,
        0x69, 0x4C, 0xBB, 0x4A, 0x71, 0x1A, 0xBB, 0x9A, 0x52, 0x3C,
        0x6B, 0xDE, 0xBC, 0xB2, 0x7C, 0x51, 0xEF, 0x4F, 0x8F, 0x3A,
        0xDC, 0x50, 0x04, 0x4E, 0xB6, 0x31, 0x66, 0xA8, 0x8E, 0x06,
        0x3B, 0x51, 0xA9, 0xC1, 0x8A, 0xCB, 0xC4, 0x81, 0xCA, 0x2D,
        0x69, 0xEC, 0x88, 0xFC, 0x33, 0x88, 0xD1, 0xD4, 0x29, 0x47,
        0x87, 0x37, 0xF9, 0x6A, 0x22, 0x69, 0xB9, 0xC9, 0xFE, 0xEB,
        0x8C, 0xC5, 0x21, 0x41, 0x71, 0x02, 0x41, 0x00, 0xFD, 0x17,
        0x98, 0x42, 0x54, 0x1C, 0x23, 0xF8, 0xD7, 0x5D, 0xEF, 0x49,
        0x4F, 0xAF, 0xD9, 0x35, 0x6F, 0x08, 0xC6, 0xC7, 0x40, 0x5C,
        0x7E, 0x58, 0x86, 0xC2, 0xB2, 0x16, 0x39, 0x24, 0xC5, 0x06,
        0xB0, 0x3D, 0xAF, 0x02, 0xD2, 0x87, 0x77, 0xD2, 0x76, 0xBA,
        0xE3, 0x59, 0x60, 0x42, 0xF1, 0x16, 0xEF, 0x33, 0x0B, 0xF2,
        0x0B, 0xBA, 0x99, 0xCC, 0xB6, 0x4C, 0x46, 0x3F, 0x33, 0xE4,
        0xD4, 0x67, 0x02, 0x41, 0x00, 0xC0, 0xA0, 0x91, 0x6D, 0xFE,
        0x28, 0xE0, 0x81, 0x5A, 0x15, 0xA7, 0xC9, 0xA8, 0x98, 0xC6,
        0x0A, 0xAB, 0x00, 0xC5, 0x40, 0xC9, 0x21, 0xBB, 0xB2, 0x33,
        0x5A, 0xA7, 0xCB, 0x6E, 0xB8, 0x08, 0x56, 0x4A, 0x76, 0x28,
        0xE8, 0x6D, 0xBD, 0xF5, 0x26, 0x7B, 0xBF, 0xC5, 0x46, 0x45,
        0x0D, 0xEC, 0x7D, 0xEE, 0x82, 0xD6, 0xCA, 0x5F, 0x3D, 0x6E,
        0xCC, 0x94, 0x73, 0xCD, 0xCE, 0x86, 0x6E, 0x95, 0x95, 0x02,
        0x40, 0x38, 0xFD, 0x28, 0x1E, 0xBF, 0x5B, 0xBA, 0xC9, 0xDC,
        0x8C, 0xDD, 0x45, 0xAF, 0xB8, 0xD3, 0xFB, 0x11, 0x2E, 0x73,
        0xBC, 0x08, 0x05, 0x0B, 0xBA, 0x19, 0x56, 0x1B, 0xCD, 0x9F,
        0x3E, 0x65, 0x53, 0x15, 0x3A, 0x3E, 0x7F, 0x2F, 0x32, 0xAB,
        0xCB, 0x6B, 0x4A, 0xB7, 0xC8, 0xB7, 0x41, 0x3B, 0x92, 0x43,
        0x78, 0x46, 0x17, 0x51, 0x86, 0xC9, 0xFC, 0xEB, 0x8B, 0x8F,
        0x41, 0xCA, 0x08, 0x9B, 0xBF, 0x02, 0x41, 0x00, 0xAD, 0x9B,
        0x89, 0xB6, 0xF2, 0x8C, 0x70, 0xDA, 0xE4, 0x10, 0x04, 0x6B,
        0x11, 0x92, 0xAF, 0x5A, 0xCA, 0x08, 0x25, 0xBF, 0x60, 0x07,
        0x11, 0x1D, 0x68, 0x7F, 0x5A, 0x1F, 0x55, 0x28, 0x74, 0x0B,
        0x21, 0x8D, 0x21, 0x0D, 0x6A, 0x6A, 0xFB, 0xD9, 0xB5, 0x4A,
        0x7F, 0x47, 0xF7, 0xD0, 0xB6, 0xC6, 0x41, 0x02, 0x97, 0x07,
        0x49, 0x93, 0x1A, 0x9B, 0x33, 0x68, 0xB3, 0xA2, 0x61, 0x32,
        0xA5, 0x89, 0x02, 0x41, 0x00, 0x8F, 0xEF, 0xAD, 0xB5, 0xB0,
        0xB0, 0x7E, 0x86, 0x03, 0x43, 0x93, 0x6E, 0xDD, 0x3C, 0x2D,
        0x9B, 0x6A, 0x55, 0xFF, 0x6F, 0x3E, 0x70, 0x2A, 0xD4, 0xBF,
        0x1F, 0x8C, 0x93, 0x60, 0x9E, 0x6D, 0x2F, 0x18, 0x6C, 0x11,
        0x36, 0x98, 0x3F, 0x10, 0x78, 0xE8, 0x3E, 0x8F, 0xFE, 0x55,
        0xB9, 0x9E, 0xD5, 0x5B, 0x2E, 0x87, 0x1C, 0x58, 0xD0, 0x37,
        0x89, 0x96, 0xEC, 0x48, 0x54, 0xF5, 0x9F, 0x0F, 0xB3
};

static const unsigned char rsa_key_der_2048[] =
{
    0x30, 0x82, 0x04, 0xA3, 0x02, 0x01, 0x00, 0x02, 0x82, 0x01,
    0x01, 0x00, 0xE9, 0x8A, 0x5D, 0x15, 0xA4, 0xD4, 0x34, 0xB9,
    0x59, 0xA2, 0xDA, 0xAF, 0x74, 0xC8, 0xC9, 0x03, 0x26, 0x38,
    0xFA, 0x48, 0xFC, 0x4D, 0x30, 0x6E, 0xEA, 0x76, 0x89, 0xCE,
    0x4F, 0xF6, 0x87, 0xDE, 0x32, 0x3A, 0x46, 0x6E, 0x38, 0x12,
    0x58, 0x37, 0x22, 0x0D, 0x80, 0xAC, 0x2D, 0xAF, 0x2F, 0x12,
    0x3E, 0x62, 0x73, 0x60, 0x66, 0x68, 0x90, 0xB2, 0x6F, 0x47,
    0x17, 0x04, 0x2B, 0xCA, 0xB7, 0x26, 0xB7, 0x10, 0xC2, 0x13,
    0xF9, 0x7A, 0x62, 0x0A, 0x93, 0x32, 0x90, 0x42, 0x0D, 0x16,
    0x2E, 0xFA, 0xD7, 0x29, 0xD7, 0x9F, 0x54, 0xE4, 0xFC, 0x65,
    0x74, 0xF8, 0xF6, 0x43, 0x6B, 0x4E, 0x9E, 0x34, 0x7F, 0xCB,
    0x6B, 0x1C, 0x1A, 0xDE, 0x82, 0x81, 0xBF, 0x08, 0x5D, 0x3F,
    0xC0, 0xB6, 0xB1, 0xA8, 0xA5, 0x9C, 0x81, 0x70, 0xA7, 0x4E,
    0x32, 0x87, 0x15, 0x1C, 0x78, 0x0E, 0xF0, 0x18, 0xFE, 0xEB,
    0x4B, 0x37, 0x2B, 0xE9, 0xE1, 0xF7, 0xFA, 0x51, 0xC6, 0x58,
    0xB9, 0xD8, 0x06, 0x03, 0xED, 0xC0, 0x03, 0x18, 0x55, 0x8B,
    0x98, 0xFE, 0xB1, 0xF6, 0xD0, 0x3D, 0xFA, 0x63, 0xC0, 0x38,
    0x19, 0xC7, 0x00, 0xEF, 0x4D, 0x99, 0x60, 0xB4, 0xBA, 0xCE,
    0xE3, 0xCE, 0xD9, 0x6B, 0x2D, 0x76, 0x94, 0xFF, 0xFB, 0x77,
    0x18, 0x4A, 0xFE, 0x65, 0xF0, 0x0A, 0x91, 0x5C, 0x3B, 0x22,
    0x94, 0x85, 0xD0, 0x20, 0x18, 0x59, 0x2E, 0xA5, 0x33, 0x03,
    0xAC, 0x1B, 0x5F, 0x78, 0x32, 0x11, 0x25, 0xEE, 0x7F, 0x96,
    0x21, 0xA9, 0xD6, 0x76, 0x97, 0x8D, 0x66, 0x7E, 0xB2, 0x91,
    0xD0, 0x36, 0x2E, 0xA3, 0x1D, 0xBF, 0xF1, 0x85, 0xED, 0xC0,
    0x3E, 0x60, 0xB8, 0x5A, 0x9F, 0xAB, 0x80, 0xE0, 0xEA, 0x5D,
    0x5F, 0x75, 0x56, 0xC7, 0x4D, 0x51, 0x8E, 0xD4, 0x1F, 0x34,
    0xA6, 0x36, 0xF1, 0x30, 0x1F, 0x51, 0x99, 0x2F, 0x02, 0x03,
    0x01, 0x00, 0x01, 0x02, 0x82, 0x01, 0x00, 0x52, 0x11, 0x33,
    0x40, 0xC5, 0xD9, 0x64, 0x65, 0xB5, 0xE0, 0x0A, 0xA5, 0x19,
    0x8E, 0xED, 0x44, 0x54, 0x0C, 0x35, 0xB7, 0xAC, 0x21, 0x9B,
    0xE1, 0x7E, 0x37, 0x05, 0x9A, 0x20, 0x73, 0x6B, 0xAF, 0x63,
    0x4B, 0x23, 0x30, 0xDC, 0x37, 0x66, 0x14, 0x89, 0xBC, 0xE0,
    0xF8, 0xA0, 0x5D, 0x2D, 0x57, 0x65, 0xE0, 0xC6, 0xD6, 0x9B,
    0x66, 0x27, 0x62, 0xEC, 0xC3, 0xB8, 0x8C, 0xD8, 0xAE, 0xB5,
    0xC9, 0xBF, 0x0E, 0xFE, 0x84, 0x72, 0x68, 0xD5, 0x47, 0x0E,
    0x0E, 0xF8, 0xAE, 0x9D, 0x56, 0xAC, 0x4F, 0xAD, 0x88, 0xA0,
    0xA2, 0xF6, 0xFC, 0x38, 0xCD, 0x96, 0x5B, 0x5E, 0x7E, 0xB6,
    0x98, 0xBB, 0xF3, 0x8A, 0xEC, 0xFA, 0xC8, 0xB7, 0x90, 0x75,
    0xA0, 0x0E, 0x77, 0x6B, 0xFD, 0x59, 0x45, 0x5A, 0x0C, 0xFF,
    0x95, 0x8D, 0xCE, 0xFE, 0x9B, 0xF6, 0x19, 0x8E, 0x0B, 0xA1,
    0x0C, 0xEE, 0xC6, 0x79, 0xDD, 0x9D, 0x61, 0x85, 0x5C, 0x19,
    0x6C, 0x47, 0xCC, 0x08, 0xFF, 0xA5, 0x62, 0xDB, 0xE4, 0x2D,
    0x2D, 0xDD, 0x14, 0x67, 0xD6, 0x4A, 0x64, 0x2A, 0x66, 0x49,
    0x54, 0x9C, 0xE3, 0x85, 0x18, 0xE7, 0x31, 0x42, 0xE2, 0xD0,
    0x2C, 0x20, 0xA0, 0x74, 0x0F, 0x1F, 0x20, 0x89, 0xBA, 0xAB,
    0x80, 0xD8, 0x38, 0xD9, 0x46, 0x69, 0xBB, 0xEF, 0xCC, 0x8B,
    0xA1, 0x73, 0xA7, 0xF2, 0xE4, 0x38, 0x5D, 0xD6, 0x75, 0x9F,
    0x88, 0x0E, 0x56, 0xCD, 0xD8, 0x84, 0x59, 0x29, 0x73, 0xF5,
    0xA1, 0x79, 0xDA, 0x7A, 0x1F, 0xBF, 0x73, 0x83, 0xC0, 0x6D,
    0x9F, 0x8B, 0x34, 0x15, 0xC0, 0x6D, 0x69, 0x6A, 0x20, 0xE6,
    0x51, 0xCF, 0x45, 0x6E, 0xCC, 0x05, 0xC4, 0x3A, 0xC0, 0x9E,
    0xAA, 0xC1, 0x06, 0x2F, 0xAB, 0x99, 0x30, 0xE1, 0x6E, 0x9D,
    0x45, 0x7A, 0xFF, 0xA9, 0xCE, 0x70, 0xB8, 0x16, 0x1A, 0x0E,
    0x20, 0xFA, 0xC1, 0x02, 0x81, 0x81, 0x00, 0xFF, 0x30, 0x11,
    0xC2, 0x3C, 0x6B, 0xB4, 0xD6, 0x9E, 0x6B, 0xC1, 0x93, 0xD1,
    0x48, 0xCE, 0x80, 0x2D, 0xBE, 0xAF, 0xF7, 0xBA, 0xB2, 0xD7,
    0xC3, 0xC4, 0x53, 0x6E, 0x15, 0x02, 0xAA, 0x61, 0xB9, 0xEA,
    0x05, 0x9B, 0x79, 0x67, 0x0B, 0xCE, 0xD9, 0xFB, 0x98, 0x8C,
    0x1D, 0x6B, 0xF4, 0x5A, 0xA7, 0xA0, 0x5E, 0x54, 0x18, 0xE9,
    0x31, 0x44, 0x7C, 0xC7, 0x52, 0xD8, 0x6D, 0xA0, 0x3E, 0xD6,
    0x14, 0x2D, 0x7B, 0x15, 0x9D, 0x1E, 0x39, 0x87, 0x96, 0xDD,
    0xA8, 0x33, 0x55, 0x2A, 0x8E, 0x32, 0xC0, 0xC4, 0xE5, 0xB8,
    0xCB, 0xCD, 0x32, 0x8D, 0xAD, 0x7B, 0xE5, 0xC6, 0x7E, 0x4D,
    0x6F, 0xF3, 0xA4, 0xC5, 0xA6, 0x40, 0xBE, 0x90, 0x3A, 0x33,
    0x6A, 0x24, 0xB2, 0x80, 0x81, 0x12, 0xAC, 0xE3, 0x7B, 0x26,
    0x63, 0xCF, 0x88, 0xB9, 0xFF, 0x74, 0x23, 0x37, 0x52, 0xF0,
    0xC4, 0x27, 0x5D, 0x45, 0x1F, 0x02, 0x81, 0x81, 0x00, 0xEA,
    0x48, 0xA7, 0xDD, 0x73, 0x41, 0x56, 0x21, 0x15, 0xF7, 0x42,
    0x45, 0x4D, 0xA9, 0xE1, 0x66, 0x5B, 0xBD, 0x25, 0x7D, 0xF7,
    0xA8, 0x65, 0x13, 0xAE, 0x2D, 0x38, 0x11, 0xCD, 0x93, 0xFC,
    0x30, 0xA3, 0x2C, 0x44, 0xBB, 0xCF, 0xD0, 0x21, 0x8F, 0xFB,
    0xC1, 0xF9, 0xAD, 0x1D, 0xEE, 0x96, 0xCF, 0x97, 0x49, 0x60,
    0x53, 0x80, 0xA5, 0xA2, 0xF8, 0xEE, 0xB9, 0xD5, 0x77, 0x44,
    0xDD, 0xFD, 0x19, 0x2A, 0xF1, 0x81, 0xF4, 0xD9, 0x3C, 0xEC,
    0x73, 0xD0, 0x2A, 0xD8, 0x3C, 0x27, 0x87, 0x79, 0x12, 0x86,
    0xE7, 0x57, 0x0C, 0x59, 0xD1, 0x44, 0x55, 0xAE, 0xC3, 0x4D,
    0x42, 0xAD, 0xA9, 0xB3, 0x28, 0x61, 0xB4, 0x9C, 0xA6, 0x63,
    0xD3, 0x96, 0xB1, 0x75, 0x9F, 0x2A, 0x78, 0x99, 0xE3, 0x1E,
    0x71, 0x47, 0x39, 0xF4, 0x52, 0xE3, 0x66, 0xF1, 0xEB, 0x7F,
    0xEF, 0xC6, 0x81, 0x93, 0x4C, 0x99, 0xF1, 0x02, 0x81, 0x81,
    0x00, 0xC5, 0xB6, 0x20, 0x8C, 0x34, 0xF3, 0xDD, 0xF0, 0x4A,
    0x5D, 0x82, 0x65, 0x5C, 0x48, 0xE4, 0x75, 0x3A, 0xFB, 0xFA,
    0xAA, 0x1C, 0xE4, 0x63, 0x77, 0x31, 0xAC, 0xD2, 0x25, 0x45,
    0x23, 0x6D, 0x03, 0xF5, 0xE4, 0xD2, 0x48, 0x85, 0x26, 0x08,
    0xE5, 0xAA, 0xA0, 0xCE, 0x2E, 0x1D, 0x6D, 0xFC, 0xAE, 0xD2,
    0xF9, 0x42, 0x7E, 0xEA, 0x6D, 0x59, 0x7A, 0xB3, 0x93, 0xE4,
    0x4B, 0x4B, 0x54, 0x63, 0xD8, 0xCE, 0x44, 0x06, 0xC2, 0xEC,
    0x9F, 0xF6, 0x05, 0x55, 0x46, 0xF4, 0x3E, 0x8F, 0xF2, 0x0C,
    0x30, 0x7E, 0x5C, 0xDD, 0x88, 0x49, 0x3B, 0x59, 0xB9, 0x87,
    0xBC, 0xC6, 0xC5, 0x24, 0x8A, 0x10, 0x63, 0x21, 0x1F, 0x66,
    0x1A, 0x3E, 0xF4, 0x58, 0xD1, 0x6C, 0x0D, 0x40, 0xB2, 0xC0,
    0x1D, 0x63, 0x42, 0x0E, 0xC4, 0x56, 0x0E, 0xC0, 0xCC, 0xC2,
    0xD6, 0x66, 0x0E, 0xC4, 0xAB, 0xB5, 0x33, 0xF6, 0x51, 0x02,
    0x81, 0x80, 0x19, 0x7E, 0xE6, 0xA5, 0xB6, 0xD1, 0x39, 0x6A,
    0x48, 0x55, 0xAC, 0x24, 0x96, 0x9B, 0x12, 0x28, 0x6D, 0x7B,
    0x5C, 0x05, 0x25, 0x5A, 0x72, 0x05, 0x7E, 0x42, 0xF5, 0x83,
    0x1A, 0x78, 0x2C, 0x4D, 0xAE, 0xB4, 0x36, 0x96, 0xA9, 0xBA,
    0xE0, 0xAC, 0x26, 0x9D, 0xA9, 0x6A, 0x29, 0x83, 0xB9, 0x6D,
    0xC5, 0xEC, 0xFA, 0x4A, 0x9C, 0x09, 0x6A, 0x7E, 0xE4, 0x9B,
    0xDC, 0x9B, 0x2A, 0x27, 0x6E, 0x4F, 0xBA, 0xD8, 0xA5, 0x67,
    0xDB, 0xEC, 0x41, 0x5F, 0x29, 0x1C, 0x40, 0x83, 0xEB, 0x59,
    0x56, 0xD7, 0xA9, 0x4E, 0xAB, 0xAE, 0x70, 0x67, 0xD1, 0xA3,
    0xF1, 0x6C, 0xD7, 0x8F, 0x96, 0x0E, 0x8D, 0xAC, 0xAB, 0x55,
    0x58, 0x66, 0xD3, 0x1E, 0x47, 0x9B, 0xF0, 0x4C, 0xED, 0xF6,
    0x49, 0xE8, 0xE9, 0x7B, 0x32, 0x61, 0x20, 0x31, 0x95, 0x05,
    0xB2, 0xF6, 0x09, 0xEA, 0x32, 0x14, 0x0F, 0xCF, 0x9A, 0x41,
    0x02, 0x81, 0x80, 0x77, 0x3F, 0xB6, 0x14, 0x8D, 0xC5, 0x13,
    0x08, 0x7E, 0xC9, 0xC4, 0xEA, 0xD4, 0xBA, 0x0D, 0xA4, 0x9E,
    0xB3, 0x6E, 0xDE, 0x1A, 0x7A, 0xF8, 0x89, 0x88, 0xEF, 0x36,
    0x3C, 0x11, 0xBC, 0x83, 0xE8, 0x30, 0x6C, 0x81, 0x7C, 0x47,
    0xF3, 0x4D, 0xCA, 0xEA, 0x56, 0x01, 0x62, 0x55, 0x2E, 0x4B,
    0x89, 0xA9, 0xBD, 0x6F, 0x01, 0xF6, 0x74, 0x02, 0xAA, 0xE3,
    0x84, 0x66, 0x06, 0x95, 0x34, 0xA1, 0xE2, 0xCA, 0x65, 0xFE,
    0xA3, 0x2D, 0x43, 0x97, 0x95, 0x6C, 0x6F, 0xD5, 0xB4, 0x38,
    0xF6, 0xF9, 0x95, 0x30, 0xFA, 0xF8, 0x9C, 0x25, 0x2B, 0xB6,
    0x14, 0x51, 0xCC, 0x2E, 0xB3, 0x5B, 0xD6, 0xDC, 0x1A, 0xEC,
    0x2D, 0x09, 0x5B, 0x3F, 0x3A, 0xD0, 0xB8, 0x4E, 0x27, 0x1F,
    0xDC, 0x2A, 0xEE, 0xAC, 0xA9, 0x59, 0x5D, 0x07, 0x63, 0x11,
    0x83, 0x0B, 0xD4, 0x74, 0x80, 0xB6, 0x7D, 0x62, 0x45, 0xBF,
    0x56
};

/*
* 2048 bit RSA private key. Generated as follows:
* openssl genpkey -algorithm RSA -out rsa_key.der -outform der -pkeyopt rsa_keygen_bits:2048
* openssl pkcs8 -topk8 -in rsa_key.der -outform der -out rsa_key.pkcs8.der -nocrypt
* python ./bin2c.py rsa_key.pkcs8.der
*/
static const unsigned char rsa_key_der_2048_pkcs8[] =
{
    0x30, 0x82, 0x04, 0xbe, 0x02, 0x01, 0x00, 0x30, 0x0d, 0x06, 0x09, 0x2a,
    0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x04, 0x82,
    0x04, 0xa8, 0x30, 0x82, 0x04, 0xa4, 0x02, 0x01, 0x00, 0x02, 0x82, 0x01,
    0x01, 0x00, 0xb4, 0xe4, 0xc5, 0x13, 0x72, 0x59, 0x10, 0x1c, 0x83, 0xd0,
    0x44, 0x59, 0xf4, 0xf8, 0xf9, 0x54, 0x4f, 0xf5, 0x8b, 0xe8, 0x79, 0xfb,
    0xf7, 0x1d, 0x58, 0x24, 0xfa, 0x4a, 0xd7, 0xd9, 0x29, 0x15, 0x57, 0x1d,
    0x9d, 0x4e, 0x25, 0xad, 0x8d, 0xa9, 0xd7, 0x4e, 0x79, 0x97, 0x2c, 0xe6,
    0x2f, 0x14, 0x8b, 0x7f, 0xbb, 0x87, 0x64, 0x71, 0x38, 0x64, 0x52, 0xa0,
    0x7e, 0x9c, 0xb8, 0x68, 0x1c, 0xff, 0x52, 0xf5, 0x50, 0xd8, 0x97, 0x34,
    0xb3, 0x59, 0x2b, 0x3a, 0x94, 0xdb, 0xac, 0xe1, 0xd3, 0x57, 0x3c, 0x13,
    0x15, 0x35, 0xd4, 0x10, 0xeb, 0x7e, 0x8d, 0x98, 0x73, 0xa7, 0x8a, 0xf8,
    0x32, 0xc1, 0x38, 0x80, 0xc8, 0xa9, 0x30, 0x50, 0x68, 0x1b, 0xcc, 0xc5,
    0x93, 0x8e, 0x79, 0xf3, 0xfe, 0x83, 0x7c, 0x47, 0xb8, 0xf9, 0xb9, 0x07,
    0xac, 0x46, 0x86, 0x8b, 0x02, 0x55, 0x97, 0xb9, 0x1f, 0x63, 0x7b, 0xce,
    0x60, 0x9f, 0xfe, 0x6d, 0x8b, 0x34, 0x8b, 0xb4, 0x75, 0x60, 0x8e, 0x00,
    0x53, 0xf8, 0xcb, 0x4c, 0xa3, 0x33, 0x73, 0xfd, 0x66, 0x6d, 0xd2, 0x5e,
    0x53, 0x3d, 0x9e, 0x2b, 0x68, 0xa7, 0x5b, 0x84, 0x59, 0x94, 0x28, 0x28,
    0x4e, 0xab, 0x14, 0x37, 0xb2, 0xc7, 0xde, 0xab, 0x05, 0x4d, 0xb9, 0x13,
    0x59, 0x38, 0xf6, 0x88, 0x02, 0xf6, 0x5b, 0x53, 0x9a, 0x0f, 0x52, 0x08,
    0xf1, 0xf4, 0x8e, 0xe9, 0xc4, 0x2c, 0x64, 0xfb, 0xad, 0xf4, 0xe9, 0x32,
    0x63, 0xf8, 0x6e, 0x50, 0x97, 0x23, 0xe3, 0xce, 0xed, 0x71, 0xdd, 0x08,
    0x16, 0xa4, 0xcc, 0x98, 0xda, 0xf3, 0xda, 0xc2, 0xa0, 0x2d, 0x51, 0x10,
    0x0b, 0x8c, 0x3b, 0x05, 0x6a, 0x1d, 0x45, 0x5d, 0x7a, 0xdc, 0x64, 0xca,
    0xa0, 0x7c, 0xbf, 0x1a, 0x4f, 0x1c, 0x43, 0x77, 0x0f, 0xcd, 0x8e, 0x21,
    0xae, 0xd2, 0xfb, 0x15, 0x64, 0xc5, 0x02, 0x03, 0x01, 0x00, 0x01, 0x02,
    0x82, 0x01, 0x00, 0x19, 0x74, 0xaa, 0x11, 0x13, 0x01, 0xda, 0x85, 0x10,
    0xbd, 0x91, 0xa8, 0xd1, 0x12, 0xea, 0x4f, 0x45, 0x93, 0x49, 0xd5, 0x74,
    0xb9, 0x12, 0xec, 0xd3, 0xb7, 0x1c, 0x6b, 0xc4, 0xd5, 0x3f, 0xf5, 0x4b,
    0x55, 0x95, 0x09, 0xe6, 0xbe, 0x76, 0x15, 0x85, 0x01, 0x7b, 0x95, 0xdd,
    0x11, 0x25, 0x65, 0xf0, 0x3d, 0x90, 0xdf, 0xbc, 0x30, 0x3c, 0x9d, 0xcd,
    0x8c, 0xdd, 0x54, 0x63, 0x94, 0xef, 0x23, 0xb5, 0x02, 0x65, 0x96, 0x9d,
    0x2c, 0xa2, 0xe2, 0x74, 0xf5, 0x60, 0xf6, 0x4a, 0xed, 0x5a, 0x86, 0xc7,
    0xa2, 0xed, 0xd4, 0xad, 0xdb, 0x95, 0xb0, 0x30, 0xef, 0xd7, 0xb2, 0xa7,
    0x99, 0x46, 0xd7, 0x2f, 0x02, 0xdc, 0x7a, 0x06, 0x9d, 0x02, 0x11, 0x8b,
    0x6e, 0xf0, 0x55, 0x57, 0xef, 0x10, 0x8d, 0x63, 0x43, 0x5a, 0x91, 0xf5,
    0xca, 0x51, 0x21, 0x79, 0x94, 0x7d, 0x47, 0x1b, 0x3b, 0x47, 0x61, 0xc4,
    0xab, 0x48, 0x59, 0xf6, 0xb8, 0x66, 0x3b, 0x12, 0xeb, 0x7d, 0x55, 0xe7,
    0x9e, 0xe5, 0xc8, 0x66, 0x17, 0xd6, 0xcb, 0x07, 0xe8, 0x27, 0xb1, 0xeb,
    0xf7, 0xa6, 0xe2, 0x8b, 0x94, 0x49, 0x98, 0x6f, 0x2f, 0x59, 0x97, 0x7d,
    0x47, 0xb0, 0x9d, 0x44, 0x17, 0xda, 0x93, 0x0d, 0x4e, 0x9d, 0x9e, 0xd6,
    0xfc, 0x7a, 0xeb, 0xc6, 0x5a, 0x50, 0x87, 0x6a, 0x7d, 0xbd, 0x0c, 0x88,
    0xf6, 0x6a, 0x44, 0x47, 0xb7, 0xf2, 0xcf, 0x91, 0xe6, 0x7f, 0x70, 0x80,
    0x28, 0xdf, 0xc5, 0xcc, 0x35, 0x95, 0x54, 0xd8, 0x64, 0xc9, 0x8b, 0x3a,
    0x7c, 0xd0, 0xf3, 0x5a, 0x58, 0x39, 0x4c, 0x20, 0xf0, 0x23, 0x30, 0xcf,
    0xe2, 0xd5, 0x3d, 0xed, 0x4a, 0x24, 0x03, 0x5f, 0xd2, 0x67, 0xf5, 0xf8,
    0x27, 0x70, 0xb5, 0x20, 0xf7, 0xe6, 0xae, 0xe9, 0x30, 0x3a, 0xa9, 0xdc,
    0x8d, 0xa4, 0xeb, 0x95, 0x78, 0x4e, 0x4f, 0x02, 0x81, 0x81, 0x00, 0xfd,
    0x9d, 0x1f, 0x8a, 0xb9, 0xf6, 0x03, 0xa3, 0x9a, 0x37, 0xe2, 0x32, 0xff,
    0xd4, 0x8f, 0xf2, 0x57, 0xf0, 0x09, 0xf4, 0xf9, 0x2c, 0x71, 0x61, 0x6a,
    0x40, 0x84, 0xeb, 0x81, 0x66, 0x5a, 0x44, 0x96, 0x6a, 0xc7, 0x58, 0xb2,
    0x31, 0x88, 0x84, 0xf3, 0xd5, 0x93, 0x90, 0x1d, 0x8a, 0x22, 0xea, 0x88,
    0xfe, 0x5f, 0x7b, 0xf2, 0x9a, 0x52, 0xc7, 0xf2, 0x1d, 0x0c, 0xed, 0x7f,
    0x49, 0xde, 0x9b, 0xfb, 0x01, 0xbb, 0x6b, 0x6f, 0xba, 0xae, 0xf2, 0xd8,
    0x81, 0x98, 0x9f, 0x1b, 0x4b, 0xa4, 0x49, 0x52, 0xd1, 0x71, 0x6c, 0x38,
    0xa7, 0xb7, 0x1f, 0x93, 0xd7, 0x43, 0x98, 0x67, 0xc2, 0xfa, 0x09, 0x78,
    0xb9, 0x39, 0x5c, 0xe1, 0x2d, 0x3b, 0x59, 0x73, 0x75, 0xff, 0x8c, 0xc5,
    0x93, 0x97, 0x36, 0xd7, 0xf4, 0x60, 0xb0, 0xa2, 0xda, 0x4d, 0x90, 0x77,
    0x5d, 0x29, 0xc5, 0x2d, 0x45, 0x7d, 0x9f, 0x02, 0x81, 0x81, 0x00, 0xb6,
    0x98, 0x7c, 0x85, 0x3a, 0x68, 0x8a, 0x9e, 0xcd, 0xe9, 0xa8, 0x55, 0x27,
    0x55, 0x12, 0x96, 0x28, 0x84, 0xdd, 0x73, 0x17, 0x01, 0xa7, 0xf9, 0xc6,
    0xc5, 0x14, 0xb9, 0x55, 0x0d, 0xdc, 0x71, 0x52, 0x41, 0x9e, 0x5d, 0xf7,
    0xc1, 0x9e, 0xb8, 0x39, 0xdc, 0xab, 0x74, 0x6f, 0xe7, 0x3f, 0x16, 0x52,
    0x88, 0xec, 0x92, 0xe9, 0x95, 0x5d, 0x69, 0xf0, 0x19, 0x8a, 0xf9, 0x28,
    0x3a, 0xa9, 0x9f, 0x9c, 0x84, 0xda, 0x73, 0xda, 0x90, 0x00, 0x1a, 0xc4,
    0x6a, 0x1f, 0xb3, 0x89, 0xf8, 0x51, 0x4a, 0x05, 0xee, 0x89, 0xd4, 0xd0,
    0x86, 0x4e, 0x71, 0xc4, 0xd5, 0xf9, 0xc7, 0x2c, 0x18, 0xc7, 0xcc, 0x59,
    0x5e, 0x7e, 0x1c, 0xae, 0xc4, 0xd0, 0x1b, 0xea, 0x48, 0x32, 0x81, 0x35,
    0x71, 0xe3, 0x2f, 0xd8, 0x1a, 0x36, 0x91, 0xb7, 0x17, 0xb4, 0x34, 0x4f,
    0xb3, 0x16, 0x9c, 0x91, 0x42, 0xbb, 0x1b, 0x02, 0x81, 0x80, 0x36, 0xb0,
    0x0f, 0x01, 0x27, 0x20, 0x79, 0xa0, 0x69, 0xbc, 0xeb, 0x35, 0xfc, 0x1c,
    0xa5, 0xfd, 0xa8, 0x20, 0xc6, 0xc4, 0xe0, 0x86, 0x48, 0xdc, 0xac, 0xc0,
    0xc4, 0xe8, 0xd3, 0xba, 0x72, 0x74, 0x9f, 0xca, 0xde, 0xb9, 0xad, 0x93,
    0x28, 0xd1, 0x22, 0x93, 0x47, 0x82, 0xa8, 0x1c, 0x05, 0x73, 0x75, 0x9f,
    0x04, 0x90, 0x01, 0xbc, 0x6d, 0x65, 0x58, 0x3c, 0x13, 0x71, 0x93, 0x25,
    0x26, 0xaf, 0x93, 0xec, 0xc7, 0xb1, 0x5f, 0x22, 0x6e, 0x5f, 0x47, 0x78,
    0x8a, 0xa4, 0xa4, 0x8a, 0x27, 0x1e, 0xf8, 0x90, 0xd9, 0x58, 0x70, 0xcf,
    0x19, 0x99, 0xe1, 0x93, 0x65, 0xac, 0x13, 0x93, 0xe3, 0xbe, 0xef, 0x1d,
    0x61, 0xd5, 0x39, 0x69, 0x3b, 0x87, 0x0a, 0x72, 0xc3, 0x6c, 0x63, 0x9e,
    0x73, 0xd9, 0x0b, 0xb0, 0x52, 0xb9, 0x44, 0x24, 0xb6, 0xdd, 0x14, 0x20,
    0x2e, 0xc5, 0xaa, 0x01, 0x76, 0x19, 0x02, 0x81, 0x81, 0x00, 0xab, 0xd3,
    0x0c, 0x82, 0x36, 0x77, 0x7f, 0xd2, 0x76, 0x84, 0x65, 0x22, 0x54, 0x93,
    0xea, 0x9c, 0xa0, 0xde, 0x7e, 0xa1, 0x39, 0xca, 0x16, 0x2e, 0xa6, 0x8c,
    0x78, 0xb6, 0xfa, 0x41, 0xc3, 0xea, 0x63, 0x74, 0x5a, 0x39, 0xa4, 0xd6,
    0x6f, 0xac, 0x7e, 0xce, 0x98, 0x0d, 0x46, 0xec, 0x7d, 0xe2, 0x5c, 0xa2,
    0x7a, 0xb4, 0xb8, 0xd8, 0x14, 0x82, 0x87, 0x2d, 0x12, 0x28, 0xea, 0x61,
    0x61, 0x93, 0x50, 0x2f, 0x78, 0x7e, 0x42, 0xf2, 0xf5, 0x16, 0x3b, 0x34,
    0x7e, 0x46, 0x6e, 0x13, 0xdd, 0x32, 0xe2, 0x28, 0x19, 0x4d, 0xc9, 0x38,
    0x49, 0x83, 0x27, 0xae, 0x0f, 0x91, 0x0c, 0x7e, 0xf9, 0x2c, 0xe4, 0x00,
    0x56, 0x7e, 0x59, 0x3b, 0xdd, 0x76, 0x17, 0x5d, 0xff, 0x20, 0xb5, 0x91,
    0x49, 0x2f, 0x91, 0x95, 0x01, 0x3a, 0xd7, 0xe7, 0x97, 0x6d, 0x0e, 0x7e,
    0xc1, 0x4d, 0x6e, 0x28, 0x34, 0x77, 0x02, 0x81, 0x81, 0x00, 0xfc, 0x7d,
    0x42, 0xab, 0xee, 0xaf, 0xbf, 0x77, 0x67, 0x50, 0x20, 0x35, 0xbf, 0xc0,
    0x86, 0x89, 0x8f, 0xd4, 0x3c, 0x6b, 0x9a, 0xcd, 0x70, 0xbb, 0x44, 0x7a,
    0x45, 0x88, 0x35, 0xc1, 0x80, 0x87, 0x45, 0xe0, 0xd9, 0x85, 0xff, 0xa5,
    0xc3, 0x1e, 0xd4, 0x07, 0xe0, 0x86, 0x8d, 0x82, 0x0b, 0xe1, 0x30, 0xf8,
    0x01, 0x5c, 0x54, 0xa1, 0xc1, 0xa5, 0xbc, 0x0f, 0xfa, 0xe2, 0xd1, 0x34,
    0x17, 0xc7, 0x06, 0x2b, 0x88, 0xae, 0x9f, 0x96, 0xd3, 0x25, 0xcf, 0xac,
    0xa6, 0xab, 0x06, 0x40, 0xc6, 0x79, 0x75, 0xe1, 0xd6, 0xcd, 0x43, 0x42,
    0x80, 0xfe, 0xa0, 0x67, 0xb2, 0x30, 0x9f, 0x4b, 0xaa, 0x09, 0x64, 0xe9,
    0x38, 0xf5, 0x8b, 0xe2, 0x72, 0x24, 0x26, 0x83, 0x7f, 0x3f, 0xa1, 0xff,
    0xc1, 0xd2, 0xd7, 0xc1, 0x3a, 0x6b, 0x89, 0xde, 0x18, 0x0c, 0xe2, 0x1a,
    0x20, 0x74, 0x68, 0x3c, 0x7a, 0x72,
};

/* RSA-PSS 2048-bit private key */
/*
* 2048 bit RSA-PSS private key in PKCS#8 format. Generated as follows:
* openssl genpkey -algorithm RSA-PSS -out rsa_pss_key.der -outform der \
    -pkeyopt rsa_keygen_bits:2048 \
    -pkeyopt rsa_pss_keygen_md:sha512 \
    -pkeyopt rsa_pss_keygen_mgf1_md:sha512 \
    -pkeyopt rsa_pss_keygen_saltlen:64
* openssl pkcs8 -topk8 -in rsa_pss_key.der -outform der -out rsa_pss_key.pkcs8.der -nocrypt
* hexdump -v -e '12/1 "0x%02x, " "\n"' rsa_pss_key.pkcs8.der
*/
static const unsigned char rsa_pss_key_der_2048_pkcs8_512[] =
{
    0x30, 0x82, 0x04, 0xf3, 0x02, 0x01, 0x00, 0x30, 0x41, 0x06, 0x09, 0x2a,
    0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a, 0x30, 0x34, 0xa0, 0x0f,
    0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
    0x03, 0x05, 0x00, 0xa1, 0x1c, 0x30, 0x1a, 0x06, 0x09, 0x2a, 0x86, 0x48,
    0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86,
    0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0xa2, 0x03, 0x02,
    0x01, 0x40, 0x04, 0x82, 0x04, 0xa9, 0x30, 0x82, 0x04, 0xa5, 0x02, 0x01,
    0x00, 0x02, 0x82, 0x01, 0x01, 0x00, 0xb0, 0xb7, 0x07, 0x7b, 0xf9, 0xf4,
    0xca, 0x0a, 0xe9, 0x2e, 0x48, 0x80, 0xff, 0xbd, 0x00, 0x99, 0x76, 0x81,
    0x0d, 0xa9, 0xcb, 0xe8, 0xa9, 0x3e, 0xa2, 0x3b, 0x10, 0xca, 0x28, 0xa5,
    0xcb, 0x03, 0x7b, 0x1f, 0xa7, 0x5f, 0x30, 0xe3, 0x4c, 0xa4, 0x67, 0x92,
    0xef, 0x6b, 0xd0, 0x81, 0xa9, 0xa4, 0xbd, 0x78, 0x12, 0x6b, 0x1c, 0xf6,
    0xe3, 0xbd, 0x1a, 0x18, 0x96, 0xcb, 0xad, 0x74, 0x3c, 0x1b, 0x8c, 0x12,
    0x50, 0x03, 0x2f, 0x2c, 0x97, 0x5f, 0xc3, 0x61, 0x45, 0x69, 0x88, 0xc3,
    0x5b, 0x87, 0xc3, 0xae, 0x23, 0x1d, 0xe6, 0x8f, 0xb3, 0xa5, 0x27, 0x70,
    0x3b, 0x38, 0xf1, 0xa7, 0xd4, 0x3d, 0x1a, 0xd6, 0x88, 0x5d, 0xbe, 0x97,
    0xaf, 0x14, 0x3e, 0xc8, 0x47, 0x9d, 0x46, 0x05, 0xba, 0x32, 0x3a, 0x60,
    0x3e, 0xa3, 0x1b, 0x8b, 0x9e, 0x53, 0x65, 0x1f, 0x0b, 0x66, 0x60, 0x76,
    0xf0, 0x55, 0x97, 0xe0, 0xd2, 0x73, 0xed, 0x66, 0x30, 0xdc, 0xcf, 0x58,
    0xd9, 0xdd, 0xa2, 0x6f, 0x48, 0x5e, 0x94, 0xd9, 0xb9, 0xa7, 0x4f, 0xbd,
    0xcd, 0xfb, 0x60, 0x80, 0x4d, 0xc4, 0x0d, 0xaf, 0x54, 0x06, 0xf9, 0x7b,
    0xa1, 0x36, 0x35, 0xbf, 0xa9, 0x45, 0xe4, 0x3d, 0x63, 0x36, 0xe4, 0x63,
    0xb6, 0xb9, 0x4a, 0x92, 0xe4, 0x63, 0xce, 0x6b, 0x71, 0xf3, 0x17, 0x5e,
    0xb2, 0xf4, 0x58, 0x72, 0xce, 0x9a, 0x95, 0xee, 0x91, 0xb2, 0x3b, 0x43,
    0xe5, 0x99, 0x85, 0x13, 0x0f, 0x80, 0x19, 0x1e, 0x8a, 0x7d, 0xf4, 0x94,
    0x44, 0x24, 0x56, 0x4b, 0x24, 0x2b, 0xad, 0x1d, 0xf1, 0x35, 0xdf, 0xaf,
    0x0a, 0xe6, 0x28, 0x6e, 0x44, 0x2e, 0x39, 0x2c, 0x26, 0xf9, 0x10, 0x2c,
    0xe4, 0x2a, 0x2b, 0x46, 0x1d, 0xe3, 0xfc, 0x01, 0xde, 0x10, 0xfe, 0x09,
    0xc3, 0xf2, 0xc4, 0x7a, 0xe6, 0xba, 0xa1, 0x15, 0xa8, 0xf5, 0x02, 0x03,
    0x01, 0x00, 0x01, 0x02, 0x82, 0x01, 0x00, 0x00, 0xee, 0xaa, 0x43, 0xb1,
    0x6d, 0x24, 0xee, 0xbb, 0x4d, 0xb2, 0xf4, 0xb9, 0x44, 0xac, 0x3e, 0xe3,
    0x04, 0xe9, 0xc7, 0x4a, 0x4b, 0xdb, 0x2e, 0xb9, 0x28, 0xe2, 0x1d, 0x0a,
    0xeb, 0x5a, 0xff, 0x94, 0xf3, 0xf5, 0x0c, 0x57, 0xc3, 0xef, 0x38, 0xd3,
    0xd2, 0x0e, 0xe0, 0xcc, 0xfc, 0x0e, 0x22, 0xd0, 0x1c, 0x14, 0xce, 0xcb,
    0x5b, 0x93, 0x16, 0x81, 0x8f, 0x7d, 0x26, 0x2c, 0x6f, 0x57, 0x4c, 0xd6,
    0xe7, 0x96, 0xd3, 0xf9, 0x78, 0xfd, 0x00, 0x74, 0x95, 0xac, 0x09, 0xd3,
    0x3e, 0xa2, 0x9a, 0x3c, 0x02, 0x4c, 0x6d, 0xa1, 0x34, 0x83, 0x60, 0x5c,
    0xed, 0xa6, 0xe6, 0x55, 0x42, 0x0b, 0x28, 0xda, 0x5e, 0x24, 0xe0, 0x87,
    0xbb, 0xa1, 0xa1, 0x13, 0xf6, 0xb7, 0x08, 0x01, 0xa1, 0x50, 0x9a, 0xe8,
    0xbb, 0x6e, 0xc1, 0x2a, 0x09, 0x49, 0xc7, 0xcb, 0x5a, 0x07, 0x53, 0x9e,
    0x31, 0x2a, 0x71, 0xea, 0xe2, 0xce, 0x86, 0x04, 0x62, 0x08, 0x03, 0xf6,
    0xe9, 0x7d, 0xc6, 0x3f, 0xff, 0xeb, 0x68, 0x22, 0xbf, 0x6b, 0xc9, 0x3e,
    0xe8, 0xd6, 0x19, 0xee, 0xa7, 0x4f, 0xcc, 0xe9, 0xac, 0x0e, 0x35, 0xa2,
    0x5f, 0x0f, 0x25, 0x66, 0xe2, 0x81, 0x1d, 0xf5, 0x42, 0xee, 0xb2, 0x54,
    0x37, 0x0f, 0xb7, 0xa4, 0xb3, 0xe3, 0x58, 0x68, 0xb1, 0xc7, 0xbb, 0xbf,
    0x0d, 0x16, 0x62, 0x49, 0xc1, 0xd8, 0x75, 0x62, 0x9c, 0x6d, 0x81, 0x3b,
    0xe0, 0x28, 0xc0, 0x82, 0xec, 0xa0, 0x59, 0x3a, 0x6c, 0x82, 0xc0, 0x89,
    0xb6, 0xe3, 0xbd, 0x1d, 0x07, 0xd2, 0x88, 0xaf, 0xef, 0xd3, 0x7b, 0x92,
    0x63, 0x82, 0x02, 0xa3, 0x72, 0xa3, 0x75, 0x83, 0x6a, 0x05, 0x32, 0x35,
    0x56, 0xc6, 0xa8, 0xe1, 0xfc, 0xcc, 0xb6, 0x5c, 0x0a, 0x11, 0xa2, 0x34,
    0x3c, 0x8b, 0x7d, 0x0b, 0x81, 0x5f, 0xbf, 0x91, 0x0d, 0xb4, 0x71, 0x02,
    0x81, 0x81, 0x00, 0xf7, 0x8a, 0xc4, 0x4b, 0xbb, 0x2d, 0xe1, 0x24, 0xba,
    0x59, 0xd1, 0x15, 0x4a, 0x9c, 0x9f, 0x0f, 0xab, 0x0b, 0x18, 0x33, 0x0d,
    0xb1, 0xeb, 0xdd, 0x9c, 0xdf, 0x2f, 0x96, 0x81, 0x17, 0x8f, 0xcb, 0x51,
    0x67, 0xec, 0x39, 0xad, 0x87, 0x5b, 0x1e, 0x5f, 0x4d, 0x6e, 0x64, 0x00,
    0xe4, 0x7b, 0x05, 0x3e, 0x7d, 0x9d, 0x30, 0x35, 0x58, 0xb8, 0x49, 0x31,
    0x8d, 0xfc, 0x47, 0x28, 0x59, 0xde, 0x70, 0x5e, 0x0f, 0xd2, 0x6e, 0x8c,
    0x8a, 0x32, 0x24, 0xab, 0xb5, 0x06, 0x20, 0xe7, 0x49, 0xf1, 0x39, 0x83,
    0xcd, 0xfc, 0x91, 0x97, 0x66, 0x47, 0x5b, 0x61, 0x11, 0xbf, 0xb3, 0x17,
    0x5e, 0xc3, 0xa8, 0x00, 0x90, 0x66, 0x02, 0x7a, 0x98, 0x4e, 0x5a, 0xe1,
    0x46, 0xb7, 0x86, 0x7d, 0x57, 0xa2, 0xa1, 0xb3, 0x27, 0x0c, 0xc2, 0x46,
    0x9e, 0x8c, 0x26, 0xfa, 0x42, 0xf4, 0xf2, 0xe9, 0x27, 0x29, 0x91, 0x02,
    0x81, 0x81, 0x00, 0xb6, 0xc0, 0xbe, 0x23, 0x15, 0x1f, 0x65, 0xbf, 0xe8,
    0xf9, 0x57, 0xd4, 0x2c, 0x03, 0x3a, 0x63, 0xb7, 0x3b, 0x43, 0x1c, 0xbe,
    0x60, 0x48, 0x77, 0x2a, 0x8d, 0x58, 0x81, 0x3c, 0xa6, 0xa9, 0x9f, 0x5e,
    0x43, 0x14, 0xb6, 0xe8, 0xea, 0x01, 0x2d, 0xb7, 0xbc, 0xb6, 0x9e, 0xc1,
    0x26, 0x10, 0x0d, 0x53, 0xb2, 0x06, 0xc0, 0x10, 0x23, 0xfe, 0x51, 0x64,
    0x5d, 0x70, 0xfb, 0xf0, 0x23, 0x24, 0xef, 0x1e, 0x47, 0x6e, 0x40, 0xfe,
    0x95, 0xb2, 0x38, 0x30, 0x73, 0x1f, 0x23, 0x04, 0xdb, 0xaf, 0xff, 0xca,
    0x9a, 0xa1, 0x29, 0x68, 0x20, 0x9a, 0x89, 0xfa, 0x97, 0x73, 0xab, 0x3b,
    0x05, 0x03, 0xf0, 0xff, 0x7e, 0x6c, 0x38, 0x0e, 0x25, 0xcf, 0xef, 0x0c,
    0x4b, 0xcc, 0x44, 0x6d, 0x31, 0xe5, 0x93, 0x8b, 0x5c, 0x43, 0x50, 0xa9,
    0xe8, 0x2e, 0xa8, 0xcf, 0x46, 0xc0, 0x07, 0xe9, 0x56, 0xb7, 0x25, 0x02,
    0x81, 0x81, 0x00, 0xa9, 0xae, 0x22, 0x2d, 0xf3, 0x29, 0x58, 0xc9, 0xef,
    0x3e, 0xff, 0xd6, 0x03, 0x65, 0xe6, 0x96, 0x3b, 0xdd, 0x88, 0x01, 0xfe,
    0xe2, 0x35, 0xd6, 0x9b, 0xe0, 0x54, 0xe3, 0x6a, 0xab, 0xb6, 0xf2, 0x5c,
    0x63, 0xcb, 0x06, 0x22, 0x4f, 0xc5, 0x02, 0xc5, 0xba, 0xf2, 0xef, 0x73,
    0xb9, 0x2a, 0x26, 0x87, 0x16, 0x5d, 0xb8, 0x1c, 0xe9, 0x2a, 0xb1, 0x69,
    0x59, 0x75, 0x53, 0x65, 0x72, 0x6c, 0xca, 0x43, 0x7f, 0xbe, 0xf3, 0xee,
    0x3c, 0x10, 0x71, 0x18, 0x8e, 0x26, 0x9c, 0x49, 0x4e, 0x63, 0x1e, 0xd4,
    0x9d, 0x4f, 0x02, 0x91, 0x70, 0x17, 0x7b, 0xa8, 0xc7, 0x1c, 0xcb, 0x6b,
    0x3a, 0x97, 0x0d, 0x43, 0x0d, 0xb8, 0x0e, 0xfc, 0xf0, 0x07, 0xcd, 0xbd,
    0xdb, 0xd6, 0x93, 0x46, 0xb9, 0xda, 0x8d, 0xd2, 0x9a, 0xf2, 0xe0, 0xfc,
    0xbd, 0x53, 0x3e, 0xa8, 0x8f, 0x5b, 0x0e, 0x63, 0x09, 0x68, 0x31, 0x02,
    0x81, 0x81, 0x00, 0xb5, 0x7a, 0x81, 0x55, 0xe5, 0x4b, 0xe0, 0x86, 0xca,
    0x9b, 0x91, 0x14, 0x29, 0x00, 0xab, 0xa3, 0x09, 0xf9, 0xd7, 0x93, 0x5b,
    0x99, 0xd1, 0x5c, 0x44, 0xed, 0x47, 0xce, 0x4e, 0xa4, 0x52, 0x1c, 0xe8,
    0x46, 0x44, 0xf3, 0xbe, 0x27, 0x62, 0x34, 0x3c, 0x19, 0x32, 0x60, 0x43,
    0xfd, 0xc0, 0x42, 0xfb, 0xb1, 0xf5, 0xf2, 0x14, 0x15, 0x2a, 0x1f, 0x39,
    0x43, 0x71, 0x47, 0x3e, 0x18, 0x28, 0x3d, 0x2c, 0x1c, 0x52, 0xe8, 0x47,
    0xe7, 0xef, 0xaa, 0xcc, 0xb2, 0x05, 0x61, 0x89, 0x19, 0x7f, 0x94, 0xcb,
    0x64, 0xf2, 0x55, 0x64, 0x09, 0xbc, 0x6c, 0xf8, 0x64, 0x1d, 0x81, 0x14,
    0x82, 0xce, 0x7f, 0x2b, 0xb8, 0x27, 0x4f, 0x22, 0xfd, 0x79, 0x97, 0x30,
    0xe6, 0xb4, 0x59, 0xde, 0xf5, 0x85, 0xbd, 0x16, 0xce, 0xf0, 0x29, 0xd2,
    0x0f, 0xb7, 0x05, 0xfb, 0x8f, 0x8e, 0x72, 0x4c, 0xcc, 0xc7, 0xe1, 0x02,
    0x81, 0x81, 0x00, 0xd8, 0xb8, 0x81, 0xb9, 0x78, 0x23, 0x5c, 0xcc, 0x7b,
    0xf0, 0xab, 0xa6, 0xb2, 0xa4, 0x68, 0x56, 0x6a, 0xdf, 0xf9, 0x27, 0xfb,
    0xb9, 0x9d, 0xe0, 0x69, 0xd8, 0x3a, 0xb2, 0x2c, 0xa6, 0xda, 0x69, 0x86,
    0x4d, 0x18, 0x85, 0x0e, 0xf8, 0x56, 0x17, 0x18, 0x94, 0xe1, 0x8e, 0x5d,
    0x25, 0x66, 0x50, 0x37, 0x46, 0xcc, 0x9f, 0x0f, 0x8f, 0x2a, 0x84, 0x6d,
    0x16, 0x4b, 0xa6, 0x1c, 0xd7, 0x1d, 0x15, 0x5e, 0xee, 0x50, 0xa2, 0xe1,
    0x76, 0x99, 0xcb, 0x58, 0x57, 0x85, 0x29, 0x5b, 0x30, 0x83, 0x41, 0xec,
    0xe0, 0x7f, 0xfd, 0x5e, 0xb0, 0x1a, 0x27, 0x19, 0x84, 0x2a, 0x07, 0xd1,
    0xc7, 0xf0, 0xee, 0x03, 0x27, 0x1b, 0x99, 0xe9, 0xc0, 0xc1, 0xe2, 0xcc,
    0x81, 0x88, 0xf0, 0xf1, 0xd7, 0x40, 0x03, 0x83, 0x90, 0xa0, 0x01, 0xa9,
    0x7c, 0xf4, 0x75, 0x37, 0x70, 0x1f, 0x51, 0xe8, 0x55, 0x61, 0x32,
};

/*
* 2048 bit RSA-PSS private key in PKCS#8 format, no PSS parameters.
* openssl genpkey -algorithm RSA-PSS -outform der -pkeyopt rsa_keygen_bits:2048
*/
static const unsigned char rsa_pss_key_der_2048_pkcs8_noparams[] =
{
    0x30, 0x82, 0x04, 0xbb, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x2a,
    0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a, 0x04, 0x82, 0x04, 0xa7,
    0x30, 0x82, 0x04, 0xa3, 0x02, 0x01, 0x00, 0x02, 0x82, 0x01, 0x01, 0x00,
    0xd4, 0x7c, 0x92, 0x8a, 0xe4, 0x2d, 0xc3, 0x1f, 0x13, 0x20, 0x81, 0x3d,
    0x18, 0x03, 0x10, 0x3c, 0x6a, 0xc7, 0x4c, 0x77, 0xed, 0x65, 0xd7, 0x2f,
    0x94, 0xc8, 0x09, 0x71, 0xf5, 0x5e, 0xb1, 0xd8, 0x6f, 0x78, 0xea, 0x73,
    0xa5, 0x69, 0x3b, 0x90, 0x8f, 0x37, 0xe9, 0x82, 0x20, 0x07, 0x18, 0x21,
    0xe9, 0x61, 0xf4, 0x94, 0xef, 0x30, 0x81, 0x06, 0x0b, 0xcc, 0x3b, 0x5f,
    0x7c, 0xad, 0xf6, 0xf1, 0x77, 0x39, 0xd2, 0x49, 0x5e, 0x16, 0x0c, 0x04,
    0x72, 0xb8, 0xf2, 0x7d, 0x6d, 0xc0, 0x09, 0x70, 0x5a, 0x5e, 0x91, 0x3d,
    0xf5, 0xa4, 0x8b, 0x9f, 0x8d, 0x89, 0x66, 0x6c, 0x19, 0xb2, 0x51, 0x9c,
    0x9f, 0x32, 0xe7, 0x97, 0xc9, 0xca, 0xed, 0x65, 0x4e, 0x0f, 0x8c, 0x41,
    0x2d, 0xc9, 0xc8, 0xb5, 0x89, 0x4a, 0x9e, 0xf2, 0xf5, 0xaa, 0xd7, 0x9e,
    0xb0, 0x1c, 0x31, 0x45, 0x66, 0xf3, 0x96, 0x5a, 0x06, 0xa7, 0x90, 0x12,
    0x86, 0xe6, 0x86, 0x29, 0x89, 0xe1, 0x1d, 0xe8, 0x60, 0xc4, 0xa9, 0xc3,
    0xea, 0x30, 0x1e, 0x75, 0x5d, 0x76, 0xaa, 0x88, 0xa5, 0xc9, 0xce, 0xc5,
    0x7f, 0x7b, 0x4d, 0xc2, 0x64, 0x72, 0x33, 0xb3, 0x97, 0xce, 0xc8, 0x0d,
    0x2f, 0xf0, 0x7d, 0x10, 0xb9, 0xe8, 0x3d, 0xf8, 0x03, 0x30, 0x69, 0x60,
    0xfa, 0x90, 0x26, 0x56, 0x90, 0xa9, 0x62, 0x36, 0xf3, 0x23, 0x6d, 0x6b,
    0x95, 0x34, 0x34, 0x85, 0xcc, 0x56, 0x69, 0x09, 0xac, 0x54, 0xc7, 0x40,
    0x81, 0x8d, 0x59, 0xcd, 0x61, 0x46, 0x0b, 0x59, 0xe2, 0xac, 0x71, 0xe4,
    0xa3, 0x51, 0xc7, 0xa3, 0xbc, 0x45, 0x17, 0x63, 0x32, 0x84, 0x2d, 0x82,
    0x2f, 0x3a, 0x51, 0xfd, 0x06, 0xd2, 0xd3, 0xe6, 0x3c, 0x0d, 0x40, 0x79,
    0x5b, 0x6f, 0x81, 0x14, 0x50, 0x70, 0xf9, 0x31, 0x2c, 0xbd, 0x96, 0xc5,
    0xdb, 0x49, 0x7e, 0x19, 0x02, 0x03, 0x01, 0x00, 0x01, 0x02, 0x82, 0x01,
    0x00, 0x22, 0xa6, 0xc4, 0x01, 0x19, 0x6f, 0xeb, 0x0b, 0x84, 0xc3, 0x7e,
    0xbf, 0xf7, 0x4b, 0xfc, 0x98, 0x55, 0xb3, 0x75, 0xa1, 0x73, 0x19, 0xf2,
    0x0b, 0x24, 0xe0, 0xb0, 0x45, 0xa0, 0xc5, 0x96, 0x0c, 0x1d, 0x35, 0xa3,
    0x4a, 0x43, 0xb5, 0xd3, 0x0c, 0x62, 0x86, 0xb4, 0x32, 0x4f, 0xc5, 0xc8,
    0x66, 0x33, 0x58, 0x91, 0x99, 0xbe, 0x1d, 0xf3, 0x54, 0x88, 0x95, 0x00,
    0x33, 0xb4, 0xb1, 0xeb, 0xfc, 0xf9, 0xbb, 0xf8, 0xb2, 0x95, 0x40, 0xd4,
    0x29, 0xdf, 0x89, 0x90, 0xa5, 0xea, 0xc1, 0x6f, 0xe8, 0x9e, 0x1c, 0x20,
    0xe4, 0x71, 0x4c, 0x29, 0xa6, 0xd5, 0xde, 0x8b, 0xd0, 0xe2, 0x29, 0xe5,
    0xcc, 0x3c, 0x5c, 0x01, 0x4f, 0x8c, 0x0d, 0x67, 0x44, 0x67, 0x83, 0xfa,
    0x93, 0xe0, 0x83, 0x31, 0x13, 0x85, 0xb5, 0xa1, 0x11, 0x2f, 0x05, 0xf2,
    0xce, 0xc2, 0x9a, 0x7e, 0x60, 0x7a, 0x87, 0x0b, 0xc4, 0x0b, 0x52, 0x1c,
    0x04, 0xa2, 0x70, 0x1e, 0xa9, 0x8d, 0x10, 0xb2, 0x29, 0x95, 0x78, 0xd6,
    0xef, 0x0a, 0xa3, 0x97, 0xdf, 0xc7, 0xbf, 0xa4, 0x58, 0x1b, 0xe6, 0xe8,
    0xf3, 0xa5, 0x3d, 0x19, 0x44, 0xc8, 0xe8, 0xed, 0xdf, 0x16, 0x1b, 0xb0,
    0x38, 0x9c, 0x67, 0xa7, 0xb3, 0x12, 0xec, 0xab, 0xd9, 0xa3, 0x76, 0xe6,
    0x8b, 0x9c, 0xbb, 0x87, 0xde, 0x8b, 0xc8, 0xae, 0xe5, 0x65, 0xa2, 0x28,
    0x96, 0xa7, 0xee, 0xed, 0x37, 0x2c, 0x3f, 0x42, 0x82, 0xc0, 0x36, 0x8b,
    0xc9, 0xcc, 0xae, 0xd3, 0xae, 0x76, 0x67, 0xd2, 0xb2, 0x3e, 0x4c, 0x87,
    0x40, 0x5b, 0x50, 0x61, 0x64, 0x1b, 0xd8, 0xfd, 0x69, 0x68, 0xd8, 0x0d,
    0x47, 0xec, 0x4b, 0xa3, 0xc6, 0x6d, 0xfc, 0xaf, 0x0c, 0x8e, 0xdd, 0x83,
    0xd0, 0x18, 0xba, 0x41, 0xb9, 0xd7, 0x6e, 0x31, 0xa6, 0x04, 0xf1, 0x0a,
    0x98, 0x56, 0x58, 0x7d, 0x99, 0x02, 0x81, 0x81, 0x00, 0xfd, 0x0c, 0xd9,
    0xb9, 0x85, 0x66, 0x53, 0x9b, 0xaf, 0xae, 0x54, 0x54, 0xff, 0x83, 0x7f,
    0x5e, 0xe4, 0x23, 0x31, 0xe8, 0x37, 0x39, 0x19, 0x0f, 0x01, 0x45, 0xe8,
    0x8d, 0x5f, 0x7f, 0xf5, 0xb0, 0x48, 0xd9, 0x12, 0xed, 0xce, 0x3b, 0xca,
    0x43, 0x30, 0xd4, 0x70, 0xd3, 0x6d, 0x4d, 0x1c, 0x93, 0x5b, 0xcc, 0x42,
    0xec, 0x16, 0x08, 0x77, 0x22, 0x7b, 0xed, 0x6a, 0xdf, 0xa1, 0x5f, 0x2c,
    0x07, 0xd5, 0x43, 0x55, 0x49, 0x4a, 0x19, 0xe6, 0xfd, 0x0b, 0xd2, 0x48,
    0xfe, 0xbf, 0xa4, 0x0a, 0x24, 0xe3, 0x69, 0x59, 0x59, 0xcf, 0xa1, 0x46,
    0xdc, 0xa7, 0x70, 0xfd, 0x37, 0x7d, 0x58, 0x35, 0x6a, 0x5d, 0xcf, 0x08,
    0xb8, 0xf6, 0xc6, 0xe6, 0xf0, 0xd2, 0x6f, 0x81, 0x24, 0x68, 0x5c, 0x8a,
    0x33, 0x1a, 0xa6, 0xaf, 0xfc, 0xb6, 0x8b, 0xbd, 0x2b, 0x6c, 0x41, 0x1e,
    0x1e, 0x6d, 0x2b, 0x90, 0xdd, 0x02, 0x81, 0x81, 0x00, 0xd6, 0xf6, 0xac,
    0x2c, 0x77, 0x45, 0xcc, 0x10, 0xf1, 0x5e, 0x01, 0x6a, 0x7a, 0x00, 0x03,
    0xde, 0x64, 0x91, 0x0f, 0xc7, 0x10, 0xb8, 0x6c, 0x0d, 0xe2, 0x19, 0x37,
    0x15, 0x7e, 0xf9, 0x73, 0x98, 0x84, 0x5a, 0x38, 0x5a, 0xab, 0x4a, 0x6d,
    0xde, 0xf6, 0xec, 0x54, 0x9b, 0xcd, 0xbe, 0x6e, 0x4f, 0xbf, 0x45, 0x89,
    0xab, 0xa7, 0xb2, 0x88, 0xc4, 0xc7, 0x59, 0x0f, 0x1c, 0xdc, 0x61, 0xef,
    0x23, 0x84, 0xc9, 0x55, 0x6b, 0x4d, 0x5f, 0x8b, 0x9e, 0x4e, 0x1a, 0x83,
    0x22, 0x92, 0x31, 0x8b, 0x9b, 0x2b, 0xec, 0x5b, 0xb8, 0x1e, 0x79, 0x8b,
    0x16, 0x1a, 0x4e, 0x12, 0x85, 0xb3, 0xcd, 0x7c, 0x5d, 0x67, 0x81, 0x7c,
    0x4f, 0xc9, 0xb0, 0x8e, 0x9a, 0xc4, 0x95, 0x68, 0x98, 0xbf, 0xcb, 0x9e,
    0x82, 0x9a, 0x2b, 0x5c, 0x85, 0x81, 0xb9, 0xce, 0x2e, 0x0d, 0x10, 0x2d,
    0x8d, 0x36, 0xfb, 0x10, 0x6d, 0x02, 0x81, 0x81, 0x00, 0x93, 0x7a, 0x50,
    0xce, 0x09, 0xcc, 0x18, 0x40, 0x2d, 0x04, 0x49, 0xcb, 0xfb, 0xda, 0x74,
    0x7a, 0x26, 0x35, 0xc8, 0xd9, 0x50, 0x8d, 0xeb, 0x67, 0xce, 0x53, 0x22,
    0xf4, 0x79, 0xcb, 0x06, 0xb2, 0x85, 0xd2, 0x55, 0x70, 0xd8, 0xf8, 0x09,
    0xaa, 0x5d, 0x24, 0x02, 0xd9, 0x85, 0xe3, 0x22, 0x1b, 0x53, 0xad, 0xd8,
    0xf6, 0xe4, 0xe4, 0x6c, 0x22, 0x61, 0xdd, 0x7d, 0xa2, 0xf5, 0xd6, 0x94,
    0xbf, 0xbf, 0xef, 0xed, 0x1d, 0xb8, 0x9d, 0x1d, 0xfd, 0x2e, 0x4d, 0x91,
    0x13, 0x3f, 0x37, 0x68, 0x5e, 0x15, 0x57, 0x89, 0xa6, 0x89, 0x16, 0xb2,
    0x48, 0xd9, 0x21, 0x45, 0xc2, 0x78, 0x3f, 0xd7, 0x69, 0xb5, 0x60, 0x7a,
    0xf1, 0xe9, 0x89, 0x04, 0x81, 0x27, 0xf3, 0xaa, 0x6d, 0x40, 0x91, 0x66,
    0x4d, 0xe0, 0x63, 0x73, 0x3f, 0xb2, 0x58, 0x00, 0x98, 0xf5, 0x0f, 0x82,
    0x71, 0x33, 0x28, 0xe7, 0xd5, 0x02, 0x81, 0x80, 0x45, 0x3c, 0xfc, 0xa5,
    0xf1, 0xe0, 0xec, 0x62, 0xc4, 0xab, 0xa7, 0xbf, 0x18, 0xfe, 0xaa, 0x40,
    0x56, 0x9a, 0x16, 0xbf, 0xe2, 0x95, 0xd4, 0x50, 0x00, 0x74, 0x68, 0xb6,
    0xa6, 0xc8, 0x48, 0x40, 0x66, 0xd8, 0xfc, 0x6f, 0xcf, 0xde, 0x50, 0x57,
    0x51, 0xa7, 0x3b, 0x75, 0x57, 0xa6, 0xaf, 0xb7, 0x45, 0xff, 0x6a, 0xe1,
    0x7c, 0x49, 0x58, 0x1e, 0x31, 0xab, 0x70, 0xdf, 0xb5, 0xe8, 0x61, 0x73,
    0x4a, 0x50, 0xe3, 0x0f, 0x85, 0xc3, 0x71, 0xa0, 0x12, 0xbe, 0x1d, 0x60,
    0xe4, 0x3f, 0xcb, 0x1c, 0xb6, 0xe0, 0x11, 0x86, 0xd3, 0x62, 0x08, 0xb7,
    0x9c, 0xcf, 0x6a, 0xcd, 0xdf, 0xe5, 0x1e, 0xda, 0xa2, 0xfd, 0x25, 0x02,
    0x3a, 0x0f, 0x81, 0x4f, 0x3e, 0x64, 0x75, 0x65, 0x45, 0xd9, 0x9a, 0xfb,
    0xac, 0x16, 0xad, 0x5d, 0x5f, 0x34, 0x6e, 0xc1, 0x8c, 0x79, 0x9a, 0x82,
    0x72, 0xa4, 0x19, 0x5d, 0x02, 0x81, 0x80, 0x6b, 0xbb, 0x48, 0x0e, 0x94,
    0xbd, 0x4e, 0xed, 0xcb, 0x2a, 0x6f, 0x91, 0xb2, 0x92, 0x05, 0x0c, 0xcc,
    0xf2, 0xbb, 0x58, 0x5c, 0x22, 0xd2, 0x87, 0x85, 0xc1, 0xa6, 0xa1, 0x39,
    0xca, 0x89, 0x3f, 0xe0, 0x0f, 0x04, 0x5d, 0x0a, 0xc1, 0x1f, 0xb6, 0x0a,
    0xf9, 0xc7, 0xa1, 0xc0, 0xb2, 0x15, 0x1c, 0xdc, 0xee, 0x73, 0x9d, 0x61,
    0x2d, 0x88, 0x38, 0x04, 0x93, 0x3a, 0x58, 0x98, 0x38, 0x0c, 0x81, 0x35,
    0x40, 0xd5, 0xc1, 0x2e, 0xd4, 0xf8, 0xd4, 0x10, 0xe6, 0x39, 0x79, 0xad,
    0x96, 0x6b, 0xf8, 0x76, 0xb0, 0x11, 0x72, 0x9b, 0xde, 0xeb, 0x5f, 0x97,
    0x98, 0x29, 0x9a, 0x60, 0x45, 0xa2, 0x6b, 0x56, 0x42, 0x63, 0x59, 0x4a,
    0xe6, 0xd8, 0x92, 0x8b, 0x75, 0xcf, 0x69, 0x71, 0x82, 0xad, 0xdb, 0x88,
    0xa6, 0x39, 0xee, 0x45, 0xc1, 0x7c, 0x0d, 0x43, 0xec, 0xe2, 0x59, 0xc7,
    0xed, 0x7e, 0x4d,
};


static int test_rsa_sign_verify_pad(int padMode, const EVP_MD *md,
    const EVP_MD *mgf1Md, int saltlen)
{
    int err;
    int res;
    EVP_PKEY *pkey = NULL;
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    const RSA *rsaKey = NULL;
#else
    RSA *rsaKey = NULL;
#endif
    unsigned char *rsaSig = NULL;
    size_t rsaSigLen = 0;
    size_t bufLen = 20;
    unsigned char *buf = NULL;
    const unsigned char *p = rsa_key_der_2048;
    const char *md_name = NULL;
    int signRefused = 0;

    PRINT_MSG("Load RSA key");
    pkey = d2i_PrivateKey(EVP_PKEY_RSA, NULL, &p, sizeof(rsa_key_der_2048));
    err = pkey == NULL;

    if (err == 0) {
        rsaKey = EVP_PKEY_get0_RSA(pkey);
        err = rsaKey == NULL;
    }
    if (err == 0) {
        rsaSigLen = RSA_size(rsaKey);
        rsaSig = (unsigned char*)OPENSSL_malloc(rsaSigLen);
        err = rsaSig == NULL;
    }
    if (err == 0) {
        if (padMode == RSA_NO_PADDING) {
            bufLen = rsaSigLen;
        }
        else if (padMode == RSA_X931_PADDING) {
            bufLen = EVP_MD_size(md);
        }
        buf = (unsigned char *)OPENSSL_malloc(bufLen);
        err = buf == NULL;
    }
    if (err == 0) {
        err = RAND_bytes(buf, (int)bufLen) == 0;
    }
    if (err == 0 && padMode == RSA_NO_PADDING) {
        /* Set the MSB to 0 so there's no chance the number is too large for the
         * RSA modulus. */
        buf[0] = 0;
    }

    /* Don't run these first tests in the case of PSS, which is strictly for
     * signatures and not arbitrary data. */
    if ((err == 0) && (padMode != RSA_PKCS1_PSS_PADDING)) {
        PRINT_MSG("Test signing/verifying arbitrary data");
        PRINT_MSG("Sign with OpenSSL");
        err = test_pkey_sign(pkey, osslLibCtx, buf, bufLen, rsaSig, &rsaSigLen,
            padMode, md, mgf1Md);
    }
    if ((err == 0) && (padMode != RSA_PKCS1_PSS_PADDING)) {
        PRINT_MSG("Verify with wolfprovider");
        err = test_pkey_verify(pkey, wpLibCtx, buf, bufLen, rsaSig, rsaSigLen,
            padMode, md, mgf1Md);
    }
    if ((err == 0) && (padMode != RSA_PKCS1_PSS_PADDING)) {
        PRINT_MSG("Verify bad signature with wolfprovider");
        rsaSig[1] ^= 0x80;
        res = test_pkey_verify(pkey, wpLibCtx, buf, bufLen, rsaSig, rsaSigLen,
            padMode, md, mgf1Md);
        if (res != 1)
            err = 1;
    }
    if ((err == 0) && (padMode != RSA_PKCS1_PSS_PADDING)) {
        PRINT_MSG("Sign with wolfprovider");
        rsaSigLen = RSA_size(rsaKey);
        err = test_pkey_sign(pkey, wpLibCtx, buf, bufLen, rsaSig, &rsaSigLen,
            padMode, md, mgf1Md);
    }
    if ((err == 0) && (padMode != RSA_PKCS1_PSS_PADDING)) {
        PRINT_MSG("Verify with OpenSSL");
        err = test_pkey_verify(pkey, osslLibCtx, buf, bufLen, rsaSig, rsaSigLen,
            padMode, md, mgf1Md);
    }

#if defined(WP_HAVE_SHA256) || defined(WP_HAVE_SHA384) || \
    defined(WP_HAVE_SHA512)
    md_name = EVP_MD_name(md);
#ifdef WC_FIPS_186_5_PLUS
    /* FIPS 186-5 modules sign only when MGF1 uses the message digest. */
    signRefused = (padMode == RSA_PKCS1_PSS_PADDING) && (md != NULL) &&
                  (mgf1Md != NULL) && (EVP_MD_type(md) != EVP_MD_type(mgf1Md));
#endif

    /* OpenSSL doesn't allow RSA signatures with no padding. */
    if ((err == 0) && (padMode != RSA_NO_PADDING)) {
        PRINT_MSG("Test creating/verifying a signature");
        PRINT_MSG("Sign with OpenSSL");
        err = test_digest_sign(pkey, osslLibCtx, buf, bufLen, md_name, mgf1Md,
            rsaSig, &rsaSigLen, padMode, saltlen);
    }
    if ((err == 0) && (padMode != RSA_NO_PADDING)) {
        PRINT_MSG("Verify with wolfprovider");
        err = test_digest_verify(pkey, wpLibCtx, buf, bufLen, md_name, mgf1Md,
            rsaSig, rsaSigLen, padMode, saltlen);
    }
#ifdef WOLFSSL_PSS_SALT_LEN_DISCOVER
    if ((err == 0) && (padMode == RSA_PKCS1_PSS_PADDING) &&
        (saltlen == RSA_PSS_SALTLEN_DIGEST)) {
        PRINT_MSG("Verify OpenSSL digest-length salt with wolfprovider auto");
        err = test_digest_verify(pkey, wpLibCtx, buf, bufLen, md_name, mgf1Md,
            rsaSig, rsaSigLen, padMode, RSA_PSS_SALTLEN_AUTO);
    }
#endif
    if ((err == 0) && (padMode != RSA_NO_PADDING)) {
        PRINT_MSG("Verify bad signature with wolfprovider");
        rsaSig[1] ^= 0x80;
        res = test_digest_verify(pkey, wpLibCtx, buf, bufLen, md_name, mgf1Md,
            rsaSig, rsaSigLen, padMode, saltlen);
        if (res != 1)
            err = 1;
    }
    if ((err == 0) && (padMode != RSA_NO_PADDING)) {
        PRINT_MSG("Sign with wolfprovider");
        rsaSigLen = RSA_size(rsaKey);
        err = test_digest_sign(pkey, wpLibCtx, buf, bufLen, md_name, mgf1Md,
            rsaSig, &rsaSigLen, padMode, saltlen);
        if (signRefused) {
            err = err != 1;
        }
    }
    if ((err == 0) && (padMode != RSA_NO_PADDING) && (!signRefused)) {
        PRINT_MSG("Verify with OpenSSL");
        err = test_digest_verify(pkey, osslLibCtx, buf, bufLen, md_name, mgf1Md,
            rsaSig, rsaSigLen, padMode, saltlen);
    }
#endif

    EVP_PKEY_free(pkey);
    if (rsaSig) {
        OPENSSL_free(rsaSig);
    }
    if (buf) {
        OPENSSL_free(buf);
    }

    return err;
}


static int test_rsa_sign_verify_recover(int padMode)
{
    int err;
    int res;
    EVP_PKEY *pkey = NULL;
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    const RSA *rsaKey = NULL;
#else
    RSA *rsaKey = NULL;
#endif
    unsigned char *rsaSig = NULL;
    size_t rsaSigLen = 0;
    size_t bufLen = 20;
    unsigned char *buf = NULL;
    const unsigned char *p = rsa_key_der_2048;

    PRINT_MSG("Load RSA key");
    pkey = d2i_PrivateKey(EVP_PKEY_RSA, NULL, &p, sizeof(rsa_key_der_2048));
    err = pkey == NULL;
    if (err == 0) {
        rsaKey = EVP_PKEY_get0_RSA(pkey);
        err = rsaKey == NULL;
    }
    if (err == 0) {
        rsaSigLen = RSA_size(rsaKey);
        rsaSig = (unsigned char*)OPENSSL_malloc(rsaSigLen);
        err = rsaSig == NULL;
    }
    if (err == 0) {
        buf = (unsigned char *)OPENSSL_malloc(bufLen);
        err = buf == NULL;
    }
    if (err == 0) {
        err = RAND_bytes(buf, (int)bufLen) == 0;
    }

    if (err == 0) {
        PRINT_MSG("Test signing/verifying arbitrary data");
        PRINT_MSG("Sign with OpenSSL");
        err = test_pkey_sign(pkey, osslLibCtx, buf, bufLen, rsaSig, &rsaSigLen,
            padMode, NULL, NULL);
    }
    if (err == 0) {
        PRINT_MSG("Verify with wolfprovider");
        err = test_pkey_verify_recover(pkey, wpLibCtx, buf, bufLen, rsaSig, rsaSigLen,
            padMode);
    }
    if (err == 0) {
        PRINT_MSG("Verify bad signature with wolfprovider");
        rsaSig[1] ^= 0x80;
        res = test_pkey_verify_recover(pkey, wpLibCtx, buf, bufLen, rsaSig, rsaSigLen,
            padMode);
        if (res != 1)
            err = 1;
    }
    if (err == 0) {
        PRINT_MSG("Sign with wolfprovider");
        rsaSigLen = RSA_size(rsaKey);
        err = test_pkey_sign(pkey, wpLibCtx, buf, bufLen, rsaSig, &rsaSigLen,
            padMode, NULL, NULL);
    }
    if (err == 0) {
        PRINT_MSG("Verify with OpenSSL");
        err = test_pkey_verify_recover(pkey, osslLibCtx, buf, bufLen, rsaSig, rsaSigLen,
            padMode);
    }

    EVP_PKEY_free(pkey);

    if (rsaSig)
        OPENSSL_free(rsaSig);
    if (buf)
        OPENSSL_free(buf);

    return err;
}

int test_rsa_sign_sha1(void *data)
{
    int err = 0;

    (void)data;
#if defined(HAVE_FIPS) || defined(HAVE_FIPS_VERSION)
    /* Signing with wolfProvider should fail in FIPS mode: SHA-1 is not for
     * generating RSA signatures. Verifying succeeds, except that a FIPS v7 or
     * later module does not approve SHA-1 for that either. */
    EVP_PKEY *pkey = NULL;
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    const RSA *rsaKey = NULL;
#else
    RSA *rsaKey = NULL;
#endif
    unsigned char *rsaSig = NULL;
    size_t rsaSigLen = 0;
    unsigned char buf[20];
    const unsigned char *p = rsa_key_der_2048;

    PRINT_MSG("Load RSA key");
    pkey = d2i_PrivateKey(EVP_PKEY_RSA, NULL, &p, sizeof(rsa_key_der_2048));
    err = pkey == NULL;
    if (err == 0) {
        rsaKey = EVP_PKEY_get0_RSA(pkey);
        err = rsaKey == NULL;
    }
    if (err == 0) {
        rsaSigLen = RSA_size(rsaKey);
        rsaSig = (unsigned char*)OPENSSL_malloc(rsaSigLen);
        err = rsaSig == NULL;
    }
    if (err == 0) {
        err = RAND_bytes(buf, sizeof(buf)) == 0;
    }

    if (err == 0) {
        PRINT_MSG("Sign with OpenSSL");
        err = test_digest_sign(pkey, osslLibCtx, buf, sizeof(buf), "SHA-1",
                              NULL, rsaSig, &rsaSigLen, 0, 0);
    }
    if (err == 0) {
        PRINT_MSG("Verify with wolfprovider");
        err = (test_digest_verify(pkey, wpLibCtx, buf, sizeof(buf), "SHA-1",
            NULL, rsaSig, rsaSigLen, 0, 0) == 0) != TEST_SHA1_SIG_VERIFIES;
    }
    if (err == 0) {
        PRINT_MSG("Sign with wolfprovider");
        rsaSigLen = RSA_size(rsaKey);
        err = test_digest_sign(pkey, wpLibCtx, buf, sizeof(buf), "SHA-1",
                              NULL, rsaSig, &rsaSigLen, 0, 0) != 1;
    }
    EVP_PKEY_free(pkey);

    if (rsaSig)
        OPENSSL_free(rsaSig);
#endif /* HAVE_FIPS || HAVE_FIPS_VERSION */

    return err;
}

#if defined(WP_HAVE_SHA1) && defined(WP_HAVE_SHA256)
/* Init a verify with an RSA-PSS key that its parameters restrict to md.
 * Returns 1 when the init works, 0 when it is refused and -1 otherwise. */
static int test_rsa_pss_key_verify_init(const EVP_MD *md)
{
    int res = -1;
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(wpLibCtx, "RSA-PSS", NULL);

    if ((ctx != NULL) && (EVP_PKEY_keygen_init(ctx) == 1) &&
            (EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048) == 1) &&
            (EVP_PKEY_CTX_set_rsa_pss_keygen_md(ctx, md) == 1) &&
            (EVP_PKEY_CTX_set_rsa_pss_keygen_mgf1_md(ctx, md) == 1) &&
            (EVP_PKEY_keygen(ctx, &pkey) == 1)) {
        EVP_PKEY_CTX_free(ctx);
        ctx = EVP_PKEY_CTX_new_from_pkey(wpLibCtx, pkey, NULL);
        if (ctx != NULL) {
            res = EVP_PKEY_verify_init(ctx) == 1;
        }
    }

    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);

    return res;
}

int test_rsa_verify_sha1(void *data)
{
    static const struct {
        const char *name;
        int padMode;
        int sha1Md;
        int sha1Mgf1;
    } rows[] = {
        { "PKCS #1 v1.5 with SHA-1", RSA_PKCS1_PADDING, 1, 0 },
        { "PSS with SHA-1", RSA_PKCS1_PSS_PADDING, 1, 0 },
        { "PSS with SHA-256 and SHA-1 for MGF1", RSA_PKCS1_PSS_PADDING, 0, 1 },
    };
    int err;
    int res;
    int expected;
    int preHashed;
    size_t i;
    EVP_PKEY *pkey;
    const unsigned char *p = rsa_key_der_2048;

    (void)data;

    pkey = d2i_PrivateKey(EVP_PKEY_RSA, NULL, &p, sizeof(rsa_key_der_2048));
    err = pkey == NULL;
    for (i = 0; (err == 0) && (i < sizeof(rows) / sizeof(*rows)); i++) {
        expected = TEST_VERIFY_OK;
        if (!TEST_SHA1_SIG_VERIFIES) {
            expected = rows[i].sha1Md ? TEST_VERIFY_MD_REFUSED :
                TEST_VERIFY_MGF1_REFUSED;
        }
        for (preHashed = 0; (err == 0) && (preHashed < 2); preHashed++) {
            PRINT_MSG("%s, %s", rows[i].name,
                preHashed ? "EVP_PKEY_verify" : "EVP_DigestVerify");
            res = test_verify_named_md(pkey, rows[i].padMode, EVP_sha256(),
                NULL, preHashed);
            if (res != TEST_VERIFY_OK) {
                PRINT_ERR_MSG("SHA-256 did not verify beside: %s",
                    rows[i].name);
                err = 1;
            }
            if (err == 0) {
                res = test_verify_named_md(pkey, rows[i].padMode,
                    rows[i].sha1Md ? EVP_sha1() : EVP_sha256(),
                    rows[i].sha1Mgf1 ? EVP_sha1() : NULL, preHashed);
                if (res != expected) {
                    PRINT_ERR_MSG("Verify gave %d, expected %d: %s", res,
                        expected, rows[i].name);
                    err = 1;
                }
            }
            ERR_clear_error();
        }
    }
    if ((err == 0) && (test_rsa_pss_key_verify_init(EVP_sha256()) != 1)) {
        PRINT_ERR_MSG("A key restricted to SHA-256 did not init a verify");
        err = 1;
    }
    if (err == 0) {
        res = test_rsa_pss_key_verify_init(EVP_sha1());
        if (res != TEST_SHA1_SIG_VERIFIES) {
            PRINT_ERR_MSG("A key restricted to SHA-1 gave %d at verify init",
                res);
            err = 1;
        }
        ERR_clear_error();
    }
    EVP_PKEY_free(pkey);

    return err;
}
#endif /* WP_HAVE_SHA1 && WP_HAVE_SHA256 */

#ifdef WP_HAVE_SHA256
/* A refused MGF1 digest must leave the one already set in place. */
int test_rsa_pss_mgf1_reject_atomic(void *data)
{
    int err;
    char name[64] = "";
    EVP_PKEY *pkey;
    EVP_PKEY_CTX *ctx = NULL;
    EVP_MD *md = NULL;
    const unsigned char *p = rsa_key_der_2048;

    (void)data;

    pkey = d2i_PrivateKey(EVP_PKEY_RSA, NULL, &p, sizeof(rsa_key_der_2048));
    err = pkey == NULL;
    if (err == 0) {
        ctx = EVP_PKEY_CTX_new_from_pkey(wpLibCtx, pkey, NULL);
        err = ctx == NULL;
    }
    if (err == 0) {
        err = (EVP_PKEY_verify_init(ctx) != 1) ||
            (EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PSS_PADDING) <= 0) ||
            (EVP_PKEY_CTX_set_signature_md(ctx, EVP_sha256()) <= 0) ||
            (EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, EVP_sha256()) <= 0);
    }
    if ((err == 0) && (EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, EVP_md5()) > 0)) {
        PRINT_ERR_MSG("MD5 was accepted as the MGF1 digest");
        err = 1;
    }
#if defined(WP_HAVE_SHA1) && !TEST_SHA1_SIG_VERIFIES
    if ((err == 0) && (EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, EVP_sha1()) > 0)) {
        PRINT_ERR_MSG("SHA-1 was accepted as the MGF1 digest");
        err = 1;
    }
#endif
    if (err == 0) {
        err = EVP_PKEY_CTX_get_rsa_mgf1_md_name(ctx, name, sizeof(name)) <= 0;
    }
    if (err == 0) {
        md = EVP_MD_fetch(wpLibCtx, name, NULL);
        if ((md == NULL) || (!EVP_MD_is_a(md, "SHA256"))) {
            PRINT_ERR_MSG("MGF1 digest reads as %s after a refusal", name);
            err = 1;
        }
    }
    ERR_clear_error();

    EVP_MD_free(md);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);

    return err;
}
#endif /* WP_HAVE_SHA256 */

int test_rsa_sign_verify_pkcs1(void *data)
{
    (void)data;

    return test_rsa_sign_verify_pad(RSA_PKCS1_PADDING, NULL, NULL, 0);
}

int test_rsa_sign_verify_recover_pkcs1(void *data)
{
    (void)data;

    return test_rsa_sign_verify_recover(RSA_PKCS1_PADDING);
}

int test_rsa_verify_recover(void *data)
{
    int err;
    int i;
    int j;
    unsigned char msg[] = { 'a', 'b', 'c' };
    /* Not a DigestInfo. */
    unsigned char raw[19 + SHA256_DIGEST_LENGTH] = { 0 };
    unsigned char *digest = raw + 19;
    /* Bad prefix, bare digest, too short. */
    size_t badLen[] = { sizeof(raw), SHA256_DIGEST_LENGTH, 20 };
    unsigned char sig[256];
    unsigned char badSig[3][256];
    unsigned char rout[256];
    unsigned char noPad[256];
    size_t sigLen = sizeof(sig);
    size_t routLen = 0;
    const unsigned char *p = rsa_key_der_2048;
    OSSL_LIB_CTX *libCtxs[] = { osslLibCtx, wpLibCtx };
    EVP_PKEY_CTX *ctx;
    EVP_PKEY *pkey;

    (void)data;

    pkey = d2i_PrivateKey(EVP_PKEY_RSA, NULL, &p, sizeof(rsa_key_der_2048));
    err = (pkey == NULL) ||
        (EVP_Digest(msg, sizeof(msg), digest, NULL, EVP_sha256(), NULL) != 1);
    if (err == 0) {
        err = test_digest_sign(pkey, osslLibCtx, msg, sizeof(msg), "SHA256",
            NULL, sig, &sigLen, RSA_PKCS1_PADDING, 0);
    }
    for (j = 0; (err == 0) && (j < 3); j++) {
        err = test_pkey_sign(pkey, osslLibCtx, raw + sizeof(raw) - badLen[j],
            badLen[j], badSig[j], &sigLen, RSA_PKCS1_PADDING, NULL, NULL);
    }
    for (i = 0; (err == 0) && (i < 2); i++) {
        ctx = EVP_PKEY_CTX_new_from_pkey(libCtxs[i], pkey, NULL);
        err = (ctx == NULL) || (EVP_PKEY_verify_recover_init(ctx) != 1) ||
            (EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING) <= 0) ||
            (EVP_PKEY_CTX_set_signature_md(ctx, EVP_sha256()) <= 0);
        /* Size query. */
        if (err == 0) {
            err = (EVP_PKEY_verify_recover(ctx, NULL, &routLen, sig,
                sigLen) != 1) || (routLen != sizeof(rout));
        }
        /* Output too small. */
        if ((err == 0) && (libCtxs[i] == wpLibCtx)) {
            routLen = SHA256_DIGEST_LENGTH - 1;
            err = EVP_PKEY_verify_recover(ctx, rout, &routLen, sig,
                sigLen) == 1;
        }
        if (err == 0) {
            routLen = SHA256_DIGEST_LENGTH;
            err = (EVP_PKEY_verify_recover(ctx, rout, &routLen, sig,
                sigLen) != 1) || (routLen != SHA256_DIGEST_LENGTH) ||
                (memcmp(rout, digest, SHA256_DIGEST_LENGTH) != 0);
        }
        for (j = 0; (err == 0) && (j < 3); j++) {
            routLen = SHA256_DIGEST_LENGTH;
            err = EVP_PKEY_verify_recover(ctx, rout, &routLen, badSig[j],
                sigLen) == 1;
        }
        /* A configured digest precludes switching to no padding. */
        if (err == 0) {
            err = EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_NO_PADDING) > 0;
            ERR_clear_error();
        }
#ifndef TEST_RSA_X931_NO_PAD_SIG
        if (libCtxs[i] == wpLibCtx) {
            EVP_PKEY_CTX_free(ctx);
            break;
        }
#endif
        /* No padding. */
        if (err == 0) {
            err = (EVP_PKEY_verify_recover_init(ctx) != 1) ||
                (EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_NO_PADDING) <= 0);
        }
        /* A size query still works with no input or configured digest. */
        if (err == 0) {
            routLen = 0;
            err = (EVP_PKEY_verify_recover(ctx, NULL, &routLen, NULL, 0) != 1) ||
                (routLen != sizeof(rout));
        }
        if ((err == 0) && (libCtxs[i] == wpLibCtx)) {
            routLen = sizeof(rout) - 1;
            err = EVP_PKEY_verify_recover(ctx, rout, &routLen, sig,
                sigLen) == 1;
        }
        if (err == 0) {
            routLen = sizeof(rout);
            err = (EVP_PKEY_verify_recover(ctx, rout, &routLen, sig,
                sigLen) != 1) || (routLen != sizeof(rout)) ||
                ((i == 1) && (memcmp(rout, noPad, sizeof(rout)) != 0));
            memcpy(noPad, rout, sizeof(rout));
        }
        if (err == 0) {
            err = EVP_PKEY_CTX_set_signature_md(ctx, EVP_sha256()) > 0;
            ERR_clear_error();
        }
        EVP_PKEY_CTX_free(ctx);
    }

    EVP_PKEY_free(pkey);
    return err;
}

int test_rsa_sign_verify_pss(void *data)
{
    int err = 0;

    (void)data;

#ifndef HAVE_FIPS
    /* Use SHA-1 for MD and MGF1 MD. */
    err = test_rsa_sign_verify_pad(RSA_PKCS1_PSS_PADDING, EVP_sha1(),
                                  EVP_sha1(), 0) == 1;
#endif
#ifdef WP_HAVE_SHA256
    if (err == 0) {
        /* Use SHA-256 for MD and MGF1 MD. */
        err = test_rsa_sign_verify_pad(RSA_PKCS1_PSS_PADDING, EVP_sha256(),
                                      EVP_sha256(), 0) == 1;
    }
#endif
#ifdef WP_HAVE_SHA384
    if (err == 0) {
        /* Use SHA-384 for MD and MGF1 MD. */
        err = test_rsa_sign_verify_pad(RSA_PKCS1_PSS_PADDING, EVP_sha384(),
                                      EVP_sha384(), 0) == 1;
    }
#endif
#ifdef WP_HAVE_SHA512
    if (err == 0) {
        /* Use SHA-512 for MD and MGF1 MD. */
        err = test_rsa_sign_verify_pad(RSA_PKCS1_PSS_PADDING, EVP_sha512(),
                                      EVP_sha512(), 0) == 1;
    }
#endif
#if defined(WP_HAVE_SHA384) && defined(WP_HAVE_SHA512)
    if (err == 0) {
        /* Use SHA-384 for MD and SHA-512 for MGF1 MD. */
        err = test_rsa_sign_verify_pad(RSA_PKCS1_PSS_PADDING, EVP_sha384(),
                                      EVP_sha512(), 0) == 1;
    }
#endif

    return err;
}

/* wolfSSL caps the PSS salt at the hash length only for FIPS v7+ modules. */
#if defined(HAVE_FIPS) && defined(HAVE_FIPS_VERSION_MAJOR) && \
    (HAVE_FIPS_VERSION_MAJOR >= 7)
    #define WP_TEST_PSS_SALT_MAY_CAP
#endif

#ifdef WP_TEST_PSS_SALT_MAY_CAP
/* FIPS 186-5 5.4(g) modules cap the PSS salt at the hash length while older
 * ones allow longer salts, so accept either but require every path to agree. */
static int test_rsa_pss_long_salt(int saltlen)
{
    int err;
    int capped = 0;
    EVP_PKEY *pkey = NULL;
    unsigned char *sig = NULL;
    size_t sigLen = 0;
    unsigned char buf[20];
    const unsigned char *p = rsa_key_der_2048;
    const char *mdName = EVP_MD_name(EVP_sha256());
    int hLen = EVP_MD_size(EVP_sha256());

    PRINT_MSG("Load RSA key");
    pkey = d2i_PrivateKey(EVP_PKEY_RSA, NULL, &p, sizeof(rsa_key_der_2048));
    err = pkey == NULL;
    if (err == 0) {
        sigLen = (size_t)EVP_PKEY_size(pkey);
        sig = (unsigned char*)OPENSSL_malloc(sigLen);
        err = sig == NULL;
    }
    if (err == 0) {
        err = RAND_bytes(buf, sizeof(buf)) == 0;
    }
    /* Explicit salts one byte apart differ only in length, so a failure at
     * hLen + 1 can only be the module's cap. */
    if (err == 0) {
        PRINT_MSG("Sign with wolfprovider, salt length = digest length");
        err = test_digest_sign(pkey, wpLibCtx, buf, sizeof(buf), mdName,
            EVP_sha256(), sig, &sigLen, RSA_PKCS1_PSS_PADDING, hLen);
    }
    if (err == 0) {
        PRINT_MSG("Sign with wolfprovider, salt length = digest length + 1");
        sigLen = (size_t)EVP_PKEY_size(pkey);
        capped = test_digest_sign(pkey, wpLibCtx, buf, sizeof(buf), mdName,
            EVP_sha256(), sig, &sigLen, RSA_PKCS1_PSS_PADDING, hLen + 1) != 0;
        ERR_clear_error();
    }
    if ((err == 0) && !capped) {
        PRINT_MSG("Module allows salt longer than digest");
        err = test_rsa_sign_verify_pad(RSA_PKCS1_PSS_PADDING, EVP_sha256(),
                EVP_sha256(), saltlen) == 1;
    }
    if ((err == 0) && capped) {
        PRINT_MSG("Module caps salt at digest length, sign with wolfprovider "
                  "fails");
        sigLen = (size_t)EVP_PKEY_size(pkey);
        err = test_digest_sign(pkey, wpLibCtx, buf, sizeof(buf), mdName,
            EVP_sha256(), sig, &sigLen, RSA_PKCS1_PSS_PADDING, saltlen) != 1;
        ERR_clear_error();
    }
    if ((err == 0) && capped) {
        PRINT_MSG("Sign with OpenSSL");
        sigLen = (size_t)EVP_PKEY_size(pkey);
        err = test_digest_sign(pkey, osslLibCtx, buf, sizeof(buf), mdName,
            EVP_sha256(), sig, &sigLen, RSA_PKCS1_PSS_PADDING, saltlen);
    }
    if ((err == 0) && capped) {
        PRINT_MSG("Verify with wolfprovider fails");
        err = test_digest_verify(pkey, wpLibCtx, buf, sizeof(buf), mdName,
            EVP_sha256(), sig, sigLen, RSA_PKCS1_PSS_PADDING, saltlen) != 1;
        ERR_clear_error();
    }

    EVP_PKEY_free(pkey);
    if (sig != NULL) {
        OPENSSL_free(sig);
    }

    return err;
}
#endif

int test_rsa_pss_salt(void *data)
{
    int err = 0;

    (void)data;

    if (err == 0) {
        PRINT_MSG("Salt length = 0 (no salt)");
        err = test_rsa_sign_verify_pad(RSA_PKCS1_PSS_PADDING, EVP_sha256(),
                EVP_sha256(), 0) == 1;
    }
    if (err == 0) {
        PRINT_MSG("Salt length = maximum");
#ifdef WP_TEST_PSS_SALT_MAY_CAP
        err = test_rsa_pss_long_salt(RSA_PSS_SALTLEN_MAX);
#else
        err = test_rsa_sign_verify_pad(RSA_PKCS1_PSS_PADDING, EVP_sha256(),
                EVP_sha256(), RSA_PSS_SALTLEN_MAX) == 1;
#endif
    }
    if (err == 0) {
        PRINT_MSG("Salt length = digest length");
        err = test_rsa_sign_verify_pad(RSA_PKCS1_PSS_PADDING, EVP_sha256(),
                EVP_sha256(), RSA_PSS_SALTLEN_DIGEST) == 1;
    }
    if (err == 0) {
        PRINT_MSG("Salt length = auto");
#ifdef WP_TEST_PSS_SALT_MAY_CAP
        err = test_rsa_pss_long_salt(RSA_PSS_SALTLEN_AUTO);
#else
        err = test_rsa_sign_verify_pad(RSA_PKCS1_PSS_PADDING, EVP_sha256(),
                EVP_sha256(), RSA_PSS_SALTLEN_AUTO) == 1;
#endif
    }
#ifdef RSA_PSS_SALTLEN_AUTO_DIGEST_MAX
    if (err == 0) {
        PRINT_MSG("Salt length = auto maximum");
        err = test_rsa_sign_verify_pad(RSA_PKCS1_PSS_PADDING, EVP_sha256(),
                EVP_sha256(), RSA_PSS_SALTLEN_AUTO_DIGEST_MAX) == 1;
    }
#endif

    return err;
}

static int test_rsa_pss_restrict_params(OSSL_LIB_CTX *libCtx)
{
    int err = 0;
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *pkeyCtx = NULL;
    EVP_MD_CTX *mdCtx = NULL;

    /* Restrict RSA-PSS to: SHA-512 for MD and MGF1, and a salt length of
     * 32 bytes*/

    pkeyCtx = EVP_PKEY_CTX_new_from_name(libCtx, "RSA-PSS", NULL);
    if (pkeyCtx == NULL) {
        PRINT_ERR_MSG("Failed to create RSA-PSS key context");
        err = 1;
    }
    if (err == 0) {
        err = EVP_PKEY_keygen_init(pkeyCtx) <= 0;
    }
    if (err == 0) {
        err = EVP_PKEY_CTX_set_rsa_keygen_bits(pkeyCtx, 2048) <= 0;
    }
    if (err == 0) {
        err = EVP_PKEY_CTX_set_rsa_pss_keygen_md(pkeyCtx, EVP_sha512()) <= 0;
    }
    if (err == 0) {
        err = EVP_PKEY_CTX_set_rsa_pss_keygen_mgf1_md(pkeyCtx,
                EVP_sha512()) <= 0;
    }
    if (err == 0) {
        err = EVP_PKEY_CTX_set_rsa_pss_keygen_saltlen(pkeyCtx, 32) <= 0;
    }
    if (err == 0) {
        err = EVP_PKEY_keygen(pkeyCtx, &pkey) <= 0;
    }
    if (err == 0) {
        err = (mdCtx = EVP_MD_CTX_new()) == NULL;
    }
    EVP_PKEY_CTX_free(pkeyCtx);
    pkeyCtx = NULL;

    /* md should accept being set to sha512 but not sha256 */
    if (err == 0) {
        err = EVP_DigestSignInit_ex(mdCtx, &pkeyCtx, "SHA256", libCtx, NULL, pkey,
            NULL) != 0;
    }
    if (err == 0) {
        err = EVP_DigestSignInit_ex(mdCtx, &pkeyCtx, "SHA512", libCtx, NULL, pkey,
            NULL) != 1;
    }
    if (err == 0) {
        PRINT_MSG("MD restriction verified");
    }

    /* mgf1 should accept being set to sha512 but not sha256 */
    if (err == 0) {
        err = EVP_PKEY_CTX_set_rsa_mgf1_md(pkeyCtx, EVP_sha512()) <= 0;
    }
    if (err == 0) {
        err = EVP_PKEY_CTX_set_rsa_mgf1_md(pkeyCtx, EVP_sha256()) > 0;
    }
    if (err == 0) {
        PRINT_MSG("MGF1 restriction verified");
    }

    /* saltlen should accept being set to maximum but not 0 */
    if (err == 0) {
        err = EVP_PKEY_CTX_set_rsa_pss_saltlen(pkeyCtx,
                RSA_PSS_SALTLEN_MAX) <= 0;
    }
    if (err == 0) {
        err = EVP_PKEY_CTX_set_rsa_pss_saltlen(pkeyCtx, 0) > 0;
    }
    if (err == 0) {
        PRINT_MSG("Saltlen restriction verified");
    }

    EVP_MD_CTX_free(mdCtx);
    EVP_PKEY_free(pkey);
    mdCtx = NULL;
    pkey = NULL;

    /* Test if salt length restricts digest */

    pkeyCtx = EVP_PKEY_CTX_new_from_name(libCtx, "RSA-PSS", NULL);
    if (pkeyCtx == NULL) {
        PRINT_ERR_MSG("Failed to create RSA-PSS key context");
        err = 1;
    }
    if (err == 0) {
        err = EVP_PKEY_keygen_init(pkeyCtx) <= 0;
    }
    if (err == 0) {
        err = EVP_PKEY_CTX_set_rsa_keygen_bits(pkeyCtx, 2048) <= 0;
    }
    if (err == 0) {
        err = EVP_PKEY_CTX_set_rsa_pss_keygen_md(pkeyCtx, EVP_sha256()) <= 0;
    }
    if (err == 0) {
        err = EVP_PKEY_CTX_set_rsa_pss_keygen_saltlen(pkeyCtx, 32) <= 0;
    }
    if (err == 0) {
        err = EVP_PKEY_keygen(pkeyCtx, &pkey) <= 0;
    }
    if (err == 0) {
        err = (mdCtx = EVP_MD_CTX_new()) == NULL;
    }
    EVP_PKEY_CTX_free(pkeyCtx);
    pkeyCtx = NULL;

    /* md should accept being set to sha256 but not sha512 */
    if (err == 0) {
        err = EVP_DigestSignInit_ex(mdCtx, &pkeyCtx, "SHA512", libCtx, NULL, pkey,
            NULL) != 0;
    }
    if (err == 0) {
        err = EVP_DigestSignInit_ex(mdCtx, &pkeyCtx, "SHA256", libCtx, NULL, pkey,
            NULL) != 1;
    }
    if (err == 0) {
        PRINT_MSG("Restrictions affect all parameters");
    }

    EVP_MD_CTX_free(mdCtx);
    EVP_PKEY_free(pkey);

    return err;
}

/*
 * A salt length >= 256 must encode both bytes of the 2-byte DER INTEGER in the
 * RSA-PSS AlgorithmIdentifier. saltLen 300 (0x012C) needs the high byte 0x01;
 * a dropped high byte decodes as 44. rsa is unused for an explicit salt length.
 */
static int test_rsa_pss_saltlen_encode(void)
{
    int err = 0;
    int ok;
    int saltLen = 300;
    byte algId[128];
    word32 len = 0;
    word32 i;
    int found = 0;
    static const byte saltMarker[] = { 0xa2, 0x04, 0x02, 0x02 };

    ok = wp_rsa_pss_encode_alg_id(NULL, "SHA256", "SHA256", saltLen, algId,
        &len);
    if (ok != 1) {
        PRINT_ERR_MSG("PSS AlgId encode failed");
        err = 1;
    }
    for (i = 0; (err == 0) && (i + sizeof(saltMarker) + 1 < len); i++) {
        if (memcmp(algId + i, saltMarker, sizeof(saltMarker)) == 0) {
            int encoded = (algId[i + sizeof(saltMarker)] << 8) |
                algId[i + sizeof(saltMarker) + 1];
            found = 1;
            if (encoded != saltLen) {
                PRINT_ERR_MSG("PSS salt length encoded as %d, expected %d",
                    encoded, saltLen);
                err = 1;
            }
            break;
        }
    }
    if ((err == 0) && !found) {
        PRINT_ERR_MSG("PSS 2-byte salt length marker not found");
        err = 1;
    }

    return err;
}

int test_rsa_pss_restrictions(void *data)
{
    int err;

    (void)data;

    PRINT_MSG("Test OpenSSL");
    err = test_rsa_pss_restrict_params(osslLibCtx) == 1;
    if (err == 0) {
        PRINT_MSG("Test WolfProvider");
        err = test_rsa_pss_restrict_params(wpLibCtx) == 1;
    }
    if (err == 0) {
        PRINT_MSG("PSS salt length >= 256 encoding");
        err = test_rsa_pss_saltlen_encode();
    }

    return err;
}

/*
 * Sign a message with mdName and verify it back, each side using its own
 * library context so a key decoded by one provider is checked by the other.
 */
/* OpenSSL before 3.1 signs with the longest salt by default. A FIPS v7 module
 * refuses a salt longer than the hash. */
#if defined(HAVE_FIPS) && FIPS_VERSION_GE(7,0) && \
    !defined(RSA_PSS_SALTLEN_AUTO_DIGEST_MAX)
    #define TEST_OSSL_PSS_DEFAULT_REFUSED 1
#else
    #define TEST_OSSL_PSS_DEFAULT_REFUSED 0
#endif

static int test_rsa_pss_np_sign_verify(EVP_PKEY* signKey, OSSL_LIB_CTX* signCtx,
    EVP_PKEY* verifyKey, OSSL_LIB_CTX* verifyCtx, const char* mdName)
{
    int err = 0;
    EVP_MD_CTX* mdCtx = NULL;
    unsigned char sig[512];
    size_t sigLen = sizeof(sig);
    static const unsigned char msg[] = "RSA-PSS key with no restrictions";

    mdCtx = EVP_MD_CTX_new();
    err = mdCtx == NULL;
    if (err == 0) {
        err = EVP_DigestSignInit_ex(mdCtx, NULL, mdName, signCtx, NULL, signKey,
            NULL) != 1;
        if (err != 0) {
            PRINT_ERR_MSG("Sign init rejected digest %s", mdName);
        }
    }
    if (err == 0) {
        err = EVP_DigestSign(mdCtx, sig, &sigLen, msg, sizeof(msg)) != 1;
    }
    EVP_MD_CTX_free(mdCtx);
    mdCtx = NULL;

    if (err == 0) {
        mdCtx = EVP_MD_CTX_new();
        err = mdCtx == NULL;
    }
    if (err == 0) {
        err = EVP_DigestVerifyInit_ex(mdCtx, NULL, mdName, verifyCtx, NULL,
            verifyKey, NULL) != 1;
    }
    if (err == 0) {
        err = EVP_DigestVerify(mdCtx, sig, sigLen, msg, sizeof(msg)) != 1;
        if (err != 0) {
            PRINT_ERR_MSG("Verify failed for digest %s", mdName);
        }
    }
    EVP_MD_CTX_free(mdCtx);

    return err;
}

/*
 * Re-encode the key and compare against the DER it was decoded from.
 */
static int test_rsa_pss_np_encode(EVP_PKEY* pkey, int pub,
    const unsigned char* expected, int expectedLen)
{
    int err = 0;
    unsigned char* der = NULL;
    int derLen;

    if (pub) {
        derLen = i2d_PUBKEY(pkey, &der);
    }
    else {
        derLen = i2d_PrivateKey(pkey, &der);
    }
    err = derLen <= 0;
    if ((err == 0) && ((derLen != expectedLen) ||
            (memcmp(der, expected, (size_t)expectedLen) != 0))) {
        PRINT_ERR_MSG("Re-encoded %s key is %d bytes, expected %d",
            pub ? "public" : "private", derLen, expectedLen);
        err = 1;
    }
    OPENSSL_free(der);

    return err;
}

/*
 * A restricted key must still pin its digest.
 */
static int test_rsa_pss_np_restricted(void)
{
    int err;
    EVP_PKEY* pkey = NULL;
    EVP_MD_CTX* mdCtx = NULL;
    const unsigned char* p = rsa_pss_key_der_2048_pkcs8_512;

    pkey = d2i_AutoPrivateKey_ex(NULL, &p,
        (long)sizeof(rsa_pss_key_der_2048_pkcs8_512), wpLibCtx, NULL);
    err = pkey == NULL;
    if (err != 0) {
        PRINT_ERR_MSG("Failed to decode restricted RSA-PSS key");
    }
    if (err == 0) {
        err = test_rsa_pss_np_sign_verify(pkey, wpLibCtx, pkey, wpLibCtx,
            "SHA512");
    }
    if (err == 0) {
        mdCtx = EVP_MD_CTX_new();
        err = mdCtx == NULL;
    }
    if (err == 0) {
        if (EVP_DigestSignInit_ex(mdCtx, NULL, "SHA256", wpLibCtx, NULL, pkey,
                NULL) == 1) {
            PRINT_ERR_MSG("SHA256 accepted for a SHA512 restricted key");
            err = 1;
        }
    }

    EVP_MD_CTX_free(mdCtx);
    EVP_PKEY_free(pkey);

    return err;
}

/*
 * A duplicated context must keep the key's salt length restriction.
 */
static int test_rsa_pss_np_dupctx(void)
{
    int err;
    EVP_PKEY* pkey = NULL;
    EVP_MD_CTX* mdCtx = NULL;
    EVP_MD_CTX* dupCtx = NULL;
    EVP_PKEY_CTX* pkeyCtx = NULL;
    const unsigned char* p = rsa_pss_key_der_2048_pkcs8_512;

    pkey = d2i_AutoPrivateKey_ex(NULL, &p,
        (long)sizeof(rsa_pss_key_der_2048_pkcs8_512), wpLibCtx, NULL);
    err = pkey == NULL;
    if (err == 0) {
        mdCtx = EVP_MD_CTX_new();
        err = mdCtx == NULL;
    }
    if (err == 0) {
        err = EVP_DigestSignInit_ex(mdCtx, NULL, "SHA512", wpLibCtx, NULL,
            pkey, NULL) != 1;
    }
    if (err == 0) {
        dupCtx = EVP_MD_CTX_new();
        err = dupCtx == NULL;
    }
    if (err == 0) {
        err = EVP_MD_CTX_copy_ex(dupCtx, mdCtx) != 1;
    }
    if (err == 0) {
        pkeyCtx = EVP_MD_CTX_get_pkey_ctx(dupCtx);
        err = pkeyCtx == NULL;
    }
    if (err == 0) {
        /* Below the key's 64 byte minimum: the duplicate must refuse it. */
        if (EVP_PKEY_CTX_set_rsa_pss_saltlen(pkeyCtx, 20) > 0) {
            PRINT_ERR_MSG("Duplicated context lost the salt length minimum");
            err = 1;
        }
    }

    EVP_MD_CTX_free(dupCtx);
    EVP_MD_CTX_free(mdCtx);
    EVP_PKEY_free(pkey);

    return err;
}

/*
 * Rebuild the SPKI with the given RSASSA-PSS-params bytes and decode it.
 */
static int test_rsa_pss_np_with_params(const unsigned char* spki, int spkiLen,
    const unsigned char* params, int paramsLen, EVP_PKEY** pkey)
{
    int err = 0;
    unsigned char der[512];
    const unsigned char* p;

    *pkey = NULL;
    if ((spkiLen <= 17) || ((size_t)(spkiLen + paramsLen) > sizeof(der))) {
        PRINT_ERR_MSG("SPKI of %d bytes does not fit the test buffer",
            spkiLen);
        err = 1;
    }
    if (err == 0) {
        /* In 30 82 LL LL 30 0b <11 byte OID>: 3 is the low byte of the outer
         * length, 5 the AlgorithmIdentifier length, 17 the end of the OID. */
        XMEMCPY(der, spki, 17);
        der[3] = (unsigned char)(der[3] + paramsLen);
        der[5] = (unsigned char)(der[5] + paramsLen);
        XMEMCPY(der + 17, params, (size_t)paramsLen);
        XMEMCPY(der + 17 + paramsLen, spki + 17, (size_t)(spkiLen - 17));
        p = der;
        *pkey = d2i_PUBKEY_ex(NULL, &p, (long)(spkiLen + paramsLen), wpLibCtx,
            NULL);
    }

    return err;
}

int test_rsa_pss_no_params(void *data)
{
    int err = 0;
    EVP_PKEY* wpKey = NULL;
    EVP_PKEY* osslKey = NULL;
    EVP_PKEY* wpPub = NULL;
    EVP_PKEY* varKey = NULL;
    const unsigned char* p;
    unsigned char* spki = NULL;
    static const unsigned char emptyParams[] = { 0x30, 0x00 };
    int spkiLen = 0;
    OSSL_PARAM params[2];
    char mdName[64] = "";
    int saltLen = 0;
    const char* mds[] = { "SHA256", "SHA384", "SHA512" };
    size_t i;
#if defined(WOLFSSL_PSS_SALT_LEN_DISCOVER) && \
    !defined(RSA_PSS_SALTLEN_AUTO_DIGEST_MAX)
    unsigned char msg[] = "Signed with a zero length salt";
    unsigned char sig[256];
    size_t sigLen = sizeof(sig);
#endif

    (void)data;

    PRINT_MSG("Decode PKCS#8 RSA-PSS key with no PSS parameters");
    p = rsa_pss_key_der_2048_pkcs8_noparams;
    wpKey = d2i_AutoPrivateKey_ex(NULL, &p,
        (long)sizeof(rsa_pss_key_der_2048_pkcs8_noparams), wpLibCtx, NULL);
    err = wpKey == NULL;
    if (err != 0) {
        PRINT_ERR_MSG("Failed to decode key with no PSS parameters");
    }
    if (err == 0) {
        p = rsa_pss_key_der_2048_pkcs8_noparams;
        osslKey = d2i_AutoPrivateKey_ex(NULL, &p,
            (long)sizeof(rsa_pss_key_der_2048_pkcs8_noparams), osslLibCtx,
            NULL);
        err = osslKey == NULL;
    }

    if (err == 0) {
        /* OpenSSL's own SubjectPublicKeyInfo for this key is the reference
         * encoding to decode and to compare against. */
        spkiLen = i2d_PUBKEY(osslKey, &spki);
        err = spkiLen <= 0;
    }
    if (err == 0) {
        PRINT_MSG("Decode SubjectPublicKeyInfo with no PSS parameters");
        p = spki;
        wpPub = d2i_PUBKEY_ex(NULL, &p, (long)spkiLen, wpLibCtx, NULL);
        err = wpPub == NULL;
    }

    if (err == 0) {
        PRINT_MSG("Unrestricted key reports the default digest");
        err = EVP_PKEY_get_utf8_string_param(wpPub,
            OSSL_PKEY_PARAM_DEFAULT_DIGEST, mdName, sizeof(mdName),
            NULL) != 1;
    }
    if ((err == 0) && (strcmp(mdName, "SHA256") != 0)) {
        PRINT_ERR_MSG("Default digest is %s, expected SHA256", mdName);
        err = 1;
    }

    if (err == 0) {
        PRINT_MSG("Unrestricted key reports no salt length");
        params[0] = OSSL_PARAM_construct_int(OSSL_PKEY_PARAM_RSA_PSS_SALTLEN,
            &saltLen);
        params[1] = OSSL_PARAM_construct_end();
        if ((EVP_PKEY_get_params(wpPub, params) == 1) &&
                OSSL_PARAM_modified(&params[0])) {
            PRINT_ERR_MSG("Salt length %d reported for unrestricted key",
                saltLen);
            err = 1;
        }
    }

    for (i = 0; (err == 0) && (i < sizeof(mds) / sizeof(mds[0])); i++) {
        PRINT_MSG("Sign and verify with an unrestricted key");
        err = test_rsa_pss_np_sign_verify(wpKey, wpLibCtx, wpKey, wpLibCtx,
            mds[i]);
        if (err == 0) {
            err = test_rsa_pss_np_sign_verify(wpKey, wpLibCtx, osslKey,
                osslLibCtx, mds[i]);
        }
        if (err == 0) {
            err = test_rsa_pss_np_sign_verify(osslKey, osslLibCtx, wpKey,
                wpLibCtx, mds[i]) != TEST_OSSL_PSS_DEFAULT_REFUSED;
        }
    }

#if defined(WOLFSSL_PSS_SALT_LEN_DISCOVER) && \
    !defined(RSA_PSS_SALTLEN_AUTO_DIGEST_MAX)
    if (err == 0) {
        PRINT_MSG("Verify finds the length of a salt shorter than the hash");
        err = test_digest_sign(osslKey, osslLibCtx, msg, sizeof(msg), "SHA256",
            NULL, sig, &sigLen, RSA_PKCS1_PSS_PADDING, 0);
    }
    if (err == 0) {
        err = test_digest_verify(wpKey, wpLibCtx, msg, sizeof(msg), "SHA256",
            NULL, sig, sigLen, 0, 0);
    }
#endif

    if (err == 0) {
        PRINT_MSG("Re-encode leaves the AlgorithmIdentifier unchanged");
        err = test_rsa_pss_np_encode(wpPub, 1, spki, spkiLen);
    }
    if (err == 0) {
        err = test_rsa_pss_np_encode(wpKey, 0,
            rsa_pss_key_der_2048_pkcs8_noparams,
            (int)sizeof(rsa_pss_key_der_2048_pkcs8_noparams));
    }

    if (err == 0) {
        PRINT_MSG("Empty PSS parameters restrict the key");
        err = test_rsa_pss_np_with_params(spki, spkiLen, emptyParams,
            (int)sizeof(emptyParams), &varKey);
    }
    if ((err == 0) && (varKey == NULL)) {
        PRINT_ERR_MSG("Key with empty PSS parameters was rejected");
        err = 1;
    }
    if (err == 0) {
        /* Restricted to the ASN.1 defaults: no provider default digest. */
        if (EVP_PKEY_get_utf8_string_param(varKey,
                OSSL_PKEY_PARAM_DEFAULT_DIGEST, mdName, sizeof(mdName),
                NULL) == 1) {
            PRINT_ERR_MSG("Empty PSS parameters left the key unrestricted");
            err = 1;
        }
    }

    if (err == 0) {
        PRINT_MSG("Restricted key still pins its digest");
        err = test_rsa_pss_np_restricted();
    }

    if (err == 0) {
        PRINT_MSG("Duplicated context keeps the salt length restriction");
        err = test_rsa_pss_np_dupctx();
    }

    OPENSSL_free(spki);
    EVP_PKEY_free(varKey);
    EVP_PKEY_free(wpPub);
    EVP_PKEY_free(osslKey);
    EVP_PKEY_free(wpKey);

    return err;
}

int test_rsa_sign_verify_x931(void *data)
{
    int err = 0;

    (void)data;

#ifndef HAVE_FIPS
    /* Use SHA-1 for MD and MGF1 MD. */
    err = test_rsa_sign_verify_pad(RSA_X931_PADDING, EVP_sha1(),
            EVP_sha1(), 0) == 1;
#endif
#ifdef WP_HAVE_SHA256
    if (err == 0) {
        /* Use SHA-256 for MD. */
        err = test_rsa_sign_verify_pad(RSA_X931_PADDING, EVP_sha256(),
                EVP_sha256(), 0) == 1;
    }
#endif
#ifdef WP_HAVE_SHA384
    if (err == 0) {
        /* Use SHA-384 for MD. */
        err = test_rsa_sign_verify_pad(RSA_X931_PADDING, EVP_sha384(),
                EVP_sha384(), 0) == 1;
    }
#endif
#ifdef WP_HAVE_SHA512
    if (err == 0) {
        /* Use SHA-512 for MD. */
        err = test_rsa_sign_verify_pad(RSA_X931_PADDING, EVP_sha512(),
                EVP_sha512(), 0) == 1;
    }
#endif

    return err;
}

#ifdef WP_HAVE_SHA256
/* Returns 1 when the signature verified, 0 when it did not and -1 when the
 * context could not be set up. */
static int test_rsa_verify_pkcs1_md(EVP_PKEY *pkey, const EVP_MD *md,
    const unsigned char *tbs, size_t tbsLen, const unsigned char *sig,
    size_t sigLen)
{
    int res = -1;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(wpLibCtx, pkey, NULL);

    if ((ctx != NULL) && (EVP_PKEY_verify_init(ctx) == 1) &&
            (EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING) == 1) &&
            ((md == NULL) || (EVP_PKEY_CTX_set_signature_md(ctx, md) == 1))) {
        res = EVP_PKEY_verify(ctx, sig, sigLen, tbs, tbsLen) == 1;
    }
    EVP_PKEY_CTX_free(ctx);

    return res;
}

/* EVP_PKEY_verify with signature_md=SHA-256 must require tbsLen == 32. */
int test_rsa_verify_md_len_mismatch(void *data)
{
    /* A DigestInfo that names SHA-256 around a 20-byte value. */
    static const unsigned char shortInfoHdr[] = {
        0x30, 0x25, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65,
        0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x14
    };
    static const struct {
        int sig;
        int useMd;
        size_t tbsLen;
        int expected;
    } rows[] = {
        { 0, 1,  32, 1 },
        { 2, 1,  20, 0 },
        { 0, 1,  31, 0 },
        { 0, 1,  33, 0 },
        { 0, 1, 150, 0 },
        { 1, 1,  32, 0 },
        { 1, 1, 150, 0 },
        { 1, 0, 150, 0 },
        { 1, 0, 200, 1 },
    };
    int err;
    int res;
    size_t i;
    EVP_PKEY *pkey;
    unsigned char msg[] = "wolfProvider";
    unsigned char buf[200];
    unsigned char shortInfo[sizeof(shortInfoHdr) + 20];
    unsigned char sigs[3][256];
    size_t sigLens[3] = { 256, 256, 256 };
    const unsigned char *p = rsa_key_der_2048;

    (void)data;

    pkey = d2i_PrivateKey(EVP_PKEY_RSA, NULL, &p, sizeof(rsa_key_der_2048));
    err = (pkey == NULL) || (RAND_bytes(buf, sizeof(buf)) == 0);
    /* buf starts with the SHA-256 digest that sig covers. */
    if (err == 0) {
        err = EVP_Digest(msg, sizeof(msg), buf, NULL, EVP_sha256(), NULL) != 1;
    }
    if (err == 0) {
        err = test_digest_sign(pkey, osslLibCtx, msg, sizeof(msg), "SHA256",
            NULL, sigs[0], &sigLens[0], RSA_PKCS1_PADDING, 0);
    }
    /* Signatures 1 and 2 name no digest: all of buf, then shortInfo. */
    if (err == 0) {
        err = test_pkey_sign(pkey, osslLibCtx, buf, sizeof(buf), sigs[1],
            &sigLens[1], RSA_PKCS1_PADDING, NULL, NULL);
    }
    if (err == 0) {
        memcpy(shortInfo, shortInfoHdr, sizeof(shortInfoHdr));
        memcpy(shortInfo + sizeof(shortInfoHdr), buf, 20);
        err = test_pkey_sign(pkey, osslLibCtx, shortInfo, sizeof(shortInfo),
            sigs[2], &sigLens[2], RSA_PKCS1_PADDING, NULL, NULL);
    }
    for (i = 0; (err == 0) && (i < sizeof(rows) / sizeof(*rows)); i++) {
        PRINT_MSG("sig=%d useMd=%d tbsLen=%zu", rows[i].sig, rows[i].useMd,
            rows[i].tbsLen);
        res = test_rsa_verify_pkcs1_md(pkey,
            rows[i].useMd ? EVP_sha256() : NULL, buf, rows[i].tbsLen,
            sigs[rows[i].sig], sigLens[rows[i].sig]);
        if (res != rows[i].expected) {
            PRINT_ERR_MSG("Row %zu gave %d, expected %d", i, res,
                rows[i].expected);
            err = 1;
        }
        ERR_clear_error();
    }

    EVP_PKEY_free(pkey);

    return err;
}
#endif /* WP_HAVE_SHA256 */

int test_rsa_verify_short_sig(void *data)
{
    int err;
    static const unsigned char sha256Prefix[] = {
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
        0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20
    };
    /* SHA-256 PKCS#1 v1.5 signature of msg by rsa_key_der_2048 starts 0x00. */
    unsigned char msg[] = { 0x00, 0x65 };
    unsigned char tbs[sizeof(sha256Prefix) + 32];
    unsigned char sig[256];
    unsigned char raw[256], recovered[256];
    size_t sigLen = sizeof(sig);
    const unsigned char *p = rsa_key_der_2048;
    OSSL_LIB_CTX *libCtxs[] = { osslLibCtx, wpLibCtx };
    EVP_PKEY *pkey = NULL;
    int i;

    (void)data;

    pkey = d2i_PrivateKey(EVP_PKEY_RSA, NULL, &p, sizeof(rsa_key_der_2048));
    err = pkey == NULL;
    if (err == 0) {
        memcpy(tbs, sha256Prefix, sizeof(sha256Prefix));
        err = EVP_Digest(msg, sizeof(msg), tbs + sizeof(sha256Prefix), NULL,
            EVP_sha256(), NULL) != 1;
    }
    if (err == 0) {
        err = test_digest_sign(pkey, osslLibCtx, msg, sizeof(msg), "SHA256",
            NULL, sig, &sigLen, RSA_PKCS1_PADDING, 0);
    }
    if (err == 0) {
        err = (sigLen != sizeof(sig)) || (sig[0] != 0x00);
    }
    if (err == 0) {
        EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(osslLibCtx, pkey, NULL);
        size_t len = sizeof(raw);

        err = (ctx == NULL) || (EVP_PKEY_verify_recover_init(ctx) != 1) ||
            (EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_NO_PADDING) <= 0) ||
            (EVP_PKEY_verify_recover(ctx, raw, &len, sig, sigLen) != 1) ||
            (len != sizeof(raw));
        EVP_PKEY_CTX_free(ctx);
    }
    for (i = 0; (err == 0) && (i < 2); i++) {
        /* No digest, DigestInfo as tbs, leading zero stripped (OpenPGP). */
        err = test_pkey_verify(pkey, libCtxs[i], tbs, sizeof(tbs), sig + 1,
            sigLen - 1, RSA_PKCS1_PADDING, NULL, NULL);
        if (err == 0) {
            sig[sigLen / 2] ^= 0x80;
            err = test_pkey_verify(pkey, libCtxs[i], tbs, sizeof(tbs),
                sig + 1, sigLen - 1, RSA_PKCS1_PADDING, NULL, NULL) != 1;
            sig[sigLen / 2] ^= 0x80;
        }
        /* With a digest the signature must be full length. */
        if (err == 0) {
            err = test_digest_verify(pkey, libCtxs[i], msg, sizeof(msg),
                "SHA256", NULL, sig, sigLen, RSA_PKCS1_PADDING, 0);
        }
        if (err == 0) {
            err = test_digest_verify(pkey, libCtxs[i], msg, sizeof(msg),
                "SHA256", NULL, sig + 1, sigLen - 1, RSA_PKCS1_PADDING,
                0) != 1;
        }
#ifdef TEST_RSA_X931_NO_PAD_SIG
        if (err == 0) {
            err = test_pkey_verify(pkey, libCtxs[i], raw, sizeof(raw), sig + 1,
                sigLen - 1, RSA_NO_PADDING, NULL, NULL);
        }
#endif
        if (err == 0) {
            EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(libCtxs[i], pkey,
                NULL);
            size_t len = sizeof(recovered);

            err = (ctx == NULL) || (EVP_PKEY_verify_recover_init(ctx) != 1) ||
                (EVP_PKEY_verify_recover(ctx, recovered, &len, sig + 1,
                    sigLen - 1) != 1) || (len != sizeof(tbs)) ||
                (memcmp(recovered, tbs, sizeof(tbs)) != 0);
#ifdef TEST_RSA_X931_NO_PAD_SIG
            if (err == 0) {
                len = sizeof(recovered);
                err = (EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_NO_PADDING) <= 0) ||
                    (EVP_PKEY_verify_recover(ctx, recovered, &len, sig + 1,
                        sigLen - 1) != 1) || (len != sizeof(raw)) ||
                    (memcmp(recovered, raw, sizeof(raw)) != 0);
            }
#endif
            if (err == 0) {
                len = sizeof(recovered);
                err = (EVP_PKEY_verify_recover_init(ctx) != 1) ||
                    (EVP_PKEY_CTX_set_signature_md(ctx, EVP_sha256()) <= 0) ||
                    (EVP_PKEY_verify_recover(ctx, recovered, &len, sig + 1,
                        sigLen - 1) > 0);
                ERR_clear_error();
            }
            EVP_PKEY_CTX_free(ctx);
        }
    }

    EVP_PKEY_free(pkey);
    return err;
}

static int test_rsa_enc_dec(const unsigned char *der, size_t derLen,
                            int padMode, const EVP_MD *rsaMd,
                            const EVP_MD *rsaMgf1Md)
{
    int err;
    int res;
    EVP_PKEY *pkey = NULL;
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    const RSA *rsaKey = NULL;
#else
    RSA *rsaKey = NULL;
#endif
    unsigned char *rsaEnc = NULL;
    size_t rsaEncLen = 0;
    size_t bufLen = 20;
    unsigned char *buf = NULL;

    PRINT_MSG("Load RSA key");
    pkey = d2i_PrivateKey(EVP_PKEY_RSA, NULL, &der, derLen);
    err = pkey == NULL;
    if (err == 0) {
        rsaKey = EVP_PKEY_get0_RSA(pkey);
        err = rsaKey == NULL;
    }
    if (err == 0) {
        rsaEncLen = RSA_size(rsaKey);
        rsaEnc = (unsigned char*)OPENSSL_zalloc(rsaEncLen);
        err = rsaEnc == NULL;
    }
    if (err == 0) {
        if (padMode == RSA_NO_PADDING) {
            bufLen = rsaEncLen;
        }
        buf = (unsigned char *)OPENSSL_zalloc(bufLen);
        err = buf == NULL;
    }
    if (err == 0) {
        err = RAND_bytes(buf, (int)bufLen) == 0;
    }
     if (err == 0 && padMode == RSA_NO_PADDING) {
        /* Set the MSB to 0 so there's no chance the number is too large for the
         * RSA modulus. */
        buf[0] = 0;
    }

    if (err == 0) {
        PRINT_MSG("Test encrypt/decrypt arbitrary data");
        PRINT_MSG("Encrypt with OpenSSL");
        err = test_pkey_enc(pkey, osslLibCtx, buf, bufLen, rsaEnc, rsaEncLen,
                            padMode, rsaMd, rsaMgf1Md);
    }
    if (err == 0) {
        PRINT_MSG("Decrypt with wolfprovider");
        err = test_pkey_dec(pkey, wpLibCtx, buf, bufLen, rsaEnc, rsaEncLen,
                            padMode, rsaMd, rsaMgf1Md);
    }
    if (err == 0) {
        PRINT_MSG("Decrypt bad cipher text with wolfprovider");
        rsaEnc[1] ^= 0x80;
        res = test_pkey_dec(pkey, wpLibCtx, buf, bufLen, rsaEnc, rsaEncLen,
                            padMode, rsaMd, rsaMgf1Md);
        if (res != 1)
            err = 1;
    }
    if (err == 0) {
        PRINT_MSG("Encrypt with wolfprovider");
        rsaEncLen = RSA_size(rsaKey);
        err = test_pkey_enc(pkey, wpLibCtx, buf, bufLen, rsaEnc, rsaEncLen,
                            padMode, rsaMd, rsaMgf1Md);
    }
    if (err == 0) {
        PRINT_MSG("Decrypt with OpenSSL");
        err = test_pkey_dec(pkey, osslLibCtx, buf, bufLen, rsaEnc, rsaEncLen,
                            padMode, rsaMd, rsaMgf1Md);
    }

    EVP_PKEY_free(pkey);

    if (rsaEnc)
        OPENSSL_free(rsaEnc);
    if (buf)
        OPENSSL_free(buf);

    return err;
}

/* FIPS 186-5 modules refuse 1024-bit keys, for decryption as well. */
#ifdef WC_FIPS_186_5_PLUS
    #define TEST_RSA_ENC_DEC_KEY_DER rsa_key_der_2048
#else
    #define TEST_RSA_ENC_DEC_KEY_DER rsa_key_der_1024
#endif

int test_rsa_enc_dec_pkcs1(void *data)
{
    int err = 0;

    (void)data;

    if (!noKeyLimits) {
        PRINT_MSG("Check that private decrypt fails with invalid key size.");
        err = test_rsa_enc_dec(rsa_key_der_256, sizeof(rsa_key_der_256),
                               RSA_PKCS1_PADDING, NULL, NULL) != 1;
    }
    if (err == 0) {
        PRINT_MSG("Check that private decrypt works with valid key size.");
        err = test_rsa_enc_dec(TEST_RSA_ENC_DEC_KEY_DER,
                               sizeof(TEST_RSA_ENC_DEC_KEY_DER),
                               RSA_PKCS1_PADDING, NULL, NULL);
    }

    return err;
}

int test_rsa_enc_dec_nopad(void *data)
{
    int err = 0;

    (void)data;

    if (!noKeyLimits) {
        PRINT_MSG("Check that private decrypt fails with invalid key size.");
        err = test_rsa_enc_dec(rsa_key_der_256, sizeof(rsa_key_der_256),
        RSA_NO_PADDING, NULL, NULL) != 1;
    }
    if (err == 0) {
        PRINT_MSG("Check that private decrypt works with valid key size.");
        err = test_rsa_enc_dec(rsa_key_der_2048, sizeof(rsa_key_der_2048),
        RSA_NO_PADDING, NULL, NULL);
    }

    return err;
}

int test_rsa_enc_dec_oaep(void *data)
{
    int err = 0;

    (void)data;

    /* Use SHA-1 for MD and MGF1 MD. */
    err = test_rsa_enc_dec(TEST_RSA_ENC_DEC_KEY_DER,
                           sizeof(TEST_RSA_ENC_DEC_KEY_DER),
                           RSA_PKCS1_OAEP_PADDING, EVP_sha1(), EVP_sha1()) == 1;
#ifdef WP_HAVE_SHA256
    if (err == 0) {
        /* Use SHA-256 for MD and MGF1 MD. */
        err = test_rsa_enc_dec(TEST_RSA_ENC_DEC_KEY_DER,
                               sizeof(TEST_RSA_ENC_DEC_KEY_DER),
                               RSA_PKCS1_OAEP_PADDING, EVP_sha256(),
                               EVP_sha256()) == 1;
    }
#endif
#ifdef WP_HAVE_SHA384
    if (err == 0) {
        /* Use SHA-384 for MD and SHA-512 for MGF1 MD. */
        err = test_rsa_enc_dec(TEST_RSA_ENC_DEC_KEY_DER,
                               sizeof(TEST_RSA_ENC_DEC_KEY_DER),
                               RSA_PKCS1_OAEP_PADDING, EVP_sha384(),
                               EVP_sha512()) == 1;
    }
#endif

    return err;
}

int test_rsa_pkey_keygen(void *data)
{
    int err;
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *pkey = NULL;
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    const RSA *rsaKey = NULL;
#else
    RSA *rsaKey = NULL;
#endif
    BIGNUM *eCmd = NULL;
    BIGNUM *n = NULL;
    BIGNUM *eKey = NULL;
#if defined(HAVE_FIPS) || defined(HAVE_FIPS_VERSION) || \
    (defined(RSA_MIN_SIZE) && RSA_MIN_SIZE >= 2048)
    /* Generating a 3072-bit key is slow, so only do it if we have to because
     * we're using wolfCrypt FIPS. Can't do 2048 because that's the default. */
    const int newKeySize = 3072;
    const int badKeyGenSizes[] = {512, 1024};
    /* FIPS 186 requires the RSA public exponent >= 65537; e=3 is rejected. */
    const long newKeyExp = 65537;
    const long altGoodExp = 65539;
    const long badKeyGenExps[] = {3, 65535};
    const int numBadExps = sizeof(badKeyGenExps) / sizeof(*badKeyGenExps);
#else
    const int newKeySize = 1024;
    const int badKeyGenSizes[] = {256};
    const long newKeyExp = 3;
    const long altGoodExp = 17;
    const long badKeyGenExps[] = {0};
    const int numBadExps = 0;
#endif /* HAVE_FIPS || HAVE_FIPS_VERSION */
    const int numBad = sizeof(badKeyGenSizes) / sizeof(*badKeyGenSizes);
    int i = 0;
    int j = 0;
    BIGNUM *altE = NULL;
    BIGNUM *badE = NULL;
    EVP_PKEY *altPkey = NULL;
    EVP_PKEY *badPkey = NULL;

    (void)data;
    (void)rsa_key_der_256;
    (void)rsa_key_der_1024;

    err = (ctx = EVP_PKEY_CTX_new_from_name(wpLibCtx, "RSA", NULL)) == NULL;
    if (err == 0) {
        err = EVP_PKEY_keygen_init(ctx) != 1;
    }
    if (err == 0) {
        PRINT_MSG("Change the key size w/ ctrl command");
        err = EVP_PKEY_CTX_ctrl(ctx, EVP_PKEY_RSA, EVP_PKEY_OP_KEYGEN,
                                EVP_PKEY_CTRL_RSA_KEYGEN_BITS, newKeySize,
                                NULL) <= 0;
    }
    if (err == 0) {
        err = (eCmd = BN_new()) == NULL;
    }
    if (err == 0) {
        err = BN_set_word(eCmd, newKeyExp) != 1;
    }
    if (err == 0) {
        PRINT_MSG("Change the public exponent w/ ctrl command");
        err = EVP_PKEY_CTX_ctrl(ctx, EVP_PKEY_RSA, EVP_PKEY_OP_KEYGEN,
                                EVP_PKEY_CTRL_RSA_KEYGEN_PUBEXP, 0, eCmd) <= 0;
    }
    if (err == 0) {
        PRINT_MSG("Generate RSA key w/ new parameters");
        err = EVP_PKEY_keygen(ctx, &pkey) != 1;
    }
    if (err == 0) {
        rsaKey = EVP_PKEY_get0_RSA(pkey);
        err = rsaKey == NULL;
    }
    if (err == 0) {
        PRINT_MSG("Verify new parameters were used");
        RSA_get0_key(rsaKey, (const BIGNUM **)&n, (const BIGNUM **)&eKey, NULL);
        err = BN_num_bits(n) != newKeySize;
    }
    if (err == 0) {
        err = BN_cmp(eCmd, eKey) != 0;
    }

    if (err == 0) {
        PRINT_MSG("Generate RSA key w/ alternate valid public exponent");
        err = (altE = BN_new()) == NULL;
    }
    if (err == 0) {
        err = BN_set_word(altE, altGoodExp) != 1;
    }
    if (err == 0) {
        err = EVP_PKEY_CTX_ctrl(ctx, EVP_PKEY_RSA, EVP_PKEY_OP_KEYGEN,
                                EVP_PKEY_CTRL_RSA_KEYGEN_PUBEXP, 0, altE) <= 0;
    }
    if (err == 0) {
        err = EVP_PKEY_keygen(ctx, &altPkey) != 1;
    }

    if ((err == 0) && (!noKeyLimits)) {
        PRINT_MSG("Check that ctrl commands to set invalid key gen size fail");
        for (; i < numBad && err != 1; ++i) {
            err = EVP_PKEY_CTX_ctrl(ctx, EVP_PKEY_RSA, EVP_PKEY_OP_KEYGEN,
                                    EVP_PKEY_CTRL_RSA_KEYGEN_BITS,
                                    badKeyGenSizes[i], NULL) == 1;
        }
    }

    if ((err == 0) && (!noKeyLimits)) {
        PRINT_MSG("Check that generating a key w/ invalid public exponent fails");
        for (; j < numBadExps && err != 1; ++j) {
            err = (badE = BN_new()) == NULL;
            if (err == 0) {
                err = BN_set_word(badE, badKeyGenExps[j]) != 1;
            }
            if (err == 0) {
                err = EVP_PKEY_CTX_ctrl(ctx, EVP_PKEY_RSA, EVP_PKEY_OP_KEYGEN,
                                        EVP_PKEY_CTRL_RSA_KEYGEN_PUBEXP, 0,
                                        badE) <= 0;
            }
            if (err == 0) {
                err = EVP_PKEY_keygen(ctx, &badPkey) == 1;
            }
            EVP_PKEY_free(badPkey);
            badPkey = NULL;
            BN_free(badE);
            badE = NULL;
        }
    }

    BN_free(eCmd);
    BN_free(altE);
    BN_free(badE);
    EVP_PKEY_free(altPkey);
    EVP_PKEY_free(badPkey);
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(ctx);

    return err;
}

int test_rsa_get_params(void *data)
{
    int err;
    EVP_PKEY *pkey = NULL;
    unsigned char n[2048 / 8];
    unsigned char e[2048 / 8];
    OSSL_PARAM params[3];
    EVP_PKEY_CTX *ctx = NULL;
    BIGNUM *eCmd = NULL;
    BIGNUM *eRet = NULL;
    const int newKeySize = 2048;
#if defined(HAVE_FIPS) || defined(HAVE_FIPS_VERSION) || \
    (defined(RSA_MIN_SIZE) && RSA_MIN_SIZE >= 2048)
    /* FIPS 186 requires the RSA public exponent >= 65537; e=3 is rejected. */
    const long newKeyExp = 65537;
#else
    const long newKeyExp = 3;
#endif
    (void)data;

    err = (ctx = EVP_PKEY_CTX_new_from_name(wpLibCtx, "RSA", NULL)) == NULL;
    if (err == 0) {
        err = EVP_PKEY_keygen_init(ctx) != 1;
    }
    if (err == 0) {
        PRINT_MSG("Change the key size w/ ctrl command");
        err = EVP_PKEY_CTX_ctrl(ctx, EVP_PKEY_RSA, EVP_PKEY_OP_KEYGEN,
                                EVP_PKEY_CTRL_RSA_KEYGEN_BITS, newKeySize,
                                NULL) <= 0;
    }
    if (err == 0) {
        err = (eCmd = BN_new()) == NULL;
    }
    if (err == 0) {
        err = BN_set_word(eCmd, newKeyExp) != 1;
    }
    if (err == 0) {
        PRINT_MSG("Change the public exponent w/ ctrl command");
        err = EVP_PKEY_CTX_ctrl(ctx, EVP_PKEY_RSA, EVP_PKEY_OP_KEYGEN,
                                EVP_PKEY_CTRL_RSA_KEYGEN_PUBEXP, 0, eCmd) <= 0;
    }
    if (err == 0) {
        PRINT_MSG("Generate RSA key w/ new parameters");
        err = EVP_PKEY_keygen(ctx, &pkey) != 1;
    }
    if (pkey == NULL) {
        err = 1;
    }
    if (err == 0) {
        memset(e, 0, sizeof(e));
        memset(n, 0, sizeof(n));
        params[0] = OSSL_PARAM_construct_BN(OSSL_PKEY_PARAM_RSA_N, n, sizeof(n));
        params[1] = OSSL_PARAM_construct_BN(OSSL_PKEY_PARAM_RSA_E, e, sizeof(e));
        params[2] = OSSL_PARAM_construct_end();

        PRINT_MSG("Getting RSA params");

        if (EVP_PKEY_get_params(pkey, params) != 1) {
            err = 1;
        }
    }
    /* Check return sizes, then verify e matches the one we set */
    if (err == 0) {
        if ((params[0].return_size != (size_t)(newKeySize / 8)) ||
            (params[1].return_size != (size_t)BN_num_bytes(eCmd))) {
            err = 1;
        }
    }
    if (err == 0) {
        eRet = BN_bin2bn(e, (int)params[1].return_size, NULL);
        if (eRet == NULL) {
            err = 1;
        }
    }
    if (err == 0) {
        err = BN_cmp((const BIGNUM *)eCmd, (const BIGNUM *)eRet);
    }

    BN_free(eCmd);
    BN_free(eRet);
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(ctx);
    return err;
}

int test_rsa_pkey_invalid_key_size(void *data) {
    int err;
    EVP_PKEY *pkey = NULL;
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    const RSA *rsa = NULL;
#else
    RSA *rsa = NULL;
#endif
#if defined(HAVE_FIPS) || defined(HAVE_FIPS_VERSION)
    const unsigned char *p = rsa_key_der_1024;
    size_t pSize = sizeof(rsa_key_der_1024);
#else
    const unsigned char *p = rsa_key_der_256;
    size_t pSize = sizeof(rsa_key_der_256);
#endif /* HAVE_FIPS || HAVE_FIPS_VERSION */
    unsigned char *rsaSig = NULL;
    size_t rsaSigLen = 0;
    unsigned char buf[20];

    (void)data;
    (void)rsa_key_der_256;
    (void)rsa_key_der_1024;

    pkey = d2i_PrivateKey(EVP_PKEY_RSA, NULL, &p, pSize);
    err = pkey == NULL;
    if (err == 0) {
        rsa = EVP_PKEY_get0_RSA(pkey);
        err = rsa == NULL;
    }
    if (err == 0) {
        rsaSigLen = RSA_size(rsa);
        rsaSig = (unsigned char*)OPENSSL_malloc(rsaSigLen);
        err = rsaSig == NULL;
    }
    if (err == 0) {
        err = RAND_bytes(buf, sizeof(buf)) == 0;
    }

    if ((err == 0) && (!noKeyLimits)) {
        PRINT_MSG("Check that signing with an invalid key size fails.");
        err = test_pkey_sign(pkey, wpLibCtx, buf, sizeof(buf), rsaSig,
            &rsaSigLen, 0, NULL, NULL) == 0;
    }

#if defined(HAVE_FIPS) || defined(HAVE_FIPS_VERSION)
    if (err == 0) {
        PRINT_MSG("Sign with OpenSSL and verify with wolfProvider using a "
            "1024-bit key.");
        err = test_pkey_sign(pkey, osslLibCtx, buf, sizeof(buf), rsaSig,
            &rsaSigLen, 0, NULL, NULL);
    }
#ifdef WC_FIPS_186_5_PLUS
    if (err == 0) {
        PRINT_MSG("Verify with OpenSSL.");
        err = test_pkey_verify(pkey, osslLibCtx, buf, sizeof(buf), rsaSig,
            rsaSigLen, 0, NULL, NULL);
    }
#endif
    if (err == 0) {
        err = test_pkey_verify(pkey, wpLibCtx, buf, sizeof(buf), rsaSig,
            rsaSigLen, 0, NULL, NULL);
    #ifdef WC_FIPS_186_5_PLUS
        /* Legacy verification is allowed by FIPS 186-4 modules only. */
        err = err != 1;
    #endif
    }
#ifdef WC_FIPS_186_5_PLUS
    if (err == 0) {
        PRINT_MSG("Encrypt and decrypt with OpenSSL using a 1024-bit key.");
        rsaSigLen = RSA_size(rsa);
        err = test_pkey_enc(pkey, osslLibCtx, buf, sizeof(buf), rsaSig,
            rsaSigLen, RSA_PKCS1_PADDING, NULL, NULL);
    }
    if (err == 0) {
        err = test_pkey_dec(pkey, osslLibCtx, buf, sizeof(buf), rsaSig,
            rsaSigLen, RSA_PKCS1_PADDING, NULL, NULL);
    }
    if (err == 0) {
        PRINT_MSG("Check that wolfProvider refuses to decrypt it.");
        err = test_pkey_dec(pkey, wpLibCtx, buf, sizeof(buf), rsaSig,
            rsaSigLen, RSA_PKCS1_PADDING, NULL, NULL) != 1;
    }
#endif
#endif /* HAVE_FIPS || HAVE_FIPS_VERSION */

    EVP_PKEY_free(pkey);
    if (rsaSig != NULL)
        OPENSSL_free(rsaSig);

    return err;
}

int test_rsa_load_key(void* data)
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

    PRINT_MSG("Open RSA private key");
    ctx = OSSL_STORE_open_ex(CERTS_DIR "/server-key.pem", wpLibCtx, NULL, NULL,
        NULL, params, NULL, NULL);
    err = ctx == NULL;
    if (err == 0) {
        PRINT_MSG("Load RSA private key");
        info = OSSL_STORE_load(ctx);
        err = info == NULL;
    }
    if (err == 0) {
        PRINT_MSG("Get RSA private key as an EVP_PKEY");
        pkey = OSSL_STORE_INFO_get1_PKEY(info);
        err = pkey == NULL;
    }

    EVP_PKEY_free(pkey);
    OSSL_STORE_INFO_free(info);
    OSSL_STORE_close(ctx);
    return err;
}

int test_rsa_load_cert(void* data)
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

    PRINT_MSG("Open certificate with RSA public key");
    ctx = OSSL_STORE_open_ex(CERTS_DIR "/server-cert.pem", wpLibCtx, NULL, NULL,
        NULL, params, NULL, NULL);
    err = ctx == NULL;
    if (err == 0) {
        PRINT_MSG("Load certificate with RSA public key");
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

/**
 * Load the RSA private key from the file store with a caller property query.
 *
 * @param [in] props  Property query passed as OSSL_STORE_PARAM_PROPERTIES.
 * @return  1 when a key was loaded, 0 otherwise.
 */
static int test_rsa_store_load_props(const char* props)
{
    int loaded = 0;
    OSSL_PARAM params[2];
    OSSL_STORE_CTX* ctx = NULL;
    OSSL_STORE_INFO* info = NULL;
    EVP_PKEY* pkey = NULL;

    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_STORE_PARAM_PROPERTIES,
        (char *)props, 0);
    params[1] = OSSL_PARAM_construct_end();

    ctx = OSSL_STORE_open_ex(CERTS_DIR "/server-key.pem", wpLibCtx, NULL, NULL,
        NULL, params, NULL, NULL);
    if (ctx != NULL) {
        info = OSSL_STORE_load(ctx);
    }
    if (info != NULL) {
        pkey = OSSL_STORE_INFO_get1_PKEY(info);
        loaded = pkey != NULL;
    }

    EVP_PKEY_free(pkey);
    OSSL_STORE_INFO_free(info);
    OSSL_STORE_close(ctx);
    return loaded;
}

int test_rsa_load_key_prop_query(void* data)
{
    int err = 0;

    (void)data;

    PRINT_MSG("Load RSA private key within the wolfProvider boundary");
    if (!test_rsa_store_load_props("provider=wolfprov")) {
        PRINT_ERR_MSG("Store load with provider=wolfprov failed");
        err = 1;
    }

    if (err == 0) {
        PRINT_MSG("Load RSA private key with an empty property query");
        if (!test_rsa_store_load_props("")) {
            PRINT_ERR_MSG("Store load with an empty property query failed");
            err = 1;
        }
    }

    if (err == 0) {
        PRINT_MSG("Load RSA private key with an optional provider clause");
        if (!test_rsa_store_load_props("?provider=wp_no_such_provider")) {
            PRINT_ERR_MSG("Store load with an optional clause failed");
            err = 1;
        }
    }

    if (err == 0) {
        PRINT_MSG("Load RSA private key with an unavailable provider");
        if (test_rsa_store_load_props("provider=wp_no_such_provider")) {
            PRINT_ERR_MSG("Store load ignored the caller's property query");
            err = 1;
        }
    }

    return err;
}

int test_rsa_fromdata(void* data)
{
    (void)data;
    int err = 0;
    EVP_PKEY_CTX *ctx_wolf = NULL;
    EVP_PKEY_CTX *ctx_ossl = NULL;

    PRINT_MSG("Testing EVP_PKEY_fromdata");

    ctx_wolf = EVP_PKEY_CTX_new_from_name(wpLibCtx, "RSA", NULL);
    ctx_ossl = EVP_PKEY_CTX_new_from_name(osslLibCtx, "RSA", NULL);
    if (ctx_wolf == NULL || ctx_ossl == NULL) {
        err = 1;
    }

    if (err == 0) {
        /* EVP_PKEY_fromdata_init returns 1 on success */
        err |= EVP_PKEY_fromdata_init(ctx_wolf) != 1;
        err |= EVP_PKEY_fromdata_init(ctx_ossl) != 1;
    }

    if (err == 0) {
        EVP_PKEY *pkey_wolf = NULL;
        EVP_PKEY *pkey_ossl = NULL;

        /* Permutations of the selection field to test */
        static const int selections[] = {
            EVP_PKEY_KEYPAIR,
            EVP_PKEY_PUBLIC_KEY,
#ifdef EVP_PKEY_PRIVATE_KEY
            EVP_PKEY_PRIVATE_KEY, /* added in 3.0.12 and 3.1.4 */
#endif
            EVP_PKEY_KEY_PARAMETERS,
        };

        /* Parameter data fields */
        unsigned long rsa_n = 0xbc747fc5;
        unsigned long rsa_e = 0x10001;
        unsigned long rsa_d = 0x7b133399;
#if OPENSSL_VERSION_NUMBER >= 0x30200010L
        unsigned long rsa_p = 0x397;
        unsigned long rsa_q = 0x3a9;
#endif
        const char *foo = "some string";
        size_t foo_l = strlen(foo);
        const char bar[] = "some other string";

        /* Permutations of the params field to test */
        OSSL_PARAM params_none[] = {
            OSSL_PARAM_END
        };
        OSSL_PARAM params_n[] = {
            OSSL_PARAM_ulong("n", &rsa_n),
            OSSL_PARAM_END
        };
        OSSL_PARAM params_e[] = {
            OSSL_PARAM_ulong("e", &rsa_e),
            OSSL_PARAM_END
        };
        OSSL_PARAM params_d[] = {
            OSSL_PARAM_ulong("d", &rsa_d),
            OSSL_PARAM_END
        };
        OSSL_PARAM params_ne[] = {
            OSSL_PARAM_ulong("n", &rsa_n),
            OSSL_PARAM_ulong("e", &rsa_e),
            OSSL_PARAM_END
        };
        OSSL_PARAM params_nd[] = {
            OSSL_PARAM_ulong("n", &rsa_n),
            OSSL_PARAM_ulong("d", &rsa_d),
            OSSL_PARAM_END
        };
        OSSL_PARAM params_ed[] = {
            OSSL_PARAM_ulong("e", &rsa_e),
            OSSL_PARAM_ulong("d", &rsa_d),
            OSSL_PARAM_END
        };
        OSSL_PARAM params_ned[] = {
            OSSL_PARAM_ulong("n", &rsa_n),
            OSSL_PARAM_ulong("e", &rsa_e),
            OSSL_PARAM_ulong("d", &rsa_d),
            OSSL_PARAM_END
        };
        OSSL_PARAM params_extra_ulong[] = {
            OSSL_PARAM_ulong("n", &rsa_n),
            OSSL_PARAM_ulong("e", &rsa_e),
            OSSL_PARAM_ulong("d", &rsa_d),
            OSSL_PARAM_ulong("asdf", &rsa_d),
            OSSL_PARAM_END
        };
        OSSL_PARAM params_extra_str[] = {
            OSSL_PARAM_ulong("n", &rsa_n),
            OSSL_PARAM_ulong("e", &rsa_e),
            OSSL_PARAM_ulong("d", &rsa_d),
            { "foo", OSSL_PARAM_UTF8_PTR, &foo, foo_l, 0 },
            { "bar", OSSL_PARAM_UTF8_STRING, (void *)&bar, sizeof(bar) - 1, 0 },
            OSSL_PARAM_END
        };
#if OPENSSL_VERSION_NUMBER >= 0x30200010L
        OSSL_PARAM params_null[] = {
            OSSL_PARAM_ulong("n", NULL),
            OSSL_PARAM_ulong("e", NULL),
            OSSL_PARAM_ulong("d", NULL),
            { "foo", OSSL_PARAM_UTF8_PTR, NULL, foo_l, 0 },
            { "bar", OSSL_PARAM_UTF8_STRING, NULL, sizeof(bar) - 1, 0 },
            OSSL_PARAM_END
        };
        OSSL_PARAM params_nedpq[] = {
            OSSL_PARAM_ulong("n", &rsa_n),
            OSSL_PARAM_ulong("e", &rsa_e),
            OSSL_PARAM_ulong("d", &rsa_d),
            OSSL_PARAM_ulong("rsa-factor1", &rsa_p),
            OSSL_PARAM_ulong("rsa-factor2", &rsa_q),
            OSSL_PARAM_END
        };
        OSSL_PARAM params_nepq_null[] = {
            OSSL_PARAM_ulong("n", &rsa_n),
            OSSL_PARAM_ulong("e", &rsa_e),
            OSSL_PARAM_ulong("d", NULL),
            OSSL_PARAM_ulong("rsa-factor1", &rsa_p),
            OSSL_PARAM_ulong("rsa-factor2", &rsa_q),
            OSSL_PARAM_END
        };
        OSSL_PARAM params_nedq_null[] = {
            OSSL_PARAM_ulong("n", &rsa_n),
            OSSL_PARAM_ulong("e", &rsa_e),
            OSSL_PARAM_ulong("d", &rsa_d),
            OSSL_PARAM_ulong("rsa-factor1", NULL),
            OSSL_PARAM_ulong("rsa-factor2", &rsa_q),
            OSSL_PARAM_END
        };
#endif /* OPENSSL_VERSION_NUMBER >= 3.2.1 */
        OSSL_PARAM* params_table[] = {
            params_none,
            params_n,
            params_e,
            params_d,
            params_ne,
            params_nd,
            params_ed,
            params_ned,
            params_extra_ulong,
            params_extra_str,
#if OPENSSL_VERSION_NUMBER >= 0x30200010L
            params_null,
            params_nedpq,
            params_nepq_null,
            params_nedq_null,
#endif /* OPENSSL_VERSION_NUMBER >= 3.2.1 */
        };

        for (unsigned i = 0; i < ARRAY_SIZE(selections); i++) {
            for (unsigned j = 0; j < ARRAY_SIZE(params_table); j++) {
                int status_wolf = EVP_PKEY_fromdata(ctx_wolf, &pkey_wolf,
                                    selections[i], &params_table[j][0]);
                int status_ossl = EVP_PKEY_fromdata(ctx_ossl, &pkey_ossl,
                                    selections[i], &params_table[j][0]);

                if (status_wolf != status_ossl) {
                    PRINT_MSG("EVP_PKEY_fromdata (wolf=%d) and (ossl=%d) status "
                              "mismatch for selection %d (0x%08X) and params %d",
                                status_wolf, status_ossl, i, selections[i], j); 
                    err = 1;
                }
                else if (status_wolf == 1) {
                    PRINT_MSG("EVP_PKEY_fromdata (wolf) succeeded for "
                              "selection %d (0x%08X) and params %d",
                                i, selections[i], j);

                    if (EVP_PKEY_cmp(pkey_wolf, pkey_ossl) != 1) {
                        PRINT_MSG("EVP_PKEY_cmp failed for selection %d "
                                  "(0x%08X)", i, selections[i]);
                        err = 1;
                    }
                    if (EVP_PKEY_cmp_parameters(pkey_wolf, pkey_ossl) != 1) {
                        PRINT_MSG("EVP_PKEY_cmp_parameters failed for "
                                  "selection %d (0x%08X)", i, selections[i]);
                        err = 1;
                    }
                }

                EVP_PKEY_free(pkey_wolf);
                EVP_PKEY_free(pkey_ossl);
                pkey_wolf = NULL;
                pkey_ossl = NULL;
            }
        }
    }

    EVP_PKEY_CTX_free(ctx_wolf);
    EVP_PKEY_CTX_free(ctx_ossl);
    return err;
}

/* Pass an oversize OSSL_PARAM (>1024 bytes) for the N component to
 * EVP_PKEY_fromdata so wp_mp_read_unsigned_bin_le (wp_params.c) hits its
 * size-guard branch. Expect failure rather than the stack buffer overflow
 * that would happen without the guard. */
int test_rsa_fromdata_oversize(void* data)
{
    int err = 0;
    EVP_PKEY_CTX *ctx_wolf = NULL;
    EVP_PKEY *pkey_wolf = NULL;
    unsigned char n_oversize[2048];
    unsigned char e_buf[3] = { 0x01, 0x00, 0x01 };
    OSSL_PARAM params[3];
    int status;

    (void)data;
    memset(n_oversize, 0xAA, sizeof(n_oversize));

    PRINT_MSG("Testing EVP_PKEY_fromdata with oversize RSA n component");

    ctx_wolf = EVP_PKEY_CTX_new_from_name(wpLibCtx, "RSA", NULL);
    if (ctx_wolf == NULL) {
        err = 1;
    }

    if (err == 0) {
        err |= EVP_PKEY_fromdata_init(ctx_wolf) != 1;
    }

    if (err == 0) {
        params[0] = OSSL_PARAM_construct_BN(OSSL_PKEY_PARAM_RSA_N,
                                            n_oversize, sizeof(n_oversize));
        params[1] = OSSL_PARAM_construct_BN(OSSL_PKEY_PARAM_RSA_E,
                                            e_buf, sizeof(e_buf));
        params[2] = OSSL_PARAM_construct_end();

        status = EVP_PKEY_fromdata(ctx_wolf, &pkey_wolf, EVP_PKEY_PUBLIC_KEY,
                                   params);
        if (status == 1) {
            PRINT_MSG("EVP_PKEY_fromdata unexpectedly succeeded with 2048-byte"
                      " n");
            err = 1;
        }
        EVP_PKEY_free(pkey_wolf);
    }

    EVP_PKEY_CTX_free(ctx_wolf);
    return err;
}

static int test_rsa_decode_pkcs8_old(void)
{
    int err = 0;
    PKCS8_PRIV_KEY_INFO* p8inf = NULL;
    const unsigned char *p = NULL;
    int len = 0;
    EVP_PKEY* pkey1 = NULL;
    const RSA* rsakey1 = NULL;
    EVP_PKEY* pkey2 = NULL;
    const RSA* rsakey2 = NULL;

    p = rsa_key_der_2048_pkcs8;
    len = sizeof(rsa_key_der_2048_pkcs8);
    p8inf = d2i_PKCS8_PRIV_KEY_INFO(NULL, (const unsigned char **)&p, len);
    err = p8inf == NULL;

    if (err == 0) {
        PRINT_MSG("Decode with OpenSSL and Wolfprovider");
        pkey1 = EVP_PKCS82PKEY_ex(p8inf, osslLibCtx, NULL);
        pkey2 = EVP_PKCS82PKEY_ex(p8inf, wpLibCtx, NULL);
        PKCS8_PRIV_KEY_INFO_free(p8inf);
        err = (pkey1 == NULL || pkey2 == NULL);
    }

    /* Pull an old style RSA structure from the decoded pkey */
    if (err == 0) {
        rsakey1 = EVP_PKEY_get0_RSA(pkey1);
        rsakey2 = EVP_PKEY_get0_RSA(pkey2);
        err = rsakey1 == NULL || rsakey2 == NULL;
    }

    /* Compare the two RSA keys */
    if (err == 0) {
        const BIGNUM *n1, *n2;
        const BIGNUM *e1, *e2;
        const BIGNUM *d1, *d2;
        PRINT_MSG("Compare OpenSSL and Wolfprovider RSA keys");
        RSA_get0_key(rsakey1,
            (const BIGNUM **)&n1,
            (const BIGNUM **)&e1,
            (const BIGNUM **)&d1);
        RSA_get0_key(rsakey2,
            (const BIGNUM **)&n2,
            (const BIGNUM **)&e2,
            (const BIGNUM **)&d2);
        err = (BN_cmp(n1, n2) != 0 ||
               BN_cmp(e1, e2) != 0 ||
               BN_cmp(d1, d2) != 0);
    }

    /* Compare RSA factors */
    if (err == 0) {
        const BIGNUM *p1, *p2;
        const BIGNUM *q1, *q2;
        RSA_get0_factors(rsakey1,
            (const BIGNUM **)&p1,
            (const BIGNUM **)&q1);
        RSA_get0_factors(rsakey2,
            (const BIGNUM **)&p2,
            (const BIGNUM **)&q2);
        err = (BN_cmp(p1, p2) != 0 || BN_cmp(q1, q2) != 0);
    }

    if (err == 0) {
        err = (RSA_get_multi_prime_extra_count(rsakey1) !=
            RSA_get_multi_prime_extra_count(rsakey2));
    }

    if (err == 0) {
        int pnum = RSA_get_multi_prime_extra_count(rsakey1);
        BIGNUM **primes1 = malloc(sizeof(BIGNUM *) * pnum);
        BIGNUM **primes2 = malloc(sizeof(BIGNUM *) * pnum);
        if (primes1 == NULL || primes2 == NULL) {
            err = 1;
        }
        if (err == 0) {
            for (int i = 0; i < pnum; i++) {
                primes1[i] = BN_new();
                primes2[i] = BN_new();
                if (primes1[i] == NULL || primes2[i] == NULL) {
                    err = 1;
                    break;
                }
            }
        }
        if (err == 0) {
            RSA_get0_multi_prime_factors(rsakey1, (const BIGNUM**)primes1);
            RSA_get0_multi_prime_factors(rsakey2, (const BIGNUM**)primes2);
            for (int i = 0; i < pnum; i++) {
                err = (BN_cmp(primes1[i], primes2[i]) != 0);
                if (err != 0) {
                    break;
                }
            }
        }
        if (primes1 != NULL && primes2 != NULL) {
            for (int i = 0; i < pnum; i++) {
                if (primes1[i] != NULL) {
                    BN_free(primes1[i]);
                }
                if (primes2[i] != NULL) {
                    BN_free(primes2[i]);
                }
            }
            free(primes1);
            free(primes2);
        }
    }

    if (err == 0) {
        const BIGNUM *p1, *p2;
        const BIGNUM *q1, *q2;
        const BIGNUM *d1, *d2;
        RSA_get0_crt_params(rsakey1, (const BIGNUM **)&p1, (const BIGNUM **)&q1,
            (const BIGNUM **)&d1);
        RSA_get0_crt_params(rsakey2, (const BIGNUM **)&p2, (const BIGNUM **)&q2,
            (const BIGNUM **)&d2);
        err = (BN_cmp(p1, p2) != 0 ||
               BN_cmp(q1, q2) != 0 ||
               BN_cmp(d1, d2) != 0);
    }

    if (err == 0) {
        int pnum = RSA_get_multi_prime_extra_count(rsakey1);
        BIGNUM **exps1 = malloc(sizeof(BIGNUM *) * pnum);
        BIGNUM **exps2 = malloc(sizeof(BIGNUM *) * pnum);
        BIGNUM **coeffs1 = malloc(sizeof(BIGNUM *) * pnum);
        BIGNUM **coeffs2 = malloc(sizeof(BIGNUM *) * pnum);
        for (int i = 0; i < pnum; i++) {
            exps1[i] = BN_new();
            exps2[i] = BN_new();
            coeffs1[i] = BN_new();
            coeffs2[i] = BN_new();
            if (exps1[i] == NULL || exps2[i] == NULL ||
                coeffs1[i] == NULL || coeffs2[i] == NULL) {
                err = 1;
                break;
            }
        }
        if (err == 0) {
            RSA_get0_multi_prime_crt_params(rsakey1,
                (const BIGNUM**)exps1, (const BIGNUM**)coeffs1);
            RSA_get0_multi_prime_crt_params(rsakey2,
                (const BIGNUM**)exps2, (const BIGNUM**)coeffs2);
            for (int i = 0; i < pnum; i++) {
                err = (BN_cmp(exps1[i], exps2[i]) != 0 ||
                       BN_cmp(coeffs1[i], coeffs2[i]) != 0);
                if (err != 0) {
                    break;
                }
            }
        }
        for (int i = 0; i < pnum; i++) {
            BN_free(exps1[i]);
            BN_free(exps2[i]);
            BN_free(coeffs1[i]);
            BN_free(coeffs2[i]);
        }
        free(exps1);
        free(exps2);
        free(coeffs1);
        free(coeffs2);
    }

    if (err == 0) {
        const BIGNUM *bn1;
        const BIGNUM *bn2;

        PRINT_MSG("Compare OpenSSL and Wolfprovider RSA key fields");

        bn1 = RSA_get0_n(rsakey1);
        bn2 = RSA_get0_n(rsakey2);
        err = (BN_cmp(bn1, bn2) != 0);

        if (err == 0) {
            bn1 = RSA_get0_e(rsakey1);
            bn2 = RSA_get0_e(rsakey2);
            err = (BN_cmp(bn1, bn2) != 0);
        }
        if (err == 0) {
            bn1 = RSA_get0_d(rsakey1);
            bn2 = RSA_get0_d(rsakey2);
            err = (BN_cmp(bn1, bn2) != 0);
        }
        if (err == 0) {
            bn1 = RSA_get0_p(rsakey1);
            bn2 = RSA_get0_p(rsakey2);
            err = (BN_cmp(bn1, bn2) != 0);
        }
        if (err == 0) {
            bn1 = RSA_get0_q(rsakey1);
            bn2 = RSA_get0_q(rsakey2);
            err = (BN_cmp(bn1, bn2) != 0);
        }
        if (err == 0) {
            bn1 = RSA_get0_dmp1(rsakey1);
            bn2 = RSA_get0_dmp1(rsakey2);
            err = (BN_cmp(bn1, bn2) != 0);
        }
        if (err == 0) {
            bn1 = RSA_get0_dmq1(rsakey1);
            bn2 = RSA_get0_dmq1(rsakey2);
            err = (BN_cmp(bn1, bn2) != 0);
        }
        if (err == 0) {
            bn1 = RSA_get0_iqmp(rsakey1);
            bn2 = RSA_get0_iqmp(rsakey2);
            err = (BN_cmp(bn1, bn2) != 0);
        }
    }

    EVP_PKEY_free(pkey1);
    EVP_PKEY_free(pkey2);

    return err;
}

static int test_rsa_decode_evp_pkey(EVP_PKEY* pkey1, EVP_PKEY* pkey2)
{
    int err = 0;
    int err1;
    int err2;
    BIGNUM *bn1 = NULL;
    BIGNUM *bn2 = NULL;
    char *str1 = NULL;
    char *str2 = NULL;
    size_t str1_len;
    size_t str2_len;

    /* List of parameter keys to compare */
    static const char* bn_keys[] = {
        OSSL_PKEY_PARAM_PRIV_KEY,
        OSSL_PKEY_PARAM_PUB_KEY,
        OSSL_PKEY_PARAM_RSA_BITS,
        OSSL_PKEY_PARAM_RSA_COEFFICIENT,
        OSSL_PKEY_PARAM_RSA_COEFFICIENT1,
        OSSL_PKEY_PARAM_RSA_COEFFICIENT2,
        OSSL_PKEY_PARAM_RSA_COEFFICIENT3,
        OSSL_PKEY_PARAM_RSA_COEFFICIENT4,
        OSSL_PKEY_PARAM_RSA_COEFFICIENT5,
        OSSL_PKEY_PARAM_RSA_COEFFICIENT6,
        OSSL_PKEY_PARAM_RSA_COEFFICIENT7,
        OSSL_PKEY_PARAM_RSA_COEFFICIENT8,
        OSSL_PKEY_PARAM_RSA_COEFFICIENT9,
        OSSL_PKEY_PARAM_RSA_D,
        OSSL_PKEY_PARAM_RSA_E,
        OSSL_PKEY_PARAM_RSA_EXPONENT,
        OSSL_PKEY_PARAM_RSA_EXPONENT1,
        OSSL_PKEY_PARAM_RSA_EXPONENT10,
        OSSL_PKEY_PARAM_RSA_EXPONENT2,
        OSSL_PKEY_PARAM_RSA_EXPONENT3,
        OSSL_PKEY_PARAM_RSA_EXPONENT4,
        OSSL_PKEY_PARAM_RSA_EXPONENT5,
        OSSL_PKEY_PARAM_RSA_EXPONENT6,
        OSSL_PKEY_PARAM_RSA_EXPONENT7,
        OSSL_PKEY_PARAM_RSA_EXPONENT8,
        OSSL_PKEY_PARAM_RSA_EXPONENT9,
        OSSL_PKEY_PARAM_RSA_FACTOR,
        OSSL_PKEY_PARAM_RSA_FACTOR1,
        OSSL_PKEY_PARAM_RSA_FACTOR10,
        OSSL_PKEY_PARAM_RSA_FACTOR2,
        OSSL_PKEY_PARAM_RSA_FACTOR3,
        OSSL_PKEY_PARAM_RSA_FACTOR4,
        OSSL_PKEY_PARAM_RSA_FACTOR5,
        OSSL_PKEY_PARAM_RSA_FACTOR6,
        OSSL_PKEY_PARAM_RSA_FACTOR7,
        OSSL_PKEY_PARAM_RSA_FACTOR8,
        OSSL_PKEY_PARAM_RSA_FACTOR9,
        OSSL_PKEY_PARAM_RSA_N,
        OSSL_PKEY_PARAM_RSA_PRIMES,
        OSSL_PKEY_PARAM_RSA_PSS_SALTLEN,
        OSSL_PKEY_PARAM_RSA_TEST_P1,
        OSSL_PKEY_PARAM_RSA_TEST_P2,
        OSSL_PKEY_PARAM_RSA_TEST_Q1,
        OSSL_PKEY_PARAM_RSA_TEST_Q2,
        OSSL_PKEY_PARAM_RSA_TEST_XP,
        OSSL_PKEY_PARAM_RSA_TEST_XP1,
        OSSL_PKEY_PARAM_RSA_TEST_XP2,
        OSSL_PKEY_PARAM_RSA_TEST_XQ,
        OSSL_PKEY_PARAM_RSA_TEST_XQ1,
        OSSL_PKEY_PARAM_RSA_TEST_XQ2,
    };

    for (unsigned i = 0; err == 0 &&
            i < sizeof(bn_keys) / sizeof(*bn_keys); i++) {
        err1 = EVP_PKEY_get_bn_param(pkey1, bn_keys[i], &bn1);
        err2 = EVP_PKEY_get_bn_param(pkey2, bn_keys[i], &bn2);

        PRINT_MSG("Comparing key %s (%d %d)", bn_keys[i], err1, err2);

        if (err1 != err2) {
            err = 1;
        }
        else if (err1 == 1) {
            err = BN_cmp(bn1, bn2) != 0;
        }

        BN_free(bn1);
        BN_free(bn2);
        bn1 = NULL;
        bn2 = NULL;
    }

    if (err == 0) {
        static const char* str_keys[] = {
            OSSL_PKEY_PARAM_RSA_DIGEST,
            OSSL_PKEY_PARAM_MGF1_DIGEST,
        };

        for (unsigned i = 0; err == 0 &&
                i < sizeof(str_keys) / sizeof(*str_keys); i++) {
            err1 = EVP_PKEY_get_utf8_string_param(pkey1, str_keys[i], NULL,
                    0, &str1_len);
            err2 = EVP_PKEY_get_utf8_string_param(pkey2, str_keys[i], NULL,
                    0, &str2_len);

            err = err1 != err2;
            if (err == 0 && err1 == 1){
                str1 = OPENSSL_malloc(++str1_len);
                str2 = OPENSSL_malloc(++str2_len);
                err = (str1 == NULL) || (str2 == NULL);
            }
            if (err == 0 && err1 == 1) {
                err1 = EVP_PKEY_get_utf8_string_param(pkey1, str_keys[i], str1,
                        str1_len, NULL);
                err2 = EVP_PKEY_get_utf8_string_param(pkey2, str_keys[i], str2,
                        str2_len, NULL);
                err = err1 != err2;
            }

            PRINT_MSG("Comparing key %s (%d %d)", str_keys[i], err1, err2);

            if (err == 0 && err1 == 1) {
                if (OPENSSL_strcasecmp(str1, str2) != 0) {
                    PRINT_ERR_MSG("String mismatch for %s: '%s' vs '%s'",
                                  str_keys[i], str1, str2);
                    err = 1;
                }
            }

            OPENSSL_free(str1);
            OPENSSL_free(str2);
            str1 = NULL;
            str2 = NULL;
        }
    }

    return err;
}

static int test_rsa_decode_pkcs8_evp_pkey(const unsigned char *p1, long len1,
    OSSL_LIB_CTX *c1, const unsigned char *p2, long len2, OSSL_LIB_CTX *c2)
{
    int err = 0;
    PKCS8_PRIV_KEY_INFO* p8inf1 = NULL;
    PKCS8_PRIV_KEY_INFO* p8inf2 = NULL;
    EVP_PKEY* pkey1 = NULL;
    EVP_PKEY* pkey2 = NULL;

    p8inf1 = d2i_PKCS8_PRIV_KEY_INFO(NULL, (const unsigned char **)&p1, len1);
    p8inf2 = d2i_PKCS8_PRIV_KEY_INFO(NULL, (const unsigned char **)&p2, len2);
    err = (p8inf1 == NULL) || (p8inf2 == NULL);
    if (err == 0) {
        pkey1 = EVP_PKCS82PKEY_ex(p8inf1, c1, NULL);
        pkey2 = EVP_PKCS82PKEY_ex(p8inf2, c2, NULL);
        err = (pkey1 == NULL || pkey2 == NULL);
    }

    if (err == 0) {
        err = test_rsa_decode_evp_pkey(pkey1, pkey2);
    }

    PKCS8_PRIV_KEY_INFO_free(p8inf1);
    PKCS8_PRIV_KEY_INFO_free(p8inf2);
    EVP_PKEY_free(pkey1);
    EVP_PKEY_free(pkey2);

    return err;
}

int test_rsa_decode_pkcs8(void* data)
{
    int err = 0;
    (void)data;

    PRINT_MSG("Decode RSA key (old):");
    err = test_rsa_decode_pkcs8_old();
    if (err == 0) {
        PRINT_MSG("Decode RSA key:");
        err = test_rsa_decode_pkcs8_evp_pkey(
                rsa_key_der_2048_pkcs8, sizeof(rsa_key_der_2048_pkcs8),
                osslLibCtx, rsa_key_der_2048_pkcs8,
                sizeof(rsa_key_der_2048_pkcs8), wpLibCtx);
    }
    if (err == 0) {
        PRINT_MSG("Decode RSASSA-PSS key:");
        err = test_rsa_decode_pkcs8_evp_pkey(
                rsa_pss_key_der_2048_pkcs8_512,
                sizeof(rsa_pss_key_der_2048_pkcs8_512), osslLibCtx,
                rsa_pss_key_der_2048_pkcs8_512,
                sizeof(rsa_pss_key_der_2048_pkcs8_512), wpLibCtx);
    }

    return err;
}

static int test_rsa_encode_pkcs8_evp_pkey(const unsigned char *p, long len)
{
    int err = 0;
    PKCS8_PRIV_KEY_INFO* p8inf1 = NULL;
    PKCS8_PRIV_KEY_INFO* p8inf2 = NULL;
    EVP_PKEY* pkey1 = NULL;
    EVP_PKEY* pkey2 = NULL;
    unsigned char* der1 = NULL;
    unsigned char* der2 = NULL;
    int der1_len;
    int der2_len;

    p8inf1 = d2i_PKCS8_PRIV_KEY_INFO(NULL, (const unsigned char **)&p, len);
    err = p8inf1 == NULL;
    if (err == 0) {
        pkey1 = EVP_PKCS82PKEY_ex(p8inf1, osslLibCtx, NULL);
        pkey2 = EVP_PKCS82PKEY_ex(p8inf1, wpLibCtx, NULL);
        PKCS8_PRIV_KEY_INFO_free(p8inf1);
        p8inf1 = NULL;
        err = (pkey1 == NULL) || (pkey2 == NULL);
    }

    if (err == 0) {
        PRINT_MSG("Encode key to PKCS8");
        p8inf1 = EVP_PKEY2PKCS8(pkey1);
        p8inf2 = EVP_PKEY2PKCS8(pkey2);
        err = (p8inf1 == NULL) || (p8inf2 == NULL);
    }
    if (err == 0) {
        der1_len = i2d_PKCS8_PRIV_KEY_INFO(p8inf1, &der1);
        der2_len = i2d_PKCS8_PRIV_KEY_INFO(p8inf2, &der2);
        err = (der1_len <= 0) || (der2_len <= 0);
    }

    if (err == 0) {
        PRINT_MSG("Decode key");
        err = test_rsa_decode_pkcs8_evp_pkey(der1, der1_len, osslLibCtx,
                der2, der2_len, osslLibCtx);
    }

    PKCS8_PRIV_KEY_INFO_free(p8inf1);
    PKCS8_PRIV_KEY_INFO_free(p8inf2);
    EVP_PKEY_free(pkey1);
    EVP_PKEY_free(pkey2);
    OPENSSL_free(der1);
    OPENSSL_free(der2);

    return err;
}

int test_rsa_encode_pkcs8(void* data)
{
    int err = 0;
    (void)data;

    PRINT_MSG("Encode RSA key:");
    err = test_rsa_encode_pkcs8_evp_pkey(rsa_key_der_2048_pkcs8,
            sizeof(rsa_key_der_2048_pkcs8));
    if (err == 0) {
        PRINT_MSG("Encode RSASSA-PSS key:");
        err = test_rsa_encode_pkcs8_evp_pkey(rsa_pss_key_der_2048_pkcs8_512,
                sizeof(rsa_pss_key_der_2048_pkcs8_512));
    }

    return err;
}

#ifdef WP_HAVE_EPKI_TEST
int test_rsa_encode_epki(void* data)
{
    int err = 0;
    const unsigned char* p = rsa_key_der_2048_pkcs8;
    PKCS8_PRIV_KEY_INFO* p8 = NULL;
    EVP_PKEY* pkey = NULL;
    EVP_PKEY* osslKey = NULL;
    OSSL_ENCODER_CTX* typeEctx = NULL;
    unsigned char* typeData = NULL;
    size_t typeLen = 0;

    (void)data;

    /* Load the key into a wolfProvider-backed EVP_PKEY. */
    p8 = d2i_PKCS8_PRIV_KEY_INFO(NULL, &p, sizeof(rsa_key_der_2048_pkcs8));
    err = (p8 == NULL);
    if (err == 0) {
        pkey = EVP_PKCS82PKEY_ex(p8, wpLibCtx, NULL);
        err = (pkey == NULL);
    }

    if (err == 0) {
        /* Traditional PKCS#1 encoding has no encrypted form. */
        typeEctx = OSSL_ENCODER_CTX_new_for_pkey(pkey, EVP_PKEY_KEYPAIR,
            "DER", "type-specific", "provider=libwolfprov");
        err = (typeEctx == NULL);
        if (err) {
            PRINT_ERR_MSG("Failed to create type-specific RSA encoder");
        }
    }
    if (err == 0) {
        err = OSSL_ENCODER_CTX_set_cipher(typeEctx, "AES-256-CBC", NULL) != 1;
        if (err) {
            PRINT_ERR_MSG("Failed to configure the RSA encoder cipher");
        }
    }
    if (err == 0) {
        err = OSSL_ENCODER_to_data(typeEctx, &typeData, &typeLen) == 1;
        if (err) {
            PRINT_ERR_MSG("Type-specific RSA encoder accepted a cipher");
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
        osslKey = EVP_PKCS82PKEY_ex(p8, osslLibCtx, NULL);
        err = (osslKey == NULL);
    }
    if (err == 0) {
        PRINT_MSG("EncryptedPrivateKeyInfo DER: OpenSSL -> wolfProvider");
        err = test_epki_from_openssl(osslKey, "DER");
    }
    if (err == 0) {
        PRINT_MSG("EncryptedPrivateKeyInfo PEM: OpenSSL -> wolfProvider");
        err = test_epki_from_openssl(osslKey, "PEM");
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
    PKCS8_PRIV_KEY_INFO_free(p8);

    return err;
}
#endif /* WP_HAVE_EPKI_TEST */

static int test_rsa_null_sign_init_ex(OSSL_LIB_CTX *libCtx)
{
    int err = 0;
    EVP_MD_CTX *ctx = NULL;
    EVP_MD *md = NULL;
    EVP_PKEY *pkey = NULL;
    const unsigned char *p = rsa_key_der_2048;

    err = (ctx = EVP_MD_CTX_new()) == NULL;
    if (err == 0) {
        md = EVP_MD_fetch(libCtx, "SHA256", NULL);
        err = md == NULL;
    }
    if (err == 0) {
        pkey = d2i_PrivateKey(EVP_PKEY_RSA, NULL, &p, sizeof(rsa_key_der_2048));
        err = pkey == NULL;
    }
    if (err == 0) {
        err = EVP_DigestSignInit_ex(ctx, NULL, "SHA256", libCtx, NULL, pkey,
                                                                     NULL) != 1;
    }
    if (err == 0) {
        err = EVP_DigestSignInit_ex(ctx, NULL, "SHA256", libCtx, NULL, NULL,
                                                                     NULL) != 1;
    }

    EVP_PKEY_free(pkey);
    EVP_MD_free(md);
    EVP_MD_CTX_free(ctx);

    return err;
}

int test_rsa_null_init(void* data)
{
    int err = 0;
    (void)data;

    err = test_rsa_null_sign_init_ex(osslLibCtx);
    if (err == 0) {
        err = test_rsa_null_sign_init_ex(wpLibCtx);
    }

    return err;
}

/******************************************************************************/

/**
 * Test that RSA param import rejects prefix-matching param names (F-505).
 * The old code used XSTRNCMP with strlen(p->key) which let "rsa-factor"
 * (without the "1" suffix) incorrectly match "rsa-factor1" in the param table.
 */
int test_rsa_param_prefix_match(void* data)
{
    int err = 0;
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *pkey = NULL;
    BIGNUM *factor = NULL;
    unsigned long rsa_n = 0xbc747fc5;
    unsigned long rsa_e = 0x10001;
    unsigned long rsa_d = 0x7b133399;
    unsigned long bogus = 0xdeadbeef;

    (void)data;

    PRINT_MSG("Test RSA param prefix match (wolfProvider)");

    ctx = EVP_PKEY_CTX_new_from_name(wpLibCtx, "RSA", NULL);
    if (ctx == NULL) {
        err = 1;
    }
    if (err == 0) {
        err = EVP_PKEY_fromdata_init(ctx) != 1;
    }
    if (err == 0) {
        /* Import with "rsa-factor" — a prefix of "rsa-factor1".
         * On unfixed code, this prefix-matches "rsa-factor1" and loads
         * the bogus value into the p factor slot. On fixed code, the
         * param is ignored (unknown name). */
        OSSL_PARAM params[] = {
            OSSL_PARAM_ulong("n", &rsa_n),
            OSSL_PARAM_ulong("e", &rsa_e),
            OSSL_PARAM_ulong("d", &rsa_d),
            OSSL_PARAM_ulong(OSSL_PKEY_PARAM_RSA_FACTOR, &bogus),
            OSSL_PARAM_END
        };

        PRINT_MSG("Import with prefix param '" OSSL_PKEY_PARAM_RSA_FACTOR "'");
        err = EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_KEYPAIR, params) != 1;
    }
    if (err == 0) {
        /* Read back rsa-factor1. On fixed code, it should not be set. */
        PRINT_MSG("Read back rsa-factor1 to check for prefix contamination");
        if (EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_FACTOR1,
                &factor) == 1 && factor != NULL) {
            if (BN_get_word(factor) == bogus) {
                PRINT_ERR_MSG("Prefix param incorrectly matched rsa-factor1");
                err = 1;
            }
        }
    }

    BN_free(factor);
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(ctx);
    return err;
}

/******************************************************************************/

/**
 * Test that RSA KEM rejects prefix-matching operation names (F-834).
 * The old code used XSTRNCMP with sizeof-1 which let "RSASVE_extra"
 * incorrectly match "RSASVE".
 */
int test_rsa_kem_prefix_match(void* data)
{
    int err = 0;
    EVP_PKEY_CTX *genCtx = NULL;
    EVP_PKEY_CTX *kemCtx = NULL;
    EVP_PKEY *pkey = NULL;
    int rc;

    (void)data;

    PRINT_MSG("Test RSA KEM operation prefix match (wolfProvider)");

    /* Generate RSA key */
    PRINT_MSG("Generate RSA 2048 key for KEM prefix test");
    genCtx = EVP_PKEY_CTX_new_from_name(wpLibCtx, "RSA", NULL);
    if (genCtx == NULL) {
        err = 1;
    }
    if (err == 0) {
        err = EVP_PKEY_keygen_init(genCtx) != 1;
    }
    if (err == 0) {
        err = EVP_PKEY_CTX_set_rsa_keygen_bits(genCtx, 2048) != 1;
    }
    if (err == 0) {
        err = EVP_PKEY_keygen(genCtx, &pkey) != 1;
    }

    /* Try KEM encapsulate init with wrong operation name */
    if (err == 0) {
        kemCtx = EVP_PKEY_CTX_new_from_pkey(wpLibCtx, pkey, NULL);
        if (kemCtx == NULL) {
            err = 1;
        }
    }
    if (err == 0) {
        err = EVP_PKEY_encapsulate_init(kemCtx, NULL) != 1;
    }
    if (err == 0) {
        /* Set a bogus operation that is a prefix extension of RSASVE.
         * On unfixed code, this prefix-matches and is accepted.
         * On fixed code, it is rejected. */
        OSSL_PARAM params[] = {
            OSSL_PARAM_utf8_string(OSSL_KEM_PARAM_OPERATION,
                (char *)"RSASVE_extra", 0),
            OSSL_PARAM_END
        };

        PRINT_MSG("Set KEM operation to 'RSASVE_extra' (should fail)");
        rc = EVP_PKEY_CTX_set_params(kemCtx, params);
        if (rc == 1) {
            PRINT_ERR_MSG("Prefix operation name incorrectly accepted");
            err = 1;
        }
    }

    EVP_PKEY_CTX_free(kemCtx);
    EVP_PKEY_CTX_free(genCtx);
    EVP_PKEY_free(pkey);
    return err;
}

static int test_rsa_pss_mgf1_get_params_helper(OSSL_LIB_CTX *libCtx,
    const EVP_MD *md, const EVP_MD *mgf1Md, int roundTrip)
{
    int err = 0;
    EVP_PKEY *pkey = NULL;
    EVP_PKEY *decoded = NULL;
    EVP_PKEY_CTX *pkeyCtx = NULL;
    OSSL_PARAM params[4];
    EVP_MD *gotMd = NULL;
    EVP_MD *gotMgf1Md = NULL;
    char mdName[64] = "";
    char mgfMdName[64] = "";
    unsigned char *der = NULL;
    unsigned char *encoded = NULL;
    const unsigned char *p;
    int derLen = 0;
    int encodedLen = 0;
    int saltLen = 0;
    int defaultMd = EVP_MD_is_a(md, OSSL_DIGEST_NAME_SHA1);
    int defaultMgf1Md = EVP_MD_is_a(mgf1Md, OSSL_DIGEST_NAME_SHA1);
    OSSL_LIB_CTX *checkCtx = libCtx;

    pkeyCtx = EVP_PKEY_CTX_new_from_name(libCtx, "RSA-PSS", NULL);
    if (pkeyCtx == NULL) {
        PRINT_ERR_MSG("Failed to create RSA-PSS context");
        err = 1;
    }
    if (err == 0) {
        err = EVP_PKEY_keygen_init(pkeyCtx) <= 0;
    }
    if (err == 0) {
        err = EVP_PKEY_CTX_set_rsa_keygen_bits(pkeyCtx, 2048) <= 0;
    }
    if (err == 0) {
        err = EVP_PKEY_CTX_set_rsa_pss_keygen_md(pkeyCtx, md) <= 0;
    }
    if (err == 0) {
        err = EVP_PKEY_CTX_set_rsa_pss_keygen_mgf1_md(pkeyCtx,
                mgf1Md) <= 0;
    }
    if (err == 0) {
        err = EVP_PKEY_keygen(pkeyCtx, &pkey) <= 0;
    }
    EVP_PKEY_CTX_free(pkeyCtx);
    pkeyCtx = NULL;

    if ((err == 0) && roundTrip) {
        derLen = i2d_PUBKEY(pkey, &der);
        err = derLen <= 0;
    }
    if ((err == 0) && roundTrip) {
        p = der;
        decoded = d2i_PUBKEY_ex(NULL, &p, derLen, wpLibCtx, NULL);
        err = decoded == NULL;
    }
    if ((err == 0) && roundTrip && defaultMd && defaultMgf1Md) {
        encodedLen = i2d_PUBKEY(decoded, &encoded);
        if ((encodedLen != derLen) ||
            (memcmp(encoded, der, (size_t)derLen) != 0)) {
            PRINT_ERR_MSG("RSA-PSS public key encoding mismatch");
            err = 1;
        }
    }
    if ((err == 0) && roundTrip) {
        EVP_PKEY_free(pkey);
        pkey = decoded;
        decoded = NULL;
        checkCtx = wpLibCtx;
    }
    if (err == 0) {
        params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_RSA_DIGEST,
            mdName, sizeof(mdName));
        params[1] = OSSL_PARAM_construct_utf8_string(
            OSSL_PKEY_PARAM_RSA_MGF1_DIGEST, mgfMdName, sizeof(mgfMdName));
        params[2] = OSSL_PARAM_construct_int(OSSL_PKEY_PARAM_RSA_PSS_SALTLEN,
            &saltLen);
        params[3] = OSSL_PARAM_construct_end();
        err = EVP_PKEY_get_params(pkey, params) != 1;
    }
    if ((err == 0) && !defaultMd) {
        gotMd = EVP_MD_fetch(checkCtx, mdName, NULL);
        if ((gotMd == NULL) ||
            !EVP_MD_is_a(gotMd, EVP_MD_get0_name(md))) {
            PRINT_ERR_MSG("Unexpected RSA-PSS digest: %s", mdName);
            err = 1;
        }
    }
    if ((err == 0) && defaultMd && OSSL_PARAM_modified(&params[0])) {
        PRINT_ERR_MSG("Unexpected RSA-PSS digest: %s", mdName);
        err = 1;
    }
    if ((err == 0) && roundTrip && (saltLen != 20)) {
        PRINT_ERR_MSG("Unexpected RSA-PSS salt length: %d", saltLen);
        err = 1;
    }
    if (err == 0) {
        gotMgf1Md = EVP_MD_fetch(checkCtx, mgfMdName, NULL);
        if ((gotMgf1Md == NULL) ||
            !EVP_MD_is_a(gotMgf1Md, EVP_MD_get0_name(mgf1Md))) {
            PRINT_ERR_MSG("Unexpected RSA-PSS MGF1 digest: %s", mgfMdName);
            err = 1;
        }
        else {
            PRINT_MSG("RSA-PSS digests: %s, %s", mdName, mgfMdName);
        }
    }

    EVP_MD_free(gotMgf1Md);
    EVP_MD_free(gotMd);
    OPENSSL_free(encoded);
    OPENSSL_free(der);
    EVP_PKEY_free(decoded);
    EVP_PKEY_free(pkey);
    return err;
}

static int test_rsa_pss_mgf1_rejected(void)
{
    int err = 0;
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *pkey = NULL;
    EVP_MD *mgf1Md = NULL;
    char mgf1Name[64] = "";
    size_t mgf1NameLen = 0;

    ctx = EVP_PKEY_CTX_new_from_name(wpLibCtx, "RSA-PSS", NULL);
    err = ctx == NULL;
    if (err == 0) {
        err = EVP_PKEY_keygen_init(ctx) <= 0;
    }
    if (err == 0) {
        err = EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048) <= 0;
    }
    if (err == 0) {
        err = EVP_PKEY_CTX_set_rsa_pss_keygen_md(ctx, EVP_sha256()) <= 0;
    }
    if (err == 0) {
        err = EVP_PKEY_CTX_set_rsa_pss_keygen_mgf1_md(ctx,
            EVP_sha3_256()) > 0;
        ERR_clear_error();
    }
    if (err == 0) {
        err = EVP_PKEY_keygen(ctx, &pkey) <= 0;
    }
    if (err == 0) {
        err = EVP_PKEY_get_utf8_string_param(pkey,
            OSSL_PKEY_PARAM_RSA_MGF1_DIGEST, mgf1Name, sizeof(mgf1Name),
            &mgf1NameLen) != 1;
    }
    if (err == 0) {
        mgf1Md = EVP_MD_fetch(wpLibCtx, mgf1Name, NULL);
        err = (mgf1Md == NULL) || !EVP_MD_is_a(mgf1Md,
            OSSL_DIGEST_NAME_SHA2_256);
    }

    EVP_MD_free(mgf1Md);
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(ctx);
    return err;
}

int test_rsa_pss_mgf1_get_params(void *data)
{
    int err = 0;

    (void)data;

    PRINT_MSG("Test OpenSSL RSA-PSS MGF1 digest get_params");
    err = test_rsa_pss_mgf1_get_params_helper(osslLibCtx, EVP_sha256(),
        EVP_sha384(), 0);
    if (err == 0) {
        PRINT_MSG("Test wolfProvider RSA-PSS MGF1 digest get_params");
        err = test_rsa_pss_mgf1_get_params_helper(wpLibCtx, EVP_sha256(),
            EVP_sha384(), 0);
    }
#ifdef WP_HAVE_SHA224
    if (err == 0) {
        err = test_rsa_pss_mgf1_get_params_helper(wpLibCtx, EVP_sha224(),
            EVP_sha256(), 1);
    }
#endif
#ifdef WP_HAVE_SHA1
    if (err == 0) {
        err = test_rsa_pss_mgf1_get_params_helper(wpLibCtx, EVP_sha256(),
            EVP_sha1(), 0);
    }
#endif
#ifdef WP_HAVE_SHA224
    if (err == 0) {
        err = test_rsa_pss_mgf1_get_params_helper(wpLibCtx, EVP_sha256(),
            EVP_sha224(), 1);
    }
#endif
#ifdef WP_HAVE_SHA1
    if (err == 0) {
        err = test_rsa_pss_mgf1_get_params_helper(osslLibCtx, EVP_sha1(),
            EVP_sha256(), 0);
    }
    if (err == 0) {
        err = test_rsa_pss_mgf1_get_params_helper(wpLibCtx, EVP_sha1(),
            EVP_sha256(), 0);
    }
    if (err == 0) {
        err = test_rsa_pss_mgf1_get_params_helper(osslLibCtx, EVP_sha256(),
            EVP_sha1(), 1);
    }
    if (err == 0) {
        err = test_rsa_pss_mgf1_get_params_helper(osslLibCtx, EVP_sha1(),
            EVP_sha256(), 1);
    }
    if (err == 0) {
        err = test_rsa_pss_mgf1_get_params_helper(osslLibCtx, EVP_sha1(),
            EVP_sha1(), 1);
    }
#endif
    if (err == 0) {
        err = test_rsa_pss_mgf1_rejected();
    }

    return err;
}

static int test_rsa_kem_helper(OSSL_LIB_CTX *libCtx)
{
    int err = 0;
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *genCtx = NULL;
    EVP_PKEY_CTX *encCtx = NULL;
    EVP_PKEY_CTX *decCtx = NULL;
    unsigned char *ct = NULL;
    unsigned char *secret = NULL;
    unsigned char *recovered = NULL;
    size_t ctLen = 0;
    size_t secretLen = 0;
    size_t recoveredLen = 0;

    /* Generate RSA-2048 key. */
    genCtx = EVP_PKEY_CTX_new_from_name(libCtx, "RSA", NULL);
    if (genCtx == NULL) {
        err = 1;
    }
    if (err == 0) {
        err = EVP_PKEY_keygen_init(genCtx) <= 0;
    }
    if (err == 0) {
        err = EVP_PKEY_CTX_set_rsa_keygen_bits(genCtx, 2048) <= 0;
    }
    if (err == 0) {
        err = EVP_PKEY_keygen(genCtx, &pkey) <= 0;
    }
    EVP_PKEY_CTX_free(genCtx);
    genCtx = NULL;

    /* Encapsulate. */
    if (err == 0) {
        encCtx = EVP_PKEY_CTX_new_from_pkey(libCtx, pkey, NULL);
        if (encCtx == NULL) {
            err = 1;
        }
    }
    if (err == 0) {
        err = EVP_PKEY_encapsulate_init(encCtx, NULL) <= 0;
    }
    if (err == 0) {
        OSSL_PARAM params[2];
        params[0] = OSSL_PARAM_construct_utf8_string(OSSL_KEM_PARAM_OPERATION,
            (char*)"RSASVE", 0);
        params[1] = OSSL_PARAM_construct_end();
        err = EVP_PKEY_CTX_set_params(encCtx, params) != 1;
    }
    /* Query sizes. */
    if (err == 0) {
        err = EVP_PKEY_encapsulate(encCtx, NULL, &ctLen, NULL,
                                    &secretLen) <= 0;
    }
    if (err == 0) {
        ct = OPENSSL_malloc(ctLen);
        secret = OPENSSL_malloc(secretLen);
        if (ct == NULL || secret == NULL) {
            err = 1;
        }
    }
    if (err == 0) {
        err = EVP_PKEY_encapsulate(encCtx, ct, &ctLen, secret,
                                    &secretLen) <= 0;
    }

    /* Decapsulate. */
    if (err == 0) {
        decCtx = EVP_PKEY_CTX_new_from_pkey(libCtx, pkey, NULL);
        if (decCtx == NULL) {
            err = 1;
        }
    }
    if (err == 0) {
        err = EVP_PKEY_decapsulate_init(decCtx, NULL) <= 0;
    }
    if (err == 0) {
        OSSL_PARAM params[2];
        params[0] = OSSL_PARAM_construct_utf8_string(OSSL_KEM_PARAM_OPERATION,
            (char*)"RSASVE", 0);
        params[1] = OSSL_PARAM_construct_end();
        err = EVP_PKEY_CTX_set_params(decCtx, params) != 1;
    }
    /* Query size. */
    if (err == 0) {
        err = EVP_PKEY_decapsulate(decCtx, NULL, &recoveredLen, ct,
                                    ctLen) <= 0;
    }
    if (err == 0) {
        recovered = OPENSSL_malloc(recoveredLen);
        if (recovered == NULL) {
            err = 1;
        }
    }
    if (err == 0) {
        err = EVP_PKEY_decapsulate(decCtx, recovered, &recoveredLen, ct,
                                    ctLen) <= 0;
    }

    /* Verify secret matches. */
    if (err == 0) {
        if (secretLen != recoveredLen ||
            memcmp(secret, recovered, secretLen) != 0) {
            PRINT_ERR_MSG("KEM: recovered secret doesn't match original");
            err = 1;
        }
    }

    OPENSSL_free(recovered);
    OPENSSL_free(secret);
    OPENSSL_free(ct);
    EVP_PKEY_CTX_free(decCtx);
    EVP_PKEY_CTX_free(encCtx);
    EVP_PKEY_free(pkey);

    return err;
}

int test_rsa_kem(void *data)
{
    int err = 0;

    (void)data;

    PRINT_MSG("Test OpenSSL RSA KEM encapsulate/decapsulate");
    err = test_rsa_kem_helper(osslLibCtx);
    if (err == 0) {
        PRINT_MSG("Test wolfProvider RSA KEM encapsulate/decapsulate");
        err = test_rsa_kem_helper(wpLibCtx);
    }

    return err;
}

/* Encapsulate to a public modulus and check ct = secret^e mod n. */
static int test_rsa_kem_modulus(int bits, int low)
{
    int err;
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    BN_CTX *bnCtx = NULL;
    BIGNUM *n = NULL;
    BIGNUM *e = NULL;
    BIGNUM *s = NULL;
    BIGNUM *c = NULL;
    BIGNUM *r = NULL;
    unsigned char nBuf[512];
    unsigned char ct[512];
    unsigned char secret[512];
    size_t ctLen;
    size_t secretLen;
    int topBit = 0;
    int i;
    int nLen = (bits + 7) / 8;
    unsigned int exp = 65537;
    OSSL_PARAM keyParams[3];
    OSSL_PARAM opParams[2];

    opParams[0] = OSSL_PARAM_construct_utf8_string(OSSL_KEM_PARAM_OPERATION,
        (char*)"RSASVE", 0);
    opParams[1] = OSSL_PARAM_construct_end();

    err = ((bnCtx = BN_CTX_new()) == NULL) || ((n = BN_new()) == NULL) ||
          ((e = BN_new()) == NULL) || ((s = BN_new()) == NULL) ||
          ((c = BN_new()) == NULL) || ((r = BN_new()) == NULL);
    if (err == 0) {
        err = BN_set_word(e, exp) != 1;
    }
    /* Just above 2^(bits - 1): about half the candidates are too large. */
    if ((err == 0) && low) {
        err = (BN_set_bit(n, bits - 1) != 1) ||
              (BN_set_bit(n, bits / 2) != 1) || (BN_set_bit(n, 0) != 1);
    }
    /* Just below 2^bits: nearly every candidate fits. */
    if ((err == 0) && (!low)) {
        err = (BN_set_bit(n, bits) != 1) || (BN_sub_word(n, 1) != 1) ||
              (BN_clear_bit(n, bits / 2) != 1);
    }
    if (err == 0) {
        err = BN_bn2nativepad(n, nBuf, nLen) != nLen;
    }
    if (err == 0) {
        keyParams[0] = OSSL_PARAM_construct_BN(OSSL_PKEY_PARAM_RSA_N, nBuf,
            (size_t)nLen);
        keyParams[1] = OSSL_PARAM_construct_uint(OSSL_PKEY_PARAM_RSA_E, &exp);
        keyParams[2] = OSSL_PARAM_construct_end();
        err = (ctx = EVP_PKEY_CTX_new_from_name(wpLibCtx, "RSA", NULL)) == NULL;
    }
    if (err == 0) {
        err = (EVP_PKEY_fromdata_init(ctx) != 1) ||
              (EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_PUBLIC_KEY,
                  keyParams) != 1);
    }
    EVP_PKEY_CTX_free(ctx);
    ctx = NULL;
    if (err == 0) {
        err = (ctx = EVP_PKEY_CTX_new_from_pkey(wpLibCtx, pkey, NULL)) == NULL;
    }
    if (err == 0) {
        err = (EVP_PKEY_encapsulate_init(ctx, NULL) != 1) ||
              (EVP_PKEY_CTX_set_params(ctx, opParams) != 1);
    }
    for (i = 0; (err == 0) && (i < 32); i++) {
        ctLen = sizeof(ct);
        secretLen = sizeof(secret);
        err = EVP_PKEY_encapsulate(ctx, ct, &ctLen, secret, &secretLen) != 1;
        if (err == 0) {
            err = (ctLen != (size_t)nLen) || (secretLen != (size_t)nLen);
        }
        if (err == 0) {
            err = (BN_bin2bn(secret, (int)secretLen, s) == NULL) ||
                  (BN_bin2bn(ct, (int)ctLen, c) == NULL) ||
                  (BN_mod_exp(r, s, e, n, bnCtx) != 1) ||
                  (BN_cmp(s, n) >= 0) || (BN_cmp(r, c) != 0);
        }
        if ((err == 0) && BN_is_bit_set(s, bits - 1)) {
            topBit = 1;
        }
    }
    /* Every other secret below a high modulus has the top bit set. */
    if ((err == 0) && (!low)) {
        err = !topBit;
    }
    if (err != 0) {
        PRINT_ERR_MSG("RSASVE with a %s %d-bit modulus failed",
            low ? "low" : "high", bits);
    }

    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    BN_free(r);
    BN_free(c);
    BN_free(s);
    BN_free(e);
    BN_free(n);
    BN_CTX_free(bnCtx);

    return err;
}

int test_rsa_kem_modulus_sizes(void *data)
{
    static const int bits[] = {
        2048,
    /* SP math on its own supports only the standard sizes built in. */
#ifndef WOLFSSL_SP_MATH
        2050, 2056, 3072,
    /* FIPS v7 refuses an odd number of bits. */
    #if !defined(HAVE_FIPS) || !FIPS_VERSION_GE(7,0)
        2049, 2111,
    #endif
#endif
    };
    int err = 0;
    size_t i;

    (void)data;

    for (i = 0; (err == 0) && (i < ARRAY_SIZE(bits)); i++) {
        if (bits[i] > RSA_MAX_SIZE) {
            continue;
        }
        PRINT_MSG("Test RSASVE encapsulate with a %d-bit modulus", bits[i]);
        err = test_rsa_kem_modulus(bits[i], 0);
        if (err == 0) {
            err = test_rsa_kem_modulus(bits[i], 1);
        }
    }

    return err;
}

static const char* const rsaIntegrityParamKeys[] = {
    OSSL_PKEY_PARAM_RSA_FACTOR1,       /* p    */
    OSSL_PKEY_PARAM_RSA_FACTOR2,       /* q    */
    OSSL_PKEY_PARAM_RSA_N,             /* n    */
    OSSL_PKEY_PARAM_RSA_E,             /* e    */
    OSSL_PKEY_PARAM_RSA_D,             /* d    */
    OSSL_PKEY_PARAM_RSA_EXPONENT1,     /* dP   */
    OSSL_PKEY_PARAM_RSA_EXPONENT2,     /* dQ   */
    OSSL_PKEY_PARAM_RSA_COEFFICIENT1   /* qInv */
};
#define RSA_INTEGRITY_COMP_CNT XELEM_CNT(rsaIntegrityParamKeys)

/* For this function err may be set to one of three states:
 *  1  -> will be interpreted as a true error
 *  0  -> no error
 *  -1 -> this is a 'soft error', meaning it is expected and subsequent logic
 *      should be skipped */
static int test_rsa_key_integrity_helper(BIGNUM** comps, int expect_wolf_reject)
{
    int err = 0;
    int ossl_err;
    int wolf_err;
    unsigned int i;
    OSSL_PARAM* params = NULL;
    OSSL_PARAM_BLD* bld = NULL;
    EVP_PKEY_CTX* ctx_ossl = NULL;
    EVP_PKEY_CTX* ctx_wolf = NULL;
    EVP_PKEY* pkey_ossl = NULL;
    EVP_PKEY* pkey_wolf = NULL;

    bld = OSSL_PARAM_BLD_new();
    err = bld == NULL;

    if (err == 0) {
        for (i = 0; i < RSA_INTEGRITY_COMP_CNT; i++) {
            err |= OSSL_PARAM_BLD_push_BN(bld, rsaIntegrityParamKeys[i],
                                          comps[i]) != 1;
        }
    }
    if (err == 0) {
        params = OSSL_PARAM_BLD_to_param(bld);
        err = params == NULL;
    }

    if (err == 0) {
        ctx_ossl = EVP_PKEY_CTX_new_from_name(osslLibCtx, "RSA", NULL);
        ctx_wolf = EVP_PKEY_CTX_new_from_name(wpLibCtx, "RSA", NULL);
        err = (ctx_ossl == NULL) || (ctx_wolf == NULL);
    }
    if (err == 0) {
        err |= EVP_PKEY_fromdata_init(ctx_ossl) != 1;
        err |= EVP_PKEY_fromdata_init(ctx_wolf) != 1;
    }
    if (err == 0) {
        ossl_err = EVP_PKEY_fromdata(ctx_ossl, &pkey_ossl, EVP_PKEY_KEYPAIR,
                                                                        params);
        wolf_err = EVP_PKEY_fromdata(ctx_wolf, &pkey_wolf, EVP_PKEY_KEYPAIR,
                                                                        params);

        if (expect_wolf_reject) {
            /* OSSL accepts negative parameters but wolfProvider is unable to,
             * so expect a rejection from wolf for now */
            if (wolf_err != 0) {
                PRINT_MSG("Expected wolfProvider to reject key (WOLF %d)",
                                                                    wolf_err);
                err = 1;
            }
            else {
                PRINT_MSG("wolfProvider rejected key as expected");
                err = -1;
            }
        }
        else if (ossl_err != wolf_err) {
            PRINT_MSG("EVP_PKEY_fromdata status mismatch (OSSL %d WOLF %d)",
                                                            ossl_err, wolf_err);
            err = 1;
        }
        else if (wolf_err == 0) {
            PRINT_MSG("Successfully failed to load keys");
            err = -1;
        }
        else if (wolf_err == 1) {
            if (EVP_PKEY_eq(pkey_ossl, pkey_wolf) != 1 ||
                    EVP_PKEY_parameters_eq(pkey_ossl, pkey_wolf) != 1) {
                PRINT_MSG("EVP_PKEY_eq / EVP_PKEY_parameters_eq failed");
                err = 1;
            }
        }
    }

    if (err == 0) {
        EVP_PKEY_CTX_free(ctx_ossl);
        EVP_PKEY_CTX_free(ctx_wolf);
        ctx_ossl = EVP_PKEY_CTX_new_from_pkey(osslLibCtx, pkey_ossl, NULL);
        ctx_wolf = EVP_PKEY_CTX_new_from_pkey(wpLibCtx, pkey_wolf, NULL);
        err = (ctx_ossl == NULL) || (ctx_wolf == NULL);
    }
    if (err == 0) {
        ossl_err = EVP_PKEY_param_check(ctx_ossl) != 1;
        wolf_err = EVP_PKEY_param_check(ctx_wolf) != 1;
        if (ossl_err != wolf_err){
            PRINT_MSG("param_check err: OSSL %d WOLF %d", ossl_err, wolf_err);
            err |= 1;
        }

        ossl_err = EVP_PKEY_public_check(ctx_ossl) != 1;
        wolf_err = EVP_PKEY_public_check(ctx_wolf) != 1;
        if (ossl_err != wolf_err){
            PRINT_MSG("public_check err: OSSL %d WOLF %d", ossl_err, wolf_err);
            err |= 1;
        }

        ossl_err = EVP_PKEY_private_check(ctx_ossl) != 1;
        wolf_err = EVP_PKEY_private_check(ctx_wolf) != 1;
        if (ossl_err != wolf_err){
            PRINT_MSG("private_check err: OSSL %d WOLF %d", ossl_err, wolf_err);
            err |= 1;
        }

#ifdef WOLFSSL_RSA_KEY_CHECK
        ossl_err = EVP_PKEY_pairwise_check(ctx_ossl) != 1;
        wolf_err = EVP_PKEY_pairwise_check(ctx_wolf) != 1;
        if (ossl_err != wolf_err){
            PRINT_MSG("pairwise_check err: OSSL %d WOLF %d", ossl_err, wolf_err);
            err |= 1;
        }
#endif
    }

    EVP_PKEY_free(pkey_ossl);
    EVP_PKEY_free(pkey_wolf);
    EVP_PKEY_CTX_free(ctx_ossl);
    EVP_PKEY_CTX_free(ctx_wolf);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);

    return err == 1;
}

/* A valid RSA private key must supply at least two prime factors.
 * Assert both providers reject a single factor */
static int test_rsa_key_integrity_single_factor(BIGNUM* p,
    BIGNUM* n, BIGNUM* e, BIGNUM* d)
{
    int err = 0;
    int ossl_err;
    int wolf_err;
    OSSL_PARAM* params = NULL;
    OSSL_PARAM_BLD* bld = NULL;
    EVP_PKEY_CTX* ctx_ossl = NULL;
    EVP_PKEY_CTX* ctx_wolf = NULL;
    EVP_PKEY* pkey_ossl = NULL;
    EVP_PKEY* pkey_wolf = NULL;

    bld = OSSL_PARAM_BLD_new();
    err = bld == NULL;

    if (err == 0) {
        err |= OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_N, n) != 1;
        err |= OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_E, e) != 1;
        err |= OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_D, d) != 1;
        err |= OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_FACTOR1, p) != 1;
    }

    if (err == 0) {
        params = OSSL_PARAM_BLD_to_param(bld);
        err = params == NULL;
    }
    if (err == 0) {
        ctx_ossl = EVP_PKEY_CTX_new_from_name(osslLibCtx, "RSA", NULL);
        ctx_wolf = EVP_PKEY_CTX_new_from_name(wpLibCtx, "RSA", NULL);
        err = (ctx_ossl == NULL) || (ctx_wolf == NULL);
    }
    if (err == 0) {
        err |= EVP_PKEY_fromdata_init(ctx_ossl) != 1;
        err |= EVP_PKEY_fromdata_init(ctx_wolf) != 1;
    }
    if (err == 0) {
        ossl_err = EVP_PKEY_fromdata(ctx_ossl, &pkey_ossl, EVP_PKEY_KEYPAIR,
                                                                        params);
        wolf_err = EVP_PKEY_fromdata(ctx_wolf, &pkey_wolf, EVP_PKEY_KEYPAIR,
                                                                        params);
        if (ossl_err != wolf_err) {
            PRINT_MSG("Single-factor status mismatch (OSSL %d WOLF %d)",
                                                            ossl_err, wolf_err);
            err = 1;
        }
        else if (wolf_err == 1) {
            PRINT_MSG("Single-factor key was accepted, expected rejection");
            err = 1;
        }
        else {
            PRINT_MSG("Single-factor key rejected by both as expected");
        }
    }

    EVP_PKEY_free(pkey_ossl);
    EVP_PKEY_free(pkey_wolf);
    EVP_PKEY_CTX_free(ctx_ossl);
    EVP_PKEY_CTX_free(ctx_wolf);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);

    return err;
}

int test_rsa_key_integrity(void* data)
{
    int err = 0;
    PKCS8_PRIV_KEY_INFO* p8inf = NULL;
    EVP_PKEY* pkey = NULL;
    BIGNUM* p = NULL;
    BIGNUM* q = NULL;
    BIGNUM* n = NULL;
    BIGNUM* e = NULL;
    BIGNUM* d = NULL;
    BIGNUM* dP = NULL;
    BIGNUM* dQ = NULL;
    BIGNUM* u = NULL;
    BIGNUM* bignums[RSA_INTEGRITY_COMP_CNT];
    char names[RSA_INTEGRITY_COMP_CNT] = { 'p', 'q', 'n', 'e', 'd',
                                           'P', 'Q', 'u' };
    size_t loop;
    BIGNUM* num = NULL;
    BN_ULONG num_val;
    const unsigned char* pder = rsa_key_der_2048_pkcs8;
    long savedFipsChecks;

    (void)data;

    /* turn off FIPS checks when OSSL is not in FIPS mode */
    savedFipsChecks = wolfProvider_GetFipsChecks();
    if (!EVP_default_properties_is_fips_enabled(osslLibCtx)) {
        wolfProvider_SetFipsChecks(0);
    }

    /* steal parameters from existing key so they can be fuzzed */
    p8inf = d2i_PKCS8_PRIV_KEY_INFO(NULL, (const unsigned char **)&pder,
                                            sizeof(rsa_key_der_2048_pkcs8));
    err = p8inf == NULL;
    if (err == 0) {
        pkey = EVP_PKCS82PKEY_ex(p8inf, osslLibCtx, NULL);
        err = pkey == NULL;
    }
    if (err == 0) {
        err |= EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_FACTOR1, &p) != 1;
        err |= EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_FACTOR2, &q) != 1;
        err |= EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_N, &n) != 1;
        err |= EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_E, &e) != 1;
        err |= EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_D, &d) != 1;
        err |= EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_EXPONENT1, &dP)
            != 1;
        err |= EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_EXPONENT2, &dQ)
            != 1;
        err |= EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_COEFFICIENT1, &u)
            != 1;
        err |= (p == NULL) || (q == NULL) || (n == NULL) ||
            (e == NULL) || (d == NULL) || (dP == NULL) || (dQ == NULL) ||
            (u == NULL);
        bignums[0] = p;
        bignums[1] = q;
        bignums[2] = n;
        bignums[3] = e;
        bignums[4] = d;
        bignums[5] = dP;
        bignums[6] = dQ;
        bignums[7] = u;
    }
    if (err == 0) {
        PRINT_MSG("Validate with valid key");
        err = test_rsa_key_integrity_helper(bignums, 0);
    }

    if (err == 0) {
        num = BN_new();
        err = num == NULL;
    }

    for (loop = 0; err == 0 && loop < ARRAY_SIZE(bignums); loop++) {
        PRINT_MSG("Validate with %c -= 1, 2", names[loop]);

        for (num_val = 1; err == 0 && num_val <= 2; num_val++) {
            BIGNUM* bignum = bignums[loop];
            err = BN_set_word(num, num_val) != 1;

            PRINT_MSG("%llu:", (unsigned long long)num_val);
            if (BN_sub(bignum, bignum, num) != 1) {
                err = 1;
            }
            else if ((err = test_rsa_key_integrity_helper(bignums,
                    0)) == 0) {
                err = BN_add(bignum, bignum, num) != 1;
            }
        }
    }

    for (loop = 0; err == 0 && loop < ARRAY_SIZE(bignums); loop++) {
        PRINT_MSG("Validate with %c = 0, 1, 2, 3", names[loop]);

        for (num_val = 0; err == 0 && num_val <= 3; num_val++) {
            BIGNUM* bignum = bignums[loop];
            int expect_reject;
            err = BN_copy(num, bignum) == NULL;

            PRINT_MSG("%llu:", (unsigned long long)num_val);
            if (err != 1 && BN_set_word(bignum, num_val) != 1) {
                err = 1;
            }

            if (err != 1) {
                /* wolfProvider rejects a zero CRT param (dP, dQ, u) at load,
                 * whereas OSSL loads it and only fails the pairwise check. */
                expect_reject = BN_is_zero(bignum) && (names[loop] == 'P' ||
                        names[loop] == 'Q' || names[loop] == 'u');

                err = test_rsa_key_integrity_helper(bignums, expect_reject) != 0;
            }
            if (err != 1 && BN_copy(bignum, num) == NULL) {
                err = 1;
            }
        }
    }

/* OSSL_PARAM_BLD does not support negative BN's until after 3.1.8 */
#if OPENSSL_VERSION_NUMBER > 0x30100080L
    for (loop = 0; err == 0 && loop < ARRAY_SIZE(bignums); loop++) {
        BIGNUM* bignum = bignums[loop];
        BN_set_negative(bignum, 1);

        PRINT_MSG("Validate with negative %c", names[loop]);

        /* Negative RSA params don't work with wolfProvider, so expect rejection
         * for now
         * (OSSL does accept negative parameters for some reason) */
        if (err != 1 &&
                test_rsa_key_integrity_helper(bignums, 1) != 0) {
            err = 1;
        }

        BN_set_negative(bignum, 0);
    }
#endif /* OPENSSL_VERSION_NUMBER > 3.1.8 */

/* A component larger than the modulus n should be caught as invalid */
#if OPENSSL_VERSION_NUMBER >= 0x30400000L
    if (err == 0) {
        BIGNUM* big = BN_new();
        err = (big == NULL) || (BN_lshift(big, n, 1) != 1);

        if (err == 0) {
            PRINT_MSG("Validate with oversized p");
            bignums[0] = big;
            err = test_rsa_key_integrity_helper(bignums, 0);
            bignums[0] = p;
        }
        if (err == 0) {
            PRINT_MSG("Validate with oversized q");
            bignums[1] = big;
            err = test_rsa_key_integrity_helper(bignums, 0);
            bignums[1] = q;
        }
        if (err == 0) {
            PRINT_MSG("Validate with oversized d");
            bignums[4] = big;
            err = test_rsa_key_integrity_helper(bignums, 0);
            bignums[4] = d;
        }

        BN_free(big);
    }
#endif /* OPENSSL_VERSION_NUMBER >= 3.4.0 */

    if (err == 0) {
        PRINT_MSG("Validate rejection of a single prime factor");
        err = test_rsa_key_integrity_single_factor(p, n, e, d);
    }

    if (err == 0) {
        BIGNUM* nulls[RSA_INTEGRITY_COMP_CNT] = { NULL };
        PRINT_MSG("Validate with NULL values");
        /* Ordinarily this would pass, but an error is now expected since
         * 0-valued CRT params return an error */
        err = test_rsa_key_integrity_helper(nulls, 1);
    }

    wolfProvider_SetFipsChecks(savedFipsChecks);

    BN_free(p);
    BN_free(q);
    BN_free(n);
    BN_free(e);
    BN_free(d);
    BN_free(dP);
    BN_free(dQ);
    BN_free(u);
    BN_free(num);
    PKCS8_PRIV_KEY_INFO_free(p8inf);
    EVP_PKEY_free(pkey);

    return err;
}

/*
 * Get the PSS signature AlgorithmIdentifier for a signature made with mdName.
 */
static int test_rsa_pss_alg_id_get(EVP_PKEY* pkey, OSSL_LIB_CTX* libCtx,
    const char* mdName, unsigned char* aid, size_t aidSize, size_t* aidLen)
{
    int err;
    EVP_MD_CTX* mdCtx = NULL;
    EVP_PKEY_CTX* pkeyCtx = NULL;
    OSSL_PARAM params[2];

    *aidLen = 0;

    err = (mdCtx = EVP_MD_CTX_new()) == NULL;
    if (err == 0) {
        err = EVP_DigestSignInit_ex(mdCtx, &pkeyCtx, mdName, libCtx, NULL,
            pkey, NULL) != 1;
    }
    if (err == 0) {
        err = EVP_PKEY_CTX_set_rsa_padding(pkeyCtx,
            RSA_PKCS1_PSS_PADDING) <= 0;
    }
    if (err == 0) {
        err = EVP_PKEY_CTX_set_rsa_pss_saltlen(pkeyCtx,
            RSA_PSS_SALTLEN_DIGEST) <= 0;
    }
    if (err == 0) {
        params[0] = OSSL_PARAM_construct_octet_string(
            OSSL_SIGNATURE_PARAM_ALGORITHM_ID, aid, aidSize);
        params[1] = OSSL_PARAM_construct_end();
        err = EVP_PKEY_CTX_get_params(pkeyCtx, params) != 1;
    }
    if (err == 0) {
        *aidLen = params[0].return_size;
    }

    EVP_MD_CTX_free(mdCtx);
    return err;
}

static int test_rsa_alg_id_get(EVP_PKEY* pkey, OSSL_LIB_CTX* libCtx,
    const char* mdName, unsigned char* aid, size_t aidSize, size_t* aidLen,
    int* initRet, int* getRet)
{
    int err;
    EVP_MD_CTX* mdCtx = NULL;
    EVP_PKEY_CTX* pkeyCtx = NULL;
    OSSL_PARAM params[2];

    *aidLen = 0;
    *initRet = 0;
    *getRet = 0;

    err = (mdCtx = EVP_MD_CTX_new()) == NULL;
    if (err == 0) {
        *initRet = EVP_DigestSignInit_ex(mdCtx, &pkeyCtx, mdName, libCtx, NULL,
            pkey, NULL);
    }
    if ((err == 0) && (*initRet == 1)) {
        params[0] = OSSL_PARAM_construct_octet_string(
            OSSL_SIGNATURE_PARAM_ALGORITHM_ID, aid, aidSize);
        params[1] = OSSL_PARAM_construct_end();
        *getRet = EVP_PKEY_CTX_get_params(pkeyCtx, params);
        if (*getRet == 1) {
            *aidLen = params[0].return_size;
        }
    }

    EVP_MD_CTX_free(mdCtx);
    return err;
}

int test_rsa_sig_alg_id(void *data)
{
    int err = 0;
    EVP_PKEY *pkey = NULL;
    const unsigned char *p = rsa_key_der_2048;
    const char* mds[] = { "SHA256", "SHA384", "SHA512" };
    unsigned char wpAid[128];
    unsigned char osslAid[128];
    size_t wpLen = 0;
    size_t osslLen = 0;
    int wpInit = 0;
    int osslInit = 0;
    int wpGet = 0;
    int osslGet = 0;
    size_t i;

    (void)data;

    pkey = d2i_PrivateKey(EVP_PKEY_RSA, NULL, &p, sizeof(rsa_key_der_2048));
    err = pkey == NULL;

    for (i = 0; (err == 0) && (i < sizeof(mds) / sizeof(mds[0])); i++) {
        PRINT_MSG("RSA PKCS#1 alg-id A/B against OpenSSL");
        err = test_rsa_alg_id_get(pkey, wpLibCtx, mds[i], wpAid, sizeof(wpAid),
            &wpLen, &wpInit, &wpGet);
        if (err == 0) {
            err = test_rsa_alg_id_get(pkey, osslLibCtx, mds[i], osslAid,
                sizeof(osslAid), &osslLen, &osslInit, &osslGet);
        }
        if ((err == 0) && ((wpInit != 1) || (osslInit != 1) ||
                (wpGet != 1) || (osslGet != 1))) {
            err = 1;
        }
        if ((err == 0) && ((wpLen == 0) || (wpLen != osslLen) ||
                (memcmp(wpAid, osslAid, wpLen) != 0))) {
            err = 1;
        }
    }

    /* An unencodable digest must leave the alg-id empty without failing the
     * whole get_ctx_params call. Skip when the digest is unavailable. */
    if (err == 0) {
        err = test_rsa_alg_id_get(pkey, wpLibCtx, "SHA-1", wpAid,
            sizeof(wpAid), &wpLen, &wpInit, &wpGet);
    }
    if ((err == 0) && (wpInit == 1)) {
        PRINT_MSG("RSA PKCS#1 unencodable alg-id stays empty");
        if ((wpGet != 1) || (wpLen != 0)) {
            err = 1;
        }
    }

    /* The PSS signature alg-id must carry the digest, MGF and salt the
     * signature was made with, whatever restrictions the key does or does
     * not have. */
    for (i = 0; (err == 0) && (i < sizeof(mds) / sizeof(mds[0])); i++) {
        PRINT_MSG("RSA-PSS alg-id A/B against OpenSSL");
        err = test_rsa_pss_alg_id_get(pkey, wpLibCtx, mds[i], wpAid,
            sizeof(wpAid), &wpLen);
        if (err == 0) {
            err = test_rsa_pss_alg_id_get(pkey, osslLibCtx, mds[i], osslAid,
                sizeof(osslAid), &osslLen);
        }
        if ((err == 0) && ((wpLen == 0) || (wpLen != osslLen) ||
                (memcmp(wpAid, osslAid, wpLen) != 0))) {
            PRINT_ERR_MSG("RSA-PSS alg-id mismatch for %s: %d vs %d bytes",
                mds[i], (int)wpLen, (int)osslLen);
            err = 1;
        }
    }

    EVP_PKEY_free(pkey);

    return err;
}

#if defined(WP_HAVE_SHA512_224) || defined(WP_HAVE_SHA512_256)
/* EVP_MD_CTX_copy_ex on a partial RSA digest_sign accumulator, exercising
 * the wp_hash_copy() SHA512-224/256 branches. Split into two tests since
 * WP_HAVE_SHA512_224 and WP_HAVE_SHA512_256 are independently defined. */
static int test_rsa_dupctx_verify(EVP_PKEY *pkey, const char *md,
    const unsigned char *msg, size_t msgLen, unsigned char *sig,
    size_t sigLen)
{
    int err;
    EVP_MD_CTX *vCtx = EVP_MD_CTX_new();

    err = vCtx == NULL;
    if (err == 0) {
        err = EVP_DigestVerifyInit_ex(vCtx, NULL, md, wpLibCtx, NULL, pkey,
            NULL) != 1;
    }
    if (err == 0) {
        err = EVP_DigestVerifyUpdate(vCtx, msg, msgLen) != 1;
    }
    if (err == 0) {
        err = EVP_DigestVerifyFinal(vCtx, sig, sigLen) != 1;
    }

    EVP_MD_CTX_free(vCtx);

    return err;
}

static int test_rsa_dupctx_one_digest(const char *md, void *data)
{
    static const unsigned char part1[] = "rsa-dupctx-part1";
    static const unsigned char part2[] = "rsa-dupctx-part2";
    int err = 0;
    EVP_PKEY *pkey = NULL;
    const unsigned char *p = rsa_key_der_2048;
    EVP_MD_CTX *a = NULL;
    EVP_MD_CTX *b = NULL;
    unsigned char sigA[256];
    unsigned char sigB[256];
    size_t sigALen = sizeof(sigA);
    size_t sigBLen = sizeof(sigB);
    unsigned char msg[sizeof(part1) + sizeof(part2)];

    (void)data;

    XMEMCPY(msg, part1, sizeof(part1));
    XMEMCPY(msg + sizeof(part1), part2, sizeof(part2));

    PRINT_MSG("RSA dupctx %s", md);

    pkey = d2i_PrivateKey(EVP_PKEY_RSA, NULL, &p, sizeof(rsa_key_der_2048));
    err = pkey == NULL;

    if (err == 0) {
        a = EVP_MD_CTX_new();
        err = (a == NULL);
    }
    if (err == 0) {
        err = EVP_DigestSignInit_ex(a, NULL, md, wpLibCtx, NULL, pkey,
            NULL) != 1;
    }
    if (err == 0) {
        err = EVP_DigestSignUpdate(a, part1, sizeof(part1)) != 1;
    }
    if (err == 0) {
        b = EVP_MD_CTX_new();
        err = (b == NULL);
    }
    if (err == 0) {
        err = EVP_MD_CTX_copy_ex(b, a) != 1;
    }
    if (err == 0) {
        err = EVP_DigestSignUpdate(a, part2, sizeof(part2)) != 1
            || EVP_DigestSignUpdate(b, part2, sizeof(part2)) != 1;
    }
    if (err == 0) {
        err = EVP_DigestSignFinal(a, sigA, &sigALen) != 1
            || EVP_DigestSignFinal(b, sigB, &sigBLen) != 1;
    }
    if (err == 0) {
        err = test_rsa_dupctx_verify(pkey, md, msg, sizeof(msg), sigA,
                sigALen) != 0
            || test_rsa_dupctx_verify(pkey, md, msg, sizeof(msg), sigB,
                sigBLen) != 0;
        if (err) {
            PRINT_ERR_MSG("RSA dupctx sig verify failed");
        }
    }

    EVP_MD_CTX_free(a);
    EVP_MD_CTX_free(b);
    EVP_PKEY_free(pkey);

    return err;
}
#endif /* WP_HAVE_SHA512_224 || WP_HAVE_SHA512_256 */

#ifdef WP_HAVE_SHA512_224
int test_rsa_sha512_224_dupctx(void *data)
{
    return test_rsa_dupctx_one_digest("SHA512-224", data);
}
#endif /* WP_HAVE_SHA512_224 */

#ifdef WP_HAVE_SHA512_256
int test_rsa_sha512_256_dupctx(void *data)
{
    return test_rsa_dupctx_one_digest("SHA512-256", data);
}
#endif /* WP_HAVE_SHA512_256 */

/*
 * Concurrency: many threads driving one shared EVP_PKEY. Exercises the
 * per-key mutex on the verify, encrypt, decrypt and KEM paths. Run this
 * under ThreadSanitizer - a plain pass proves little on its own.
 */
#if defined(HAVE_PTHREAD) && !defined(WP_SINGLE_THREADED)

#include <pthread.h>

#define WP_CONC_THREADS     4
#define WP_CONC_ITERS       30
#define WP_CONC_RSA_SZ      256

/* Per-thread state; pkey is deliberately shared by every worker. */
typedef struct {
    EVP_PKEY *pkey;
    int       id;
    int       err;
} WP_CONC_ARG;

/* RSASVE encapsulate then decapsulate, checking the secret round-trips. */
static int test_rsa_conc_kem(EVP_PKEY *pkey)
{
    int err;
    EVP_PKEY_CTX *encCtx = NULL;
    EVP_PKEY_CTX *decCtx = NULL;
    unsigned char ct[WP_CONC_RSA_SZ];
    unsigned char secret[WP_CONC_RSA_SZ];
    unsigned char recovered[WP_CONC_RSA_SZ];
    size_t ctLen = sizeof(ct);
    size_t secretLen = sizeof(secret);
    size_t recoveredLen = sizeof(recovered);
    OSSL_PARAM params[2];

    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_KEM_PARAM_OPERATION,
        (char*)"RSASVE", 0);
    params[1] = OSSL_PARAM_construct_end();

    err = (encCtx = EVP_PKEY_CTX_new_from_pkey(wpLibCtx, pkey, NULL)) == NULL;
    if (err == 0) {
        err = EVP_PKEY_encapsulate_init(encCtx, NULL) <= 0;
    }
    if (err == 0) {
        err = EVP_PKEY_CTX_set_params(encCtx, params) != 1;
    }
    if (err == 0) {
        err = EVP_PKEY_encapsulate(encCtx, ct, &ctLen, secret, &secretLen) <= 0;
    }
    if (err == 0) {
        err = (decCtx = EVP_PKEY_CTX_new_from_pkey(wpLibCtx, pkey,
            NULL)) == NULL;
    }
    if (err == 0) {
        err = EVP_PKEY_decapsulate_init(decCtx, NULL) <= 0;
    }
    if (err == 0) {
        err = EVP_PKEY_CTX_set_params(decCtx, params) != 1;
    }
    if (err == 0) {
        err = EVP_PKEY_decapsulate(decCtx, recovered, &recoveredLen, ct,
            ctLen) <= 0;
    }
    if (err == 0) {
        err = (recoveredLen != secretLen) ||
              (memcmp(recovered, secret, secretLen) != 0);
    }

    EVP_PKEY_CTX_free(decCtx);
    EVP_PKEY_CTX_free(encCtx);

    return err;
}

#ifdef WOLFSSL_RSA_KEY_CHECK
/* Pairwise check runs wc_CheckRsaKey() through wp_rsa_validate(). */
static int test_rsa_conc_check(EVP_PKEY *pkey)
{
    int err;
    EVP_PKEY_CTX *ctx = NULL;

    err = (ctx = EVP_PKEY_CTX_new_from_pkey(wpLibCtx, pkey, NULL)) == NULL;
    if (err == 0) {
        err = EVP_PKEY_pairwise_check(ctx) != 1;
    }

    EVP_PKEY_CTX_free(ctx);

    return err;
}
#endif /* WOLFSSL_RSA_KEY_CHECK */

static void* test_rsa_conc_worker(void *arg)
{
    WP_CONC_ARG *a = (WP_CONC_ARG *)arg;
    unsigned char hash[32];
    unsigned char msg[32];
    unsigned char sig[WP_CONC_RSA_SZ];
    unsigned char ct[WP_CONC_RSA_SZ];
    unsigned char nopad[WP_CONC_RSA_SZ];
    size_t sigLen;
    int err = 0;
    int i;

    /* Distinct data per thread so a crossed result is a mismatch. */
    memset(hash, (unsigned char)(0x5A + a->id), sizeof(hash));
    memset(msg, (unsigned char)(0xA5 - a->id), sizeof(msg));
    /* Leading zero keeps the raw value below the modulus. */
    memset(nopad, (unsigned char)(0x33 + a->id), sizeof(nopad));
    nopad[0] = 0;

    for (i = 0; (err == 0) && (i < WP_CONC_ITERS); i++) {
        sigLen = sizeof(sig);
        err = test_pkey_sign(a->pkey, wpLibCtx, hash, sizeof(hash), sig,
            &sigLen, RSA_PKCS1_PADDING, NULL, NULL);
        if (err == 0) {
            err = test_pkey_verify(a->pkey, wpLibCtx, hash, sizeof(hash), sig,
                sigLen, RSA_PKCS1_PADDING, NULL, NULL);
        }
        if (err == 0) {
            err = test_pkey_verify_recover(a->pkey, wpLibCtx, hash,
                sizeof(hash), sig, sigLen, RSA_PKCS1_PADDING);
        }
#ifdef WP_HAVE_SHA256
        if (err == 0) {
            sigLen = sizeof(sig);
            err = test_digest_sign(a->pkey, wpLibCtx, msg, sizeof(msg),
                "SHA256", EVP_sha256(), sig, &sigLen, RSA_PKCS1_PSS_PADDING, 0);
        }
        if (err == 0) {
            err = test_digest_verify(a->pkey, wpLibCtx, msg, sizeof(msg),
                "SHA256", EVP_sha256(), sig, sigLen, RSA_PKCS1_PSS_PADDING, 0);
        }
#endif /* WP_HAVE_SHA256 */
        if (err == 0) {
            err = test_pkey_enc(a->pkey, wpLibCtx, msg, sizeof(msg), ct,
                sizeof(ct), RSA_PKCS1_PADDING, NULL, NULL);
        }
        if (err == 0) {
            err = test_pkey_dec(a->pkey, wpLibCtx, msg, sizeof(msg), ct,
                sizeof(ct), RSA_PKCS1_PADDING, NULL, NULL);
        }
#ifdef WP_HAVE_SHA256
        if (err == 0) {
            err = test_pkey_enc(a->pkey, wpLibCtx, msg, sizeof(msg), ct,
                sizeof(ct), RSA_PKCS1_OAEP_PADDING, EVP_sha256(),
                EVP_sha256());
        }
        if (err == 0) {
            err = test_pkey_dec(a->pkey, wpLibCtx, msg, sizeof(msg), ct,
                sizeof(ct), RSA_PKCS1_OAEP_PADDING, EVP_sha256(),
                EVP_sha256());
        }
#endif /* WP_HAVE_SHA256 */
        if (err == 0) {
            err = test_rsa_conc_kem(a->pkey);
        }
#if defined(WP_HAVE_SHA256) && defined(TEST_RSA_X931_NO_PAD_SIG)
        if (err == 0) {
            sigLen = sizeof(sig);
            err = test_pkey_sign(a->pkey, wpLibCtx, hash, sizeof(hash), sig,
                &sigLen, RSA_X931_PADDING, EVP_sha256(), EVP_sha256());
        }
        if (err == 0) {
            err = test_pkey_verify(a->pkey, wpLibCtx, hash, sizeof(hash), sig,
                sigLen, RSA_X931_PADDING, EVP_sha256(), EVP_sha256());
        }
#endif
#ifdef WOLFSSL_RSA_KEY_CHECK
        if (err == 0) {
            err = test_rsa_conc_check(a->pkey);
        }
#endif /* WOLFSSL_RSA_KEY_CHECK */
#ifdef TEST_RSA_X931_NO_PAD_SIG
        if (err == 0) {
            sigLen = sizeof(sig);
            err = test_pkey_sign(a->pkey, wpLibCtx, nopad, sizeof(nopad), sig,
                &sigLen, RSA_NO_PADDING, NULL, NULL);
        }
        if (err == 0) {
            err = test_pkey_verify(a->pkey, wpLibCtx, nopad, sizeof(nopad), sig,
                sigLen, RSA_NO_PADDING, NULL, NULL);
        }
#endif
        if (err == 0) {
            err = test_pkey_enc(a->pkey, wpLibCtx, nopad, sizeof(nopad), ct,
                sizeof(ct), RSA_NO_PADDING, NULL, NULL);
        }
        if (err == 0) {
            err = test_pkey_dec(a->pkey, wpLibCtx, nopad, sizeof(nopad), ct,
                sizeof(ct), RSA_NO_PADDING, NULL, NULL);
        }
    }

    a->err = err;

    return NULL;
}

int test_rsa_concurrent_ops(void *data)
{
    int err = 0;
    int i;
    int created = 0;
    EVP_PKEY *pkey = NULL;
    const unsigned char *p = rsa_key_der_2048;
    WP_CONC_ARG args[WP_CONC_THREADS];
    pthread_t threads[WP_CONC_THREADS];
    unsigned char warm[32];
    unsigned char warmSig[WP_CONC_RSA_SZ];
    size_t warmLen;

    (void)data;

    PRINT_MSG("Load one RSA key to be shared by every thread");
    pkey = d2i_PrivateKey(EVP_PKEY_RSA, NULL, &p, sizeof(rsa_key_der_2048));
    err = pkey == NULL;

    if (err == 0) {
        /* Buffers are fixed at WP_CONC_RSA_SZ and RSA_NO_PADDING needs
         * an input of exactly the modulus size. */
        err = EVP_PKEY_get_size(pkey) != WP_CONC_RSA_SZ;
    }

    if (err == 0) {
        /* Populate the key's provider-side export cache before threading;
         * OpenSSL's lazy legacy export is not what this test covers. */
        memset(warm, 0x11, sizeof(warm));
        warmLen = sizeof(warmSig);
        err = test_pkey_sign(pkey, wpLibCtx, warm, sizeof(warm), warmSig,
            &warmLen, RSA_PKCS1_PADDING, NULL, NULL);
    }

    if (err == 0) {
        PRINT_MSG("Run concurrent sign/verify/recover/encrypt/decrypt/KEM");
        for (i = 0; i < WP_CONC_THREADS; i++) {
            args[i].pkey = pkey;
            args[i].id = i;
            args[i].err = 0;
        }
        for (i = 0; i < WP_CONC_THREADS; i++) {
            if (pthread_create(&threads[i], NULL, test_rsa_conc_worker,
                    &args[i]) != 0) {
                err = 1;
                break;
            }
            created++;
        }
        for (i = 0; i < created; i++) {
            pthread_join(threads[i], NULL);
        }
        for (i = 0; i < created; i++) {
            if (args[i].err != 0) {
                PRINT_ERR_MSG("Concurrent thread %d failed", i);
                err = args[i].err;
            }
        }
    }

    EVP_PKEY_free(pkey);

    return err;
}

#else

int test_rsa_concurrent_ops(void *data)
{
    (void)data;

    PRINT_MSG("No pthreads in this build - RSA concurrency test not run");

    return 0;
}

#endif /* HAVE_PTHREAD && !WP_SINGLE_THREADED */

int test_rsa_encoder_import_object(void *data)
{
    static const char* names[] = {
        "RSA",
#ifdef WP_RSA_PSS_ENCODING
        "RSA-PSS",
#endif
    };
    int err = 0;
    EVP_PKEY_CTX* ctx = NULL;
    EVP_PKEY* pkey;
    size_t bits = 2048;
    OSSL_PARAM params[2];
    OSSL_PARAM_BLD* bld = NULL;
    OSSL_PARAM* pubParams = NULL;
    BIGNUM* n = NULL;
    BIGNUM* e = NULL;
    size_t i;

    (void)data;

    params[0] = OSSL_PARAM_construct_size_t(OSSL_PKEY_PARAM_RSA_BITS, &bits);
    params[1] = OSSL_PARAM_construct_end();

    /* EVP_PKEY_Q_keygen() rejects RSA-PSS before OpenSSL 3.5. */
    for (i = 0; (err == 0) && (i < ARRAY_SIZE(names)); i++) {
        pkey = NULL;
        err = test_pkey_keygen_params(osslLibCtx, names[i], params, &pkey);
        if (err == 0) {
            err = test_encoder_import_object(names[i], pkey);
        }
        EVP_PKEY_free(pkey);
    }

    /* wolfProvider imports a modulus of at most 8192 bits. */
    pkey = NULL;
    if (err == 0) {
        n = BN_new();
        e = BN_new();
        bld = OSSL_PARAM_BLD_new();
        err = (n == NULL) || (e == NULL) || (bld == NULL);
    }
    if (err == 0) {
        err = (BN_set_bit(n, 16383) != 1) || (BN_set_bit(n, 0) != 1) ||
              (BN_set_word(e, 65537) != 1);
    }
    if (err == 0) {
        err = (OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_N, n) != 1) ||
              (OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_E, e) != 1);
    }
    if (err == 0) {
        err = (pubParams = OSSL_PARAM_BLD_to_param(bld)) == NULL;
    }
    if (err == 0) {
        err = (ctx = EVP_PKEY_CTX_new_from_name(osslLibCtx, "RSA", NULL))
            == NULL;
    }
    if (err == 0) {
        err = EVP_PKEY_fromdata_init(ctx) != 1;
    }
    if (err == 0) {
        err = EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_PUBLIC_KEY, pubParams)
            != 1;
    }
    if (err == 0) {
        err = test_encoder_import_object_rejected("RSA", pkey);
    }

    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(ctx);
    OSSL_PARAM_free(pubParams);
    OSSL_PARAM_BLD_free(bld);
    BN_free(e);
    BN_free(n);

    return err;
}

#endif /* WP_HAVE_RSA */
