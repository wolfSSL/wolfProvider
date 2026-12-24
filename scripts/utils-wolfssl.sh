#!/bin/bash
#
# Copyright (C) 2006-2026 wolfSSL Inc.
#
# This file is part of wolfProvider.
#
# wolfProvider is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 3 of the License, or
# (at your option) any later version.
#
# wolfProvider is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, write to the Free Software
# Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1335, USA
#

SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" &> /dev/null && pwd )"
source ${SCRIPT_DIR}/utils-general.sh

WOLFSSL_GIT=${WOLFSSL_GIT:-"https://github.com/wolfSSL/wolfssl.git"}
# Resolve WOLFSSL_TAG dynamically so we don't have to hand-bump on every release.
# Order: explicit WOLFSSL_TAG (caller override) -> WOLFSSL_LATEST (Jenkins "Resolve
# versions" stage already sets this with zero extra HTTP cost) -> GitHub releases
# API (for local runs without Jenkins) -> hardcoded floor as a last-resort safety
# net in case GitHub is unreachable.
if [ -z "$WOLFSSL_TAG" ]; then
    if [ -n "$WOLFSSL_LATEST" ]; then
        WOLFSSL_TAG="$WOLFSSL_LATEST"
    else
        WOLFSSL_TAG=$(curl -fsSL https://api.github.com/repos/wolfSSL/wolfssl/releases/latest 2>/dev/null \
            | grep -oE '"tag_name"[[:space:]]*:[[:space:]]*"[^"]+"' \
            | head -1 \
            | sed -E 's/.*"([^"]+)"$/\1/')
    fi
fi
WOLFSSL_TAG="${WOLFSSL_TAG:-v5.9.1-stable}"
WOLFSSL_SOURCE_DIR=${SCRIPT_DIR}/../wolfssl-source
WOLFSSL_INSTALL_DIR=${SCRIPT_DIR}/../wolfssl-install
WOLFSSL_ISFIPS=${WOLFSSL_ISFIPS:-0}
WOLFSSL_FIPS_VERSION=${WOLFSSL_FIPS_VERSION:-"5.2.4"}
WOLFSSL_FIPS_CONFIG_OPTS=${WOLFSSL_CONFIG_OPTS:-'--enable-opensslcoexist --enable-dh '}
WOLFSSL_FIPS_CONFIG_CFLAGS=${WOLFSSL_CONFIG_CFLAGS:-"-I${OPENSSL_INSTALL_DIR}/include -DWOLFSSL_OLD_OID_SUM -DWOLFSSL_DH_EXTRA"}
WOLFSSL_CONFIG_OPTS=${WOLFSSL_CONFIG_OPTS:-'--enable-all-crypto --with-eccminsz=192 --with-max-ecc-bits=1024 --enable-opensslcoexist --enable-sha'}
WOLFSSL_CONFIG_CFLAGS=${WOLFSSL_CONFIG_CFLAGS:-"-I${OPENSSL_INSTALL_DIR}/include -DWC_RSA_NO_PADDING -DWOLFSSL_PUBLIC_MP -DHAVE_PUBLIC_FFDHE -DHAVE_FFDHE_6144 -DHAVE_FFDHE_8192 -DWOLFSSL_PSS_LONG_SALT -DWOLFSSL_PSS_SALT_LEN_DISCOVER -DRSA_MIN_SIZE=1024 -DWOLFSSL_OLD_OID_SUM "}
WOLFSSL_PQC_CONFIG_OPTS=""

# Add WC_RNG_SEED_CB when SEED-SRC is enabled (allows custom seed callback for fork safety)
if [ "$WOLFPROV_SEED_SRC" = "1" ]; then
    WOLFSSL_CONFIG_CFLAGS="${WOLFSSL_CONFIG_CFLAGS} -DWC_RNG_SEED_CB"
    WOLFSSL_FIPS_CONFIG_CFLAGS="${WOLFSSL_FIPS_CONFIG_CFLAGS} -DWC_RNG_SEED_CB"
fi

# Enable ML-KEM and ML-DSA in wolfSSL when --enable-pqc is requested.
# Use the canonical FIPS 203 / FIPS 204 flag names, per requested algorithm.
if [ "$WOLFPROV_MLKEM" = "1" ]; then
    WOLFSSL_PQC_CONFIG_OPTS="${WOLFSSL_PQC_CONFIG_OPTS} --enable-mlkem"
fi
if [ "$WOLFPROV_MLDSA" = "1" ]; then
    WOLFSSL_PQC_CONFIG_OPTS="${WOLFSSL_PQC_CONFIG_OPTS} --enable-mldsa"
fi
# 'yes,sha2' selects all 12 FIPS 205 parameter sets; callers may add profiles
# such as verify-only while retaining the same parameter-set coverage.
if [ "$WOLFPROV_SLHDSA" = "1" ]; then
    WOLFSSL_SLHDSA_CONFIG=${WOLFSSL_SLHDSA_CONFIG:-yes,sha2}
    WOLFSSL_PQC_CONFIG_OPTS="${WOLFSSL_PQC_CONFIG_OPTS} --enable-slhdsa=${WOLFSSL_SLHDSA_CONFIG}"
fi
if [ "$WOLFPROV_LMS" = "1" ]; then
    # wolfProvider exposes LMS verification only; build wolfSSL without keygen
    # or signing so those private-key operations are not present.
    WOLFSSL_PQC_CONFIG_OPTS="${WOLFSSL_PQC_CONFIG_OPTS} --enable-lms=verify-only,sha256-192,shake256"
fi
WOLFSSL_CONFIG_OPTS="${WOLFSSL_CONFIG_OPTS}${WOLFSSL_PQC_CONFIG_OPTS}"

WOLFSSL_DEBUG_ASN_TEMPLATE=${DWOLFSSL_DEBUG_ASN_TEMPLATE:-0}
WOLFPROV_DISABLE_ERR_TRACE=${WOLFPROV_DISABLE_ERR_TRACE:-0}
WOLFPROV_DEBUG=${WOLFPROV_DEBUG:-0}
WOLFPROV_BUILD_DEBIAN=${WOLFPROV_BUILD_DEBIAN:-0}
USE_CUR_TAG=${USE_CUR_TAG:-0}

clean_wolfssl() {
    printf "\n"

    if [ "$WOLFPROV_CLEAN" -eq "1" ]; then
        printf "Cleaning wolfSSL ...\n"
        if [ -f "${WOLFSSL_SOURCE_DIR}/Makefile" ]; then
            make -C "${WOLFSSL_SOURCE_DIR}" clean >>$LOG_FILE 2>&1
        fi
        rm -rf "${WOLFSSL_INSTALL_DIR}"
    fi
    if [ "$WOLFPROV_DISTCLEAN" -eq "1" ]; then
        printf "Removing wolfSSL source ...\n"
        rm -rf "${WOLFSSL_SOURCE_DIR}"
        printf "Removing wolfSSL install ...\n"
        rm -rf "${WOLFSSL_INSTALL_DIR}"
    fi
}

# Depends on OPENSSL_INSTALL_DIR
clone_wolfssl() {
    if [ -n "$WOLFSSL_FIPS_BUNDLE" ]; then
        rm -rf ${WOLFSSL_SOURCE_DIR}
        mkdir ${WOLFSSL_SOURCE_DIR}
        cp -pr ${WOLFSSL_FIPS_BUNDLE}/* ${WOLFSSL_SOURCE_DIR}/
    else
        if [ -d ${WOLFSSL_SOURCE_DIR} ] && [ "$USE_CUR_TAG" != "1" ]; then
            check_git_match "${WOLFSSL_TAG}" "${WOLFSSL_SOURCE_DIR}"
        fi

        if [ ! -d ${WOLFSSL_SOURCE_DIR} ]; then
            CLONE_TAG=${USE_CUR_TAG:+${WOLFSSL_TAG_CUR}}
            CLONE_TAG=${CLONE_TAG:-${WOLFSSL_TAG}}

            printf "\tClone wolfSSL ${CLONE_TAG} ... "

            DEPTH_ARG=${WOLFPROV_DEBUG:+""}
            DEPTH_ARG=${DEPTH_ARG:---depth=1}

            # If we are replacing default provider, our current built openssl still
            # links to the default stub and is non-functional. Run the clone with
            # no explicitly LD_LIBRARY_PATH to ensure use of global openssl for clone
            LD_LIBRARY_PATH="" git clone ${DEPTH_ARG} -b ${CLONE_TAG} ${WOLFSSL_GIT} ${WOLFSSL_SOURCE_DIR} >>$LOG_FILE 2>&1
            RET=$?

            if [ $RET != 0 ]; then
                printf "ERROR cloning\n"
                do_cleanup
                exit 1
            fi
            printf "Done.\n"
        else
            printf "\twolfSSL source directory exists: ${WOLFSSL_SOURCE_DIR}\n"
        fi
    fi
}

check_wolfssl_feature() {
    local requested="$1"
    local macro="$2"
    local name="$3"
    local options="${WOLFSSL_INSTALL_DIR}/include/wolfssl/options.h"

    if [ "${requested}" = "1" ] && [ -d "${WOLFSSL_INSTALL_DIR}" ] &&
            ! grep -Eq "^[[:space:]]*#define[[:space:]]+${macro}([[:space:]]|$)" \
                "${options}" 2>/dev/null; then
        printf "ERROR: existing wolfSSL install was built without %s.\n" \
            "${name}"
        printf "Fix: ./scripts/build-wolfprovider.sh --distclean\n"
        exit 1
    fi
}

check_wolfssl_feature_mismatch() {
    check_wolfssl_feature "${WOLFPROV_MLKEM}" WOLFSSL_HAVE_MLKEM ML-KEM
    check_wolfssl_feature "${WOLFPROV_MLDSA}" WOLFSSL_HAVE_MLDSA ML-DSA
    check_wolfssl_feature "${WOLFPROV_LMS}" WOLFSSL_HAVE_LMS LMS
    check_wolfssl_feature "${WOLFPROV_LMS}" WOLFSSL_LMS_SHA256_192 \
        "LMS SHA-256/192 parameter sets"
    check_wolfssl_feature "${WOLFPROV_LMS}" WOLFSSL_LMS_SHAKE256 \
        "LMS SHAKE256 parameter sets"
}

install_wolfssl() {
    # Check if libwolfssl and libwolfssl-dev packages are already installed
    # This is allowed only for wolfSSL, but not for OpenSSL because we want to
    # use the custom OpenSSL built with wolfProvider.
    if [ "$WOLFPROV_PQC" != "1" ] && [ "$WOLFPROV_MLKEM" != "1" ] &&
            [ "$WOLFPROV_MLDSA" != "1" ] &&
            [ "$WOLFPROV_LMS" != "1" ] &&
            command -v dpkg >/dev/null 2>&1; then
        if dpkg -l | grep -q "^ii.*libwolfssl[[:space:]]" && dpkg -l | grep -q "^ii.*libwolfssl-dev[[:space:]]"; then
            # Check if there is a FIPS mismatch
            # If the system wolfSSL is FIPS, we need to be doing a FIPS build
            dpkg -l | grep "^ii.*libwolfssl[[:space:]]" | grep -q "fips"
            fips_mode=$?
            if [ $fips_mode -eq 0 ] && [ "$WOLFSSL_ISFIPS" != "1" ]; then
                printf "ERROR: System wolfSSL is FIPS, but WOLFSSL_ISFIPS is not set to 1\n"
                do_cleanup
                exit 1
            elif [ $fips_mode -ne 0 ] && [ "$WOLFSSL_ISFIPS" != "0" ]; then
                printf "ERROR: System wolfSSL is non-FIPS, but WOLFSSL_ISFIPS is set to 1\n"
                do_cleanup
                exit 1
            fi

            printf "\nSkipping wolfSSL installation - libwolfssl and libwolfssl-dev packages are already installed.\n"
            # Set WOLFSSL_INSTALL_DIR to system installation directory
            WOLFSSL_INSTALL_DIR="/usr"
            return 0
        fi
    fi

    printf "\nInstalling wolfSSL ${WOLFSSL_TAG} ...\n"
    clone_wolfssl
    check_wolfssl_feature_mismatch
    cd ${WOLFSSL_SOURCE_DIR}

    if [ ! -d ${WOLFSSL_INSTALL_DIR} ]; then
        printf "\tConfigure wolfSSL ${WOLFSSL_TAG} ... "

        ./autogen.sh >>$LOG_FILE 2>&1
        CONF_ARGS="-prefix=${WOLFSSL_INSTALL_DIR} ${WOLFSSL_EXTRA_CONFIG_OPTS}"

        if [ "$WOLFPROV_DEBUG" = "1" ]; then
            CONF_ARGS+=" --enable-debug --enable-keylog-export"
            if [[ "$OSTYPE" != "darwin"* ]] && [ "$WOLFPROV_DISABLE_ERR_TRACE" != "1" ]; then
                # macOS doesn't support backtrace
                CONF_ARGS+=" --enable-debug-trace-errcodes=backtrace"
            fi
            WOLFSSL_CONFIG_CFLAGS+=" -DWOLFSSL_LOGGINGENABLED_DEFAULT=1"
        fi
        if [ "$WOLFSSL_DEBUG_ASN_TEMPLATE" = "1" ] && ( [ "$WOLFSSL_ISFIPS" != "1" ] || [ -z "$WOLFSSL_FIPS_BUNDLE" ] ); then
            WOLFSSL_CONFIG_CFLAGS+=" -DWOLFSSL_DEBUG_ASN_TEMPLATE"
        elif [ "$WOLFSSL_DEBUG_ASN_TEMPLATE" = "1" ] && ( [ "$WOLFSSL_ISFIPS" = "1" ] || [ -n "$WOLFSSL_FIPS_BUNDLE" ] ); then
            WOLFSSL_FIPS_CONFIG_CFLAGS+=" -DWOLFSSL_DEBUG_ASN_TEMPLATE"
        fi
        if [ -n "$WOLFSSL_FIPS_BUNDLE" ] || [ "$WOLFSSL_ISFIPS" = "1" ]; then
            if [ -n "$WOLFSSL_FIPS_BUNDLE" ] && [ -z "$WOLFSSL_FIPS_CHECK_TAG" ]; then
                printf "ERROR, must specify tag if using FIPS bundle (v5.2.1, v5.2.4, linuxv5.2.1, v6.0.0, ready)"
                do_cleanup
                exit 1
            fi

            # Determine FIPS tag - use FIPS_CHECK_TAG if provided, default to v5.2.4
            local fips_tag="${WOLFSSL_FIPS_CHECK_TAG}"
            fips_tag="${fips_tag:-v5.2.4}"

            # Determine configure option from tag
            local fips_configure_arg=""
            case "$fips_tag" in
                v5.2.4|linuxv5.2.4)
                    # Distinct module (SP math, PATCH 4) — not the v5/cert4718 base
                    fips_configure_arg="v5.2.4"
                    ;;
                v5.2.3|linuxv5.2.3)
                    # Distinct module (PATCH 3) — not the v5/cert4718 base
                    fips_configure_arg="v5.2.3"
                    ;;
                v5.2.*|v5.3.*|v5.4.*|v5.5.*|linuxv5.*)
                    # v5.2.1/cert4718 and other v5.x map to the base v5 module
                    fips_configure_arg="v5"
                    ;;
                v6.*|linuxv6.*)
                    fips_configure_arg="v6"
                    ;;
                v7.*|linuxv7.*)
                    fips_configure_arg="v7"
                    ;;
                *)
                    # For ready, v5, v6, or other tags, use as-is
                    fips_configure_arg="$fips_tag"
                    ;;
            esac

            if [ -n "$WOLFSSL_FIPS_BUNDLE" ]; then
                printf "using FIPS bundle ${fips_tag} ... "
            else
                printf "with FIPS ${fips_tag} ... "
            fi
            CONF_ARGS+=" --enable-fips=$fips_configure_arg"

            # Internal test-only knob: expose wolfCrypt_SetStatus_fips for the
            # fips_status test. The define reaches the provider and test builds
            # automatically via the generated wolfssl options.h.
            if [ "${WOLFPROV_FIPS_FORCE_FAIL:-}" = "1" ]; then
                WOLFSSL_FIPS_CONFIG_CFLAGS="${WOLFSSL_FIPS_CONFIG_CFLAGS} -DHAVE_FORCE_FIPS_FAILURE"
            fi

            WOLFSSL_CONFIG_OPTS="${WOLFSSL_FIPS_CONFIG_OPTS}${WOLFSSL_PQC_CONFIG_OPTS}"
            WOLFSSL_CONFIG_CFLAGS=$WOLFSSL_FIPS_CONFIG_CFLAGS
            # Only run fips-check if not using a bundle
            if [ -z "$WOLFSSL_FIPS_BUNDLE" ] && [ ! -e "XXX-fips-test" ]; then
                # Determine which FIPS check script to use based on tag
                local fips_check_script=""
                case "$fips_tag" in
                    v5.2.*|v5.3.*|v5.4.*|v5.5.*)
                        fips_check_script="fips-check-PILOT.sh"
                        ;;
                    linuxv5.*|linuxv6.*)
                        fips_check_script="fips-check.sh"
                        ;;
                    *)
                        fips_check_script="fips-check.sh"
                        ;;
                esac

                # Copy fips-check-PILOT.sh from fips-src repo if needed
                if [ "$fips_check_script" = "fips-check-PILOT.sh" ] && [ ! -f "$fips_check_script" ]; then
                    if command -v git >/dev/null 2>&1; then
                        # Try to get the script from fips-src repo
                        if [ -d "../fips-src" ]; then
                            cp ../fips-src/fips-check-PILOT.sh . 2>/dev/null || true
                        fi
                        # If we still can't find it clone it temporarily
                        if [ ! -f "$fips_check_script" ]; then
                            LD_LIBRARY_PATH="" git clone --depth=1 git@github.com:wolfSSL/fips-src.git fips-src >>$LOG_FILE 2>&1
                            cp fips-src/fips-check-PILOT.sh . 2>/dev/null || true
                            rm -rf fips-src
                        fi
                    fi
                    if [ ! -f "$fips_check_script" ]; then
                        printf "ERROR: Could not find fips-check-PILOT.sh script\n"
                        rm -rf ${WOLFSSL_INSTALL_DIR}
                        do_cleanup
                        exit 1
                    fi
                fi

                # Sometimes the system OpenSSL is different than the one we're using.
                # So for the 'git' commands, we'll just use whatever the system comes with.
                if [ "$fips_check_script" = "fips-check-PILOT.sh" ]; then
                    # PILOT script has different usage: [flavor] [keep]
                    # v5.2.1 FIPS base predates DH_MIN_SIZE; scope it to the FIPS build.
                    WOLFSSL_CONFIG_CFLAGS="${WOLFSSL_CONFIG_CFLAGS} -DDH_MIN_SIZE=2048"
                    CPPFLAGS="${CPPFLAGS:-} -DDH_MIN_SIZE=2048" LD_LIBRARY_PATH="" ./$fips_check_script "$fips_tag" keep >$LOG_FILE 2>&1
                    RET_CODE=$?
                else
                    # Regular fips-check.sh usage: [flavor] [keep] [nomakecheck]
                    LD_LIBRARY_PATH="" ./$fips_check_script "$fips_tag" keep nomakecheck >$LOG_FILE 2>&1
                    RET_CODE=$?
                fi
                if [ $RET_CODE != 0 ]; then
                    printf "ERROR checking out FIPS (return code: $RET_CODE)\n"
                    if [ -f "$LOG_FILE" ]; then
                        echo ""
                        echo "==> $fips_check_script output:"
                        cat "$LOG_FILE"
                        echo "==> end $fips_check_script output"
                        echo ""
                    fi
                    rm -rf ${WOLFSSL_INSTALL_DIR}
                    do_cleanup
                    exit 1
                fi

                (cd XXX-fips-test && ./autogen.sh && ./configure ${CONF_ARGS} ${WOLFSSL_CONFIG_OPTS} CFLAGS="${WOLFSSL_CONFIG_CFLAGS}" && make && ./fips-hash.sh) >>$LOG_FILE 2>&1
                if [ $? != 0 ]; then
                    printf "ERROR compiling FIPS version of wolfSSL\n"
                    rm -rf ${WOLFSSL_INSTALL_DIR}
                    do_cleanup
                    exit 1
                fi
            fi
            # Change to test directory for FIPS builds (only when cloning, not for bundles)
            # XXX-fips-test is created by fips-check.sh when cloning from GitHub.
            # Pre-packaged FIPS bundles don't have this directory - they ARE the source tree.
            if [ -z "$WOLFSSL_FIPS_BUNDLE" ] && [ "$WOLFSSL_ISFIPS" = "1" ]; then
                cd XXX-fips-test
            fi
        fi

        ./configure ${CONF_ARGS} ${WOLFSSL_CONFIG_OPTS} CFLAGS="${WOLFSSL_CONFIG_CFLAGS}" >>$LOG_FILE 2>&1
        if [ $? != 0 ]; then
            printf "ERROR running ./configure\n"
            rm -rf ${WOLFSSL_INSTALL_DIR}
            do_cleanup
            exit 1
        fi
        printf "Done.\n"

        printf "\tBuild wolfSSL ${WOLFSSL_TAG} ... "
        make >>$LOG_FILE 2>&1
        if [ $? != 0 ]; then
            printf "ERROR.\n"
            rm -rf ${WOLFSSL_INSTALL_DIR}
            do_cleanup
            exit 1
        fi
        printf "Done.\n"

        if [ -n "$WOLFSSL_FIPS_BUNDLE" ]; then
            ./fips-hash.sh
        fi

        printf "\tInstalling wolfSSL ${WOLFSSL_TAG} ... "
        make install >>$LOG_FILE 2>&1
        if [ $? != 0 ]; then
            printf "ERROR.\n"
            rm -rf ${WOLFSSL_INSTALL_DIR}
            do_cleanup
            exit 1
        fi
        printf "Done.\n"

        if [ "$WOLFSSL_ISFIPS" = "1" ]; then
            printf "\tTesting wolfSSL FIPS ${WOLFSSL_TAG} ... "
            make test >>$LOG_FILE 2>&1
            if [ $? != 0 ]; then
                printf "ERROR.\n"
                rm -rf ${WOLFSSL_INSTALL_DIR}
                do_cleanup
                exit 1
            fi
            # Only the clone path descended into XXX-fips-test; bundles build in
            # wolfssl-source directly. Must mirror the descent guard, else the
            # bundle path pops one level too far.
            if [ -z "$WOLFSSL_FIPS_BUNDLE" ]; then
                cd ..
            fi
            printf "Done.\n"
        fi
    fi

    cd ..
}

init_wolfssl() {
    install_wolfssl
    printf "\twolfSSL ${WOLFSSL_TAG} installed in: ${WOLFSSL_INSTALL_DIR}\n"

    if [ -z $LD_LIBRARY_PATH ]; then
      export LD_LIBRARY_PATH="$WOLFSSL_INSTALL_DIR/lib"
    else
      export LD_LIBRARY_PATH="$WOLFSSL_INSTALL_DIR/lib:$LD_LIBRARY_PATH"
    fi
}
