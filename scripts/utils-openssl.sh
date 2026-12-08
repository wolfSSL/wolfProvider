#!/bin/bash
#
# Copyright (C) 2006-2024 wolfSSL Inc.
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

#
# OpenSSL 3.5.0
#

SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" &> /dev/null && pwd )"
source ${SCRIPT_DIR}/utils-general.sh

OPENSSL_GIT_URL="https://github.com/openssl/openssl.git"
OPENSSL_TAG=${OPENSSL_TAG:-"openssl-3.5.4"}
OPENSSL_SOURCE_DIR=${SCRIPT_DIR}/../openssl-source
OPENSSL_INSTALL_DIR=$(cd "${SCRIPT_DIR}/.." && pwd -P)/openssl-install
OPENSSL_BIN=${OPENSSL_INSTALL_DIR}/bin/openssl
OPENSSL_TEST=${OPENSSL_SOURCE_DIR}/test
OPENSSL_LIB_DIRS="${OPENSSL_INSTALL_DIR}/lib:${OPENSSL_INSTALL_DIR}/lib64"
OPENSSL_CFLAGS=${OPENSSL_CFLAGS:-""}
OPENSSL_CXXFLAGS=${OPENSSL_CXXFLAGS:-""}
OPENSSL_LDFLAGS=${OPENSSL_LDFLAGS:-"-Wl,-rpath,${OPENSSL_INSTALL_DIR}/lib -Wl,-rpath,${OPENSSL_INSTALL_DIR}/lib64"}

NUMCPU=${NUMCPU:-8}
WOLFPROV_DEBUG=${WOLFPROV_DEBUG:-0}
WOLFPROV_BUILD_DEBIAN=${WOLFPROV_BUILD_DEBIAN:-0}
USE_CUR_TAG=${USE_CUR_TAG:-0}

clean_openssl() {
    printf "\n"

    if [ "$WOLFPROV_CLEAN" -eq "1" ]; then
        printf "Cleaning OpenSSL ...\n"
        if [ -f "${OPENSSL_SOURCE_DIR}/Makefile" ]; then
            make -C "${OPENSSL_SOURCE_DIR}" clean >>$LOG_FILE 2>&1
        fi
        rm -rf "${OPENSSL_INSTALL_DIR}"
    fi
    if [ "$WOLFPROV_DISTCLEAN" -eq "1" ]; then
        printf "Removing OpenSSL source ...\n"
        rm -rf "${OPENSSL_SOURCE_DIR}"
        printf "Removing OpenSSL install ...\n"
        rm -rf "${OPENSSL_INSTALL_DIR}"
    fi
}

clone_openssl() {
    # Check if the source directory exists and is a git repository
    if [ -d ${OPENSSL_SOURCE_DIR} ] && [ "$USE_CUR_TAG" != "1" ] && [ "$WOLFPROV_BUILD_DEBIAN" != "1" ]; then
        check_git_match "${OPENSSL_TAG}" "${OPENSSL_SOURCE_DIR}"
    fi

    if [ ! -d ${OPENSSL_SOURCE_DIR} ]; then
        printf "\tOpenSSL source directory not found: ${OPENSSL_SOURCE_DIR}\n"

        CLONE_TAG=${USE_CUR_TAG:+${OPENSSL_TAG_CUR}}
        CLONE_TAG=${CLONE_TAG:-${OPENSSL_TAG}}

        DEPTH_ARG=${WOLFPROV_DEBUG:+""}
        DEPTH_ARG=${DEPTH_ARG:---depth=1}

        # Check if tag is actually a commit hash
        if [[ "$CLONE_TAG" =~ ^[0-9a-fA-F]{40}$ ]]; then
            git clone ${OPENSSL_GIT_URL} ${OPENSSL_SOURCE_DIR} >>$LOG_FILE 2>&1
            RET=$?
            pushd ${OPENSSL_SOURCE_DIR} >/dev/null
            printf "\tCheckout OpenSSL commit ${CLONE_TAG} ... "
            git checkout ${CLONE_TAG}
            RET=$?
            if [ $RET != 0 ]; then
                printf "ERROR.\n"
                tail -n 100 $LOG_FILE
                do_cleanup
                exit 1
            fi
            printf "Done.\n"
            popd >/dev/null
        else
            printf "\tClone OpenSSL ${CLONE_TAG} from ${OPENSSL_GIT_URL} ... "
            git clone ${DEPTH_ARG} -b ${CLONE_TAG} ${OPENSSL_GIT_URL} ${OPENSSL_SOURCE_DIR} >>$LOG_FILE 2>&1
            RET=$?
        fi

        if [ $RET != 0 ]; then
            printf "ERROR.\n"
            tail -n 100 $LOG_FILE
            do_cleanup
            exit 1
        fi
        printf "Done.\n"

        printf "\tOpenSSL source cloned to: ${OPENSSL_SOURCE_DIR}\n"
        if [ ! -d ${OPENSSL_SOURCE_DIR} ]; then
            printf "ERROR: OpenSSL source directory not found after clone: ${OPENSSL_SOURCE_DIR}\n"
        fi
    else
        printf "\tOpenSSL source directory exists: ${OPENSSL_SOURCE_DIR}\n"
        if [ ! -d ${OPENSSL_SOURCE_DIR}/.git ] && [ "$is_debian_host" != "1" ]; then
            printf "ERROR: OpenSSL source directory is not a git repository: ${OPENSSL_SOURCE_DIR}\n"
            do_cleanup
            exit 1
        fi
    fi
}

is_openssl_patched() {
    # Return 0 if patched, 1 if not
    local dir="${OPENSSL_SOURCE_DIR:?OPENSSL_SOURCE_DIR not set}"
    local file="${dir%/}/crypto/provider_predefined.c"

    # File must exist to be patched
    [[ -f "$file" ]] || return 1

    # Any time we see libwolfprov, we're patched
    if grep -q 'libwolfprov' -- "$file"; then
        return 0
    fi

    # Not patched
    return 1
}

is_libcrypto_num_patched() {
    # Return 0 if patched with provider symbols, 1 if not
    local dir="${OPENSSL_SOURCE_DIR:?OPENSSL_SOURCE_DIR not set}"
    local file="${dir%/}/util/libcrypto.num"

    # File must exist to be patched
    [[ -f "$file" ]] || return 1

    # Check for our provider symbol exports
    if grep -q '^ossl_provider_new' -- "$file"; then
        return 0
    fi

    # Not patched
    return 1
}

is_fips_baseline_patched() {
    # Return 0 if FIPS baseline patched, 1 if not
    local dir="${OPENSSL_SOURCE_DIR:?OPENSSL_SOURCE_DIR not set}"
    local file="${dir%/}/providers/fips/self_test.c"

    # File must exist to be patched
    [[ -f "$file" ]] || return 1

    # Check for distinctive FIPS baseline bypass comment
    if grep -q 'If already running, just return success' -- "$file"; then
        return 0
    fi

    # Not patched
    return 1
}

patch_openssl_version() {
    # Patch the OpenSSL version (wolfProvider/openssl-source/VERSION.dat)
    # with our BUILD_METADATA, depending on the FIPS flag. Either "wolfProvider" or "wolfProvider-fips".
    if [ ${WOLFSSL_ISFIPS:-0} -eq 1 ]; then
        sed -i 's/BUILD_METADATA=.*/BUILD_METADATA=wolfProvider-fips/g' ${OPENSSL_SOURCE_DIR}/VERSION.dat
    else
        sed -i 's/BUILD_METADATA=.*/BUILD_METADATA=wolfProvider-nonfips/g' ${OPENSSL_SOURCE_DIR}/VERSION.dat
    fi

    # Patch the OpenSSL RELEASE_DATE field with the current date in the format DD MMM YYYY
    sed -i "s/RELEASE_DATE=.*/RELEASE_DATE=$(date '+%d %b %Y')/g" ${OPENSSL_SOURCE_DIR}/VERSION.dat
}

patch_openssl() {
    if [ "$WOLFPROV_REPLACE_DEFAULT" = "1" ]; then

        if [ -d "${OPENSSL_INSTALL_DIR}" ]; then
            # If openssl is already installed, patching makes no sense as
            # it will not be rebuilt. It may already be built as patched,
            # just return and let check_openssl_replace_default_mismatch
            # check for the mismatch.
            return 0
        fi

        printf "\tInstalling wolfProvider replace-default provider_predefined.c ... "
        pushd ${OPENSSL_SOURCE_DIR} &> /dev/null

        # Check if already in place
        if is_openssl_patched; then
            printf "Already applied.\n"
            popd &> /dev/null
            return 0
        fi

        # Drop-in replacement of crypto/provider_predefined.c. We used to
        # apply a unified-diff patch here, but its context lines tracked
        # trivial upstream whitespace reshuffles (e.g. '#ifdef' vs
        # '# ifdef' around STATIC_LEGACY), making it break on every other
        # openssl point release. The replacement file below is output-
        # identical to what the old patch produced and is independent of
        # which upstream version we started from.
        cp ${SCRIPT_DIR}/../patches/provider_predefined.c.replace-default \
            crypto/provider_predefined.c >>$LOG_FILE 2>&1
        if [ $? != 0 ]; then
            printf "ERROR.\n"
            printf "\n\nReplacement copy failed. Last 40 lines of log:\n"
            tail -n 40 $LOG_FILE
            do_cleanup
            exit 1
        fi
        patch_openssl_version
        printf "Done.\n"

        popd &> /dev/null
    elif [ "$WOLFPROV_FIPS_BASELINE" = "1" ]; then

        if [ -d "${OPENSSL_INSTALL_DIR}" ]; then
            # If openssl is already installed, patching makes no sense as
            # it will not be rebuilt. It may already be built as patched,
            # just return and let check_openssl_fips_baseline_mismatch
            # check for the mismatch.
            return 0
        fi

        printf "\tApplying OpenSSL FIPS baseline patch ... "
        pushd ${OPENSSL_SOURCE_DIR} &> /dev/null

        # Check if patch is already applied
        if is_fips_baseline_patched; then
            printf "Already applied.\n"
            popd &> /dev/null
            return 0
        fi

        # Apply the FIPS baseline patch using the patcher script
        ${SCRIPT_DIR}/patch-openssl-fips.sh \
            --openssl-src="${OPENSSL_SOURCE_DIR}" \
            --fips-version="${WOLFSSL_FIPS_CHECK_TAG:-v5.2.4}" >>$LOG_FILE 2>&1
        if [ $? != 0 ]; then
            printf "ERROR.\n"
            printf "\n\nFIPS baseline patch application failed. Last 40 lines of log:\n"
            tail -n 40 $LOG_FILE
            do_cleanup
            exit 1
        fi
        patch_openssl_version
        printf "Done.\n"

        popd &> /dev/null

        printf "\n"
        printf "    ╔════════════════════════════════════════════════════════════════════╗\n"
        printf "    ║                            *** WARNING ***                         ║\n"
        printf "    ╠════════════════════════════════════════════════════════════════════╣\n"
        printf "    ║  OpenSSL has been PATCHED with FIPS baseline modifications         ║\n"
        printf "    ║                                                                    ║\n"
        printf "    ║  Changes:                                                          ║\n"
        printf "    ║  • Many algorithms removed from default/FIPS/legacy providers      ║\n"
        printf "    ║  • FIPS POST (Power-On Self Test) BYPASSED                         ║\n"
        printf "    ║                                                                    ║\n"
        printf "    ║  >> DO NOT USE THIS BUILD IN PRODUCTION                            ║\n"
        printf "    ║  >> This build is for FIPS BASELINE TESTING ONLY                   ║\n"
        printf "    ║  >> NOT FIPS COMPLIANT                                             ║\n"
        printf "    ╚════════════════════════════════════════════════════════════════════╝\n"
        printf "\n"
    else
        printf "\tPatching OpenSSL version only ... "
        pushd ${OPENSSL_SOURCE_DIR} &> /dev/null
        patch_openssl_version
        printf "Done.\n"
        popd &> /dev/null
    fi

    # Patch libcrypto.num for replace-default-testing mode
    if [ "$WOLFPROV_REPLACE_DEFAULT_TESTING" = "1" ] && [ "$WOLFPROV_REPLACE_DEFAULT" = "1" ]; then
        if [ -d "${OPENSSL_INSTALL_DIR}" ]; then
            # OpenSSL already installed, skip patching
            return 0
        fi

        printf "\tPatching libcrypto.num for provider symbol exports ... "
        export OPENSSL_SOURCE_DIR
        ${SCRIPT_DIR}/patch-libcrypto-exports.sh >>$LOG_FILE 2>&1
        if [ $? != 0 ]; then
            printf "ERROR.\n"
            printf "\n\nLibcrypto.num patch failed. Last 40 lines of log:\n"
            tail -n 40 $LOG_FILE
            do_cleanup
            exit 1
        fi
        printf "Done.\n"

        printf "\n"
        printf "    ╔════════════════════════════════════════════════════════════════════╗\n"
        printf "    ║                            *** WARNING ***                         ║\n"
        printf "    ╠════════════════════════════════════════════════════════════════════╣\n"
        printf "    ║  OpenSSL has been PATCHED to export internal provider symbols      ║\n"
        printf "    ║  for unit testing purposes.                                        ║\n"
        printf "    ║                                                                    ║\n"
        printf "    ║  >> DO NOT USE THIS BUILD IN PRODUCTION                            ║\n"
        printf "    ║  >> This build is for TESTING ONLY                                 ║\n"
        printf "    ║                                                                    ║\n"
        printf "    ║  Internal symbols exported: ossl_provider_new, ossl_provider_*    ║\n"
        printf "    ║                             ossl_default_provider_init             ║\n"
        printf "    ╚════════════════════════════════════════════════════════════════════╝\n"
        printf "\n"
    fi
}

check_openssl_replace_default_mismatch() {
    local openssl_is_patched=0

    # Check if the source was patched for --replace-default
    if is_openssl_patched; then
        openssl_is_patched=1
        printf "INFO: OpenSSL source modified - wolfProvider integrated as default provider (non-stock build).\n"
    fi

    # Check for mismatch
    if [ "$WOLFPROV_REPLACE_DEFAULT" = "1" ] && [ "$openssl_is_patched" = "0" ]; then
        printf "ERROR: --replace-default build mode mismatch!\n"
        printf "Existing OpenSSL was built WITHOUT --replace-default patch\n"
        printf "Current request: --replace-default build\n\n"
        printf "Fix: ./scripts/build-wolfprovider.sh --distclean\n"
        printf "Then rebuild with desired configuration.\n"
        exit 1
    elif [ "$WOLFPROV_REPLACE_DEFAULT" != "1" ] && [ "$openssl_is_patched" = "1" ]; then
        printf "ERROR: Standard build mode mismatch!\n"
        printf "Existing OpenSSL was built WITH --replace-default patch\n"
        printf "Current request: standard build\n\n"
        printf "Fix: ./scripts/build-wolfprovider.sh --distclean\n"
        printf "Then rebuild with desired configuration.\n"
        exit 1
    fi
}

check_replace_default_testing_mismatch() {
    local libcrypto_is_patched=0

    # Check if libcrypto.num was patched for --enable-replace-default-testing
    if is_libcrypto_num_patched; then
        libcrypto_is_patched=1
        printf "INFO: OpenSSL libcrypto.num patched with internal provider symbol exports (testing build).\n"
    fi

    # Check for mismatch
    if [ "$WOLFPROV_REPLACE_DEFAULT_TESTING" = "1" ] && [ "$libcrypto_is_patched" = "0" ]; then
        printf "ERROR: --enable-replace-default-testing build mode mismatch!\n"
        printf "Existing OpenSSL was built WITHOUT libcrypto.num patch\n"
        printf "Current request: --enable-replace-default-testing build\n\n"
        printf "Fix: ./scripts/build-wolfprovider.sh --distclean\n"
        printf "Then rebuild with desired configuration.\n"
        exit 1
    elif [ "$WOLFPROV_REPLACE_DEFAULT_TESTING" != "1" ] && [ "$libcrypto_is_patched" = "1" ]; then
        printf "ERROR: Standard build mode mismatch!\n"
        printf "Existing OpenSSL was built WITH libcrypto.num patch (testing mode)\n"
        printf "Current request: standard build\n\n"
        printf "This OpenSSL build exports internal provider symbols and should NOT be used.\n"
        printf "Fix: ./scripts/build-wolfprovider.sh --distclean\n"
        printf "Then rebuild with desired configuration.\n"
        exit 1
    fi
}

check_openssl_fips_baseline_mismatch() {
    local fips_baseline_is_patched=0

    # Check if the source was patched for FIPS baseline
    if is_fips_baseline_patched; then
        fips_baseline_is_patched=1
        printf "INFO: OpenSSL source modified - FIPS baseline patch applied (reduced algorithm set, bypassed POST).\n"
    fi

    # Check for mismatch
    if [ "$WOLFPROV_FIPS_BASELINE" = "1" ] && [ "$fips_baseline_is_patched" = "0" ]; then
        printf "ERROR: --enable-fips-baseline build mode mismatch!\n"
        printf "Existing OpenSSL was built WITHOUT FIPS baseline patch\n"
        printf "Current request: --enable-fips-baseline build\n\n"
        printf "Fix: ./scripts/build-wolfprovider.sh --distclean\n"
        printf "Then rebuild with desired configuration.\n"
        exit 1
    elif [ "$WOLFPROV_FIPS_BASELINE" != "1" ] && [ "$fips_baseline_is_patched" = "1" ]; then
        printf "ERROR: Standard build mode mismatch!\n"
        printf "Existing OpenSSL was built WITH FIPS baseline patch\n"
        printf "Current request: standard build\n\n"
        printf "Fix: ./scripts/build-wolfprovider.sh --distclean\n"
        printf "Then rebuild with desired configuration.\n"
        exit 1
    fi
}

check_openssl_lms_mismatch() {
    local config="${OPENSSL_INSTALL_DIR}/include/openssl/configuration.h"

    if [ "${WOLFPROV_LMS}" != "1" ] || [ ! -d "${OPENSSL_INSTALL_DIR}" ]; then
        return 0
    fi
    if [ ! -f "${config}" ]; then
        printf "ERROR: existing OpenSSL install is incomplete (%s missing).\n" \
            "${config}"
        printf "Fix: ./scripts/build-wolfprovider.sh --distclean\n"
        exit 1
    fi
    if grep -Eq '^[[:space:]]*#[[:space:]]*define[[:space:]]+OPENSSL_NO_LMS' \
            "${config}"; then
        printf "ERROR: existing OpenSSL install was built without LMS.\n"
        printf "Fix: ./scripts/build-wolfprovider.sh --distclean\n"
        exit 1
    fi
}

install_openssl() {
    printf "\nInstalling OpenSSL ${OPENSSL_TAG} ...\n"
    clone_openssl
    patch_openssl
    check_openssl_replace_default_mismatch
    check_openssl_fips_baseline_mismatch
    check_replace_default_testing_mismatch
    check_openssl_lms_mismatch

    pushd ${OPENSSL_SOURCE_DIR} &> /dev/null

    if [ ! -d ${OPENSSL_INSTALL_DIR} ]; then
        printf "\tConfigure OpenSSL ${OPENSSL_TAG} ... "

        # Build configure command
        CONFIG_CMD="./config shared --prefix=${OPENSSL_INSTALL_DIR}"
        if [ "$WOLFPROV_DEBUG" = "1" ]; then
            CONFIG_CMD+=" enable-trace --debug"
        fi
        if [ "${WOLFPROV_LMS}" = "1" ]; then
            CONFIG_CMD+=" enable-lms"
        fi
        # Replace-default builds skip the OpenSSL test suite for speed, unless
        # --enable-openssl-test asks for it (e.g. CI that runs evp_test).
        if [ "$WOLFPROV_REPLACE_DEFAULT" = "1" ] && \
           [ "$WOLFPROV_OPENSSL_TEST" != "1" ]; then
            CONFIG_CMD+=" no-external-tests no-tests"
        fi

        # Scope flags to ./config: OpenSSL bakes LDFLAGS (rpath) in at configure time.
        CFLAGS="${OPENSSL_CFLAGS}" CXXFLAGS="${OPENSSL_CXXFLAGS}" LDFLAGS="${OPENSSL_LDFLAGS}" \
            $CONFIG_CMD >>$LOG_FILE 2>&1
        RET=$?
        if [ $RET != 0 ]; then
            printf "ERROR.\n"
            rm -rf ${OPENSSL_INSTALL_DIR}
            do_cleanup
            exit 1
        fi
        printf "Done.\n"

        printf "\tBuild OpenSSL ${OPENSSL_TAG} ... "
        make -j$NUMCPU >>$LOG_FILE 2>&1
        if [ $? != 0 ]; then
            printf "ERROR.\n"
            rm -rf ${OPENSSL_INSTALL_DIR}
            do_cleanup
            exit 1
        fi
        printf "Done.\n"

        printf "\tInstalling OpenSSL ${OPENSSL_TAG} ... "
        make -j$NUMCPU install >>$LOG_FILE 2>&1
        if [ $? != 0 ]; then
            printf "ERROR.\n"
            rm -rf ${OPENSSL_INSTALL_DIR}
            do_cleanup
            exit 1
        fi
        printf "Done.\n"
    fi

    popd &> /dev/null
}

init_openssl() {
    WOLFPROV_BUILD_DEBIAN=${WOLFPROV_BUILD_DEBIAN:-0}
    
    if [ $WOLFPROV_BUILD_DEBIAN -eq 1 ]; then
        OPENSSL_OPTS=
        if [ "$WOLFPROV_REPLACE_DEFAULT" = "1" ]; then
            OPENSSL_OPTS+=" --replace-default"
        fi
        $SCRIPT_DIR/debian/install-openssl.sh $OPENSSL_OPTS --output-dir ${REPO_DIR}/..
    else
        install_openssl
    fi
    printf "\tOpenSSL ${OPENSSL_TAG} installed in: ${OPENSSL_INSTALL_DIR}\n"

    if [ -z $LD_LIBRARY_PATH ]; then
      export LD_LIBRARY_PATH=${OPENSSL_LIB_DIRS}
    else
      export LD_LIBRARY_PATH=${OPENSSL_LIB_DIRS}:$LD_LIBRARY_PATH
    fi
}
