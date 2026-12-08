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

SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" &> /dev/null && pwd )"
NUMCPU=${NUMCPU:-8}
WOLFPROV_DEBUG=${WOLFPROV_DEBUG:-0}

if [ "${WOLFSSL_ISFIPS}" = "1" ]; then
    echo "FIPS mode enabled for wp-cs tests"
fi

source ${SCRIPT_DIR}/utils-wolfprovider.sh
source ${SCRIPT_DIR}/utils-openssl.sh

CERT_DIR=$SCRIPT_DIR/../certs
LOG_FILE=$SCRIPT_DIR/test-wp-cs.log

set -o pipefail # pass failures up the pipe
prepend() { # Usage: cmd 2>&1 | prepend "sometext "
    while read line; do echo "${1}${line}"; done
}

kill_servers() {
    if [ "$(jobs -p)" != "" ]; then
        kill $(jobs -p) 2>/dev/null || true
    fi
}

wait_for_server() {
    local log_offset=$1
    local retries=100

    while [ "$retries" -gt 0 ]; do
        if tail -c "+$((log_offset + 1))" "$LOG_FILE" 2>/dev/null |
                grep -q "\[server\] ACCEPT"; then
            return 0
        fi
        if ! kill -0 "$OPENSSL_SERVER_PID" 2>/dev/null; then
            printf "OpenSSL server exited before accepting connections\n"
            return 1
        fi
        retries=$((retries - 1))
        sleep 0.1
    done

    printf "OpenSSL server did not accept connections within 10 seconds\n"
    return 1
}

do_cleanup() {
    sleep 0.5 # flush buffers
    kill_servers
}

do_trap() {
    printf "got trap\n"
    do_cleanup
    date
    exit 1
}

trap do_trap INT TERM

TLS13_ALL_CIPHERS="TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256:TLS_AES_128_CCM_SHA256:TLS_AES_128_CCM_8_SHA256"

TLS13_CIPHERS=(
    TLS_AES_256_GCM_SHA384
    TLS_AES_128_GCM_SHA256
    TLS_AES_128_CCM_SHA256
#    TLS_AES_128_CCM_8_SHA256
)
# FIPS-approved TLS 1.3 cipher suites
TLS13_FIPS_CIPHERS=(
    TLS_AES_256_GCM_SHA384
    TLS_AES_128_GCM_SHA256
)
TLS12_CIPHERS=(
    ECDHE-ECDSA-AES256-GCM-SHA384
    ECDHE-RSA-AES256-GCM-SHA384
    DHE-RSA-AES256-GCM-SHA384
    ECDHE-ECDSA-AES128-GCM-SHA256
    ECDHE-RSA-AES128-GCM-SHA256
    DHE-RSA-AES128-GCM-SHA256
#    ECDHE-ECDSA-AES256-CCM8
    ECDHE-ECDSA-AES256-CCM
#    DHE-RSA-AES256-CCM8
    DHE-RSA-AES256-CCM
#    ECDHE-ECDSA-AES128-CCM8
    ECDHE-ECDSA-AES128-CCM
#    DHE-RSA-AES128-CCM8
    DHE-RSA-AES128-CCM
    ECDHE-ECDSA-AES256-SHA384
    ECDHE-RSA-AES256-SHA384
    DHE-RSA-AES256-SHA256
    ECDHE-ECDSA-AES128-SHA256
    ECDHE-RSA-AES128-SHA256
    DHE-RSA-AES128-SHA256
    ECDHE-ECDSA-AES256-SHA
    ECDHE-RSA-AES256-SHA
    DHE-RSA-AES256-SHA
    ECDHE-ECDSA-AES128-SHA
    ECDHE-RSA-AES128-SHA
    DHE-RSA-AES128-SHA
    AES256-GCM-SHA384
    AES128-GCM-SHA256
#    AES256-CCM8
    AES256-CCM
#    AES128-CCM8
    AES128-CCM
    AES256-SHA256
    AES128-SHA256
    AES256-SHA
    AES128-SHA
)
# FIPS-approved TLS 1.2 cipher suites
TLS12_FIPS_CIPHERS=(
    ECDHE-ECDSA-AES256-GCM-SHA384
    ECDHE-RSA-AES256-GCM-SHA384
    DHE-RSA-AES256-GCM-SHA384
    ECDHE-ECDSA-AES128-GCM-SHA256
    ECDHE-RSA-AES128-GCM-SHA256
    DHE-RSA-AES128-GCM-SHA256
    ECDHE-ECDSA-AES256-CCM
    DHE-RSA-AES256-CCM
    ECDHE-ECDSA-AES128-CCM
    DHE-RSA-AES128-CCM
    ECDHE-ECDSA-AES256-SHA384
    ECDHE-RSA-AES256-SHA384
    DHE-RSA-AES256-SHA256
    ECDHE-ECDSA-AES128-SHA256
    ECDHE-RSA-AES128-SHA256
    DHE-RSA-AES128-SHA256
    AES256-GCM-SHA384
    AES128-GCM-SHA256
    AES256-CCM
    AES128-CCM
    AES256-SHA256
    AES128-SHA256
)
TLS1_CIPHERS=(
    ECDHE-RSA-AES256-SHA
    ECDHE-ECDSA-AES256-SHA
    DHE-RSA-AES256-SHA
    AES256-SHA
    ECDHE-RSA-AES128-SHA
    ECDHE-ECDSA-AES128-SHA
    DHE-RSA-AES128-SHA
    AES128-SHA
)
TLS1_STATIC_CIPHERS=(
    DH-RSA-AES256-SHA
    ECDH-RSA-AES256-SHA
    ECDH-ECDSA-AES256-SHA
    DH-RSA-AES128-SHA
    ECDH-RSA-AES128-SHA
    ECDH-ECDSA-AES128-SHA
    EDH-RSA-DES-CBC3-SHA
    DH-RSA-DES-CBC3-SHA
    ECDH-RSA-DES-CBC3-SHA
    ECDH-ECDSA-DES-CBC3-SHA
)
TLS1_DSS_CIPHERS=(
    DHE-DSS-AES256-SHA
    DH-DSS-AES256-SHA
    DHE-DSS-AES128-SHA
    DH-DSS-AES128-SHA
    EDH-DSS-DES-CBC3-SHA
    DH-DSS-DES-CBC3-SHA
)
TLS1_PSK_CIPHERS=(
    PSK-AES256-CBC-SHA
    PSK-AES128-CBC-SHA
    PSK-3DES-EDE-CBC-SHA
)

# need a unique port since may run the same time as testsuite
generate_port() {
    echo $(($(od -An -N2 /dev/random) % (65535-49512) + 49512))
}

start_openssl_server() { # usage: start_openssl_server [extraArgs]
    local log_offset

    kill_servers
    log_offset=$(wc -c < "$LOG_FILE")

    stdbuf -oL -eL $OPENSSL_BIN s_server -www $1 \
         -cert $CERT_DIR/server-cert.pem -key $CERT_DIR/server-key.pem \
         -dcert $CERT_DIR/server-ecc.pem -dkey $CERT_DIR/ecc-key.pem \
         -accept $OPENSSL_PORT $OPENSSL_ALL_CIPHERS \
         2>&1 | prepend "[server] " >>$LOG_FILE &
    OPENSSL_SERVER_PID=$!

    if ! wait_for_server "$log_offset"; then
        return 1
    fi
}

do_client() { # usage: do_client [extraArgs]
    printf "\t\t$CIPHER ... "
    printf "\n$CIPHER ...\n" >>$LOG_FILE
    if [ "$TLS_VERSION" != "-tls1_3" ]; then
        (echo -n | \
         stdbuf -oL -eL $OPENSSL_BIN s_client $1 \
             -cipher $CIPHER $TLS_VERSION \
             -connect localhost:$OPENSSL_PORT \
             -curves $CURVES \
             2>&1 | prepend "[client] " >>$LOG_FILE
        )
    else
        (echo -n | \
         stdbuf -oL -eL $OPENSSL_BIN s_client $1 \
             -ciphersuites $CIPHER $TLS_VERSION \
             -connect localhost:$OPENSSL_PORT \
             -curves $CURVES \
             2>&1 | prepend "[client] " >>$LOG_FILE
        )
    fi
    if [ "$?" = "0" ]; then
        printf "pass\n" | tee -a $LOG_FILE
    else
        printf "fail\n" | tee -a $LOG_FILE
        FAIL=$((FAIL+1))
    fi
}

do_client_test() { # usage: do_client_test [extraArgs]
#    TLS_VERSION=-tls1
#    printf "\t$TLS_VERSION\n" | tee -a $LOG_FILE
#    for CIPHER in ${TLS1_CIPHERS[@]}; do
#        do_client "$1"
#    done
#
#    TLS_VERSION=-tls1_1
#    printf "\t$TLS_VERSION\n" | tee -a $LOG_FILE
#    for CIPHER in ${TLS1_CIPHERS[@]}; do
#        do_client "$1"
#    done

    # Select cipher suites based on FIPS mode
    if [ "${WOLFSSL_ISFIPS}" = "1" ]; then
        echo "FIPS mode enabled - using FIPS-approved cipher suites only" | tee -a $LOG_FILE
        TLS12_TEST_CIPHERS=("${TLS12_FIPS_CIPHERS[@]}")
        TLS13_TEST_CIPHERS=("${TLS13_FIPS_CIPHERS[@]}")
    else
        echo "Normal mode - using all cipher suites" | tee -a $LOG_FILE
        TLS12_TEST_CIPHERS=("${TLS12_CIPHERS[@]}")
        TLS13_TEST_CIPHERS=("${TLS13_CIPHERS[@]}")
    fi

    TLS_VERSION=-tls1_2
    printf "\t$TLS_VERSION\n" | tee -a $LOG_FILE
    for CIPHER in ${TLS12_TEST_CIPHERS[@]}; do
        do_client "$1"
    done

    TLS_VERSION=-tls1_3
    printf "\t$TLS_VERSION\n" | tee -a $LOG_FILE
    for CIPHER in ${TLS13_TEST_CIPHERS[@]}; do
        do_client "$1"
    done
}

FAIL=0

CURVES=prime256v1
#CURVES=X25519
OPENSSL_ALL_CIPHERS="-cipher ALL -ciphersuites $TLS13_ALL_CIPHERS"
OPENSSL_PORT=$(generate_port)

# Debug git and openssl versions
printf "Environment variables:\n"
env | sort

printf "Git and OpenSSL versions:\n"
which git
git --version || true
which openssl
openssl version -a || true

if [ "${AM_BWRAPPED-}" != "yes" ]; then
    # Perform the build only if not in the bubble
    printf "Cleaning up previous builds\n"
    ${SCRIPT_DIR}/build-wolfprovider.sh --clean --distclean || exit 1
    printf "Building wolfProvider\n"
    ${SCRIPT_DIR}/build-wolfprovider.sh || exit 1

    printf "OPENSSL_BIN: $OPENSSL_BIN\n"
    $OPENSSL_BIN version -a || true

    source ${SCRIPT_DIR}/env-setup
    printf "Updated environment variables:\n"
    env | sort

    bwrap_path="$(command -v bwrap)"
    if [ -n "$bwrap_path" ]; then
        export AM_BWRAPPED=yes
        exec "$bwrap_path" --unshare-net --dev-bind / / "$0" "$@"
    fi
    unset AM_BWRAPPED
fi

printf "Client testing\n" | tee $LOG_FILE
start_openssl_server || exit 1
do_client_test "-provider-path $WOLFPROV_PATH -provider $WOLFPROV_NAME"
kill_servers

printf "Server testing\n" | tee -a $LOG_FILE
start_openssl_server \
    "-provider-path $WOLFPROV_PATH -provider $WOLFPROV_NAME" || exit 1
do_client_test
kill_servers

do_cleanup

if [ "$FAIL" = "0" ]; then
    printf "All tests passed.\n"
else
    printf "$FAIL tests failed.\n"
    exit 1
fi
