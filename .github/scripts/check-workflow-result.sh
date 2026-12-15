#!/bin/bash
# check-workflow-result.sh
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

set -e

if [ $# -lt 1 ]; then
    echo "Usage: $0 <test_result> [WOLFPROV_FORCE_FAIL] [TEST_SUITE]"
    exit 1
fi

TEST_RESULT="$1"
WOLFPROV_FORCE_FAIL="${2:-}"
TEST_SUITE="${3:-}"

# Ensure TEST_RESULT is treated as a number
TEST_RESULT=$((TEST_RESULT + 0))

# If test suite is empty treat second arg as test suite
if [ -z "$TEST_SUITE" ]; then
    TEST_SUITE=$WOLFPROV_FORCE_FAIL
    WOLFPROV_FORCE_FAIL=""
fi

if [ "$WOLFPROV_FORCE_FAIL" = "WOLFPROV_FORCE_FAIL=1" ]; then
    # ----- LIBACVP PQC -----
    if [ "$TEST_SUITE" = "libacvp-pqc" ]; then
        if [ "$TEST_RESULT" -ne 0 ] \
            && [ -f "libacvp-pqc.log" ] \
            && grep -q 'ml_kem_round_trip' libacvp-pqc.log \
            && grep -q 'ml_dsa_round_trip' libacvp-pqc.log \
            && grep -q 'slh_dsa_round_trip' libacvp-pqc.log; then
            echo "PASS: libacvp PQC tests failed as expected with force fail enabled"
            exit 0
        elif [ "$TEST_RESULT" -eq 0 ]; then
            echo "FAIL: libacvp PQC tests unexpectedly succeeded with force fail enabled"
            exit 1
        else
            echo "FAIL: libacvp PQC test log does not show all PQC tests"
            exit 1
        fi
    # ----- NGINX PQC -----
    elif [ "$TEST_SUITE" = "nginx-pqc" ]; then
        if [ "$TEST_RESULT" -ne 0 ] \
            && [ -f "nginx-pqc.log" ] \
            && grep -q '^FAIL:' nginx-pqc.log \
            && grep -q '^One or more quantum-safe groups failed\.$' \
                nginx-pqc.log; then
            echo "PASS: nginx PQC groups failed as expected with force fail enabled"
            exit 0
        elif [ "$TEST_RESULT" -eq 0 ]; then
            echo "FAIL: nginx PQC tests unexpectedly succeeded with force fail enabled"
            exit 1
        else
            echo "FAIL: nginx PQC log does not show attempted group failures"
            exit 1
        fi
    # ----- CURL -----
    elif [ "$TEST_SUITE" = "curl" ]; then
        # Under WOLFPROV_FORCE_FAIL=1, wolfProvider deliberately errors on
        # every call, so the curl test-suite is expected to fail somewhere.
        # We don't pin the exact test numbers (they drift across curl
        # versions), but we DO require curl-test.log to exist with at
        # least one TESTFAIL line - otherwise a build/network/infra
        # failure that never actually ran curl would silently pass.
        if [ "$TEST_RESULT" -ne 0 ] \
            && [ -f "curl-test.log" ] \
            && grep -q '^TESTFAIL:' curl-test.log; then
            echo "PASS: curl tests failed (exit $TEST_RESULT) as expected under WOLFPROV_FORCE_FAIL=1"
            exit 0
        elif [ "$TEST_RESULT" -eq 0 ]; then
            echo "FAIL: curl tests unexpectedly succeeded under WOLFPROV_FORCE_FAIL=1"
            exit 1
        else
            echo "FAIL: curl exited $TEST_RESULT but curl-test.log missing/has no TESTFAIL - looks like infra failure, not a real force-fail run"
            exit 1
        fi
    # ----- OPENVPN -----
    elif [ "$TEST_SUITE" = "openvpn" ]; then
        if [ -f "openvpn-test.log" ]; then
            # Extract failed tests from the log
            ACTUAL_FAILS=$(grep -a '^FAIL: ' openvpn-test.log | sed 's/^FAIL: //' | sort)

            # Define expected failures
            EXPECTED_FAILS="auth_token_testdriver crypto_testdriver pkt_testdriver tls_crypt_testdriver"

            # This test may fail when replace-default is enabled
            OPTIONAL_FAILS="provider_testdriver"
            
            # Create temporary files for sorted lists
            TEMP_DIR=$(mktemp -d)
            ACTUAL_SORTED="${TEMP_DIR}/actual_sorted.txt"
            EXPECTED_SORTED="${TEMP_DIR}/expected_sorted.txt"
            OPTIONAL_SORTED="${TEMP_DIR}/optional_sorted.txt"
            EXTRA_SORTED="${TEMP_DIR}/extra_sorted.txt"
            
            # Clean and sort both lists
            echo "$ACTUAL_FAILS" | tr ' ' '\n' | grep -v '^$' | sort > "$ACTUAL_SORTED"
            echo "$EXPECTED_FAILS" | tr ' ' '\n' | grep -v '^$' | sort > "$EXPECTED_SORTED"
            echo "$OPTIONAL_FAILS" | tr ' ' '\n' | grep -v '^$' | sort > "$OPTIONAL_SORTED"

            echo "DEBUG: Actual failed tests: $(tr '\n' ' ' < "$ACTUAL_SORTED")"
            echo "DEBUG: Expected failed tests: $(tr '\n' ' ' < "$EXPECTED_SORTED")"
            echo "DEBUG: Optional failed tests: $(tr '\n' ' ' < "$OPTIONAL_SORTED")"

            # Find missing in actual (in expected but not in actual)
            MISSING=$(comm -23 "$EXPECTED_SORTED" "$ACTUAL_SORTED" | tr '\n' ' ')
            # Find extra in actual (in actual but not in expected)
            comm -13 "$EXPECTED_SORTED" "$ACTUAL_SORTED" > "$EXTRA_SORTED"
            # Strip out optional failures
            EXTRA=$(comm -23 "$EXTRA_SORTED" "$OPTIONAL_SORTED" | tr '\n' ' ')
            # List the optional failures that occurred
            OPTIONAL_FAILS=$(comm -12 "$EXTRA_SORTED" "$OPTIONAL_SORTED" | tr '\n' ' ')

            # Clean up temporary files
            rm -rf "$TEMP_DIR"
            
            echo "Test(s) that should have failed: $MISSING"
            echo "Test(s) that shouldn't have failed: $EXTRA"
            echo "Test(s) that failed (optional): $OPTIONAL_FAILS"

            if [ -z "$MISSING" ] && [ -z "$EXTRA" ]; then
                echo "PASS: Actual failed tests match expected."
                exit 0
            else
                echo "FAIL: Actual failed tests do not match expected."
                exit 1
            fi
        else
            echo "Error: openvpn-test.log not found"
            exit 1
        fi
    # ----- SSSD -----
    elif [ "$TEST_SUITE" = "sssd" ]; then
        if [ -f "sssd-test.log" ]; then
            # Extract failed tests from the log
            ACTUAL_FAILS=$(grep -a '^FAIL: ' sssd-test.log | sed 's/^FAIL: //' | sort)
            
            # Define expected failures
            EXPECTED_FAILS="src/tests/pysss-test.py3.sh pam-srv-tests ssh-srv-tests test_cert_utils sss_certmap_test sysdb-tests crypto-tests"
            
            # Create temporary files for sorted lists
            TEMP_DIR=$(mktemp -d)
            ACTUAL_SORTED="${TEMP_DIR}/actual_sorted.txt"
            EXPECTED_SORTED="${TEMP_DIR}/expected_sorted.txt"
            
            # Clean and sort both lists
            echo "$ACTUAL_FAILS" | tr ' ' '\n' | grep -v '^$' | sort > "$ACTUAL_SORTED"
            echo "$EXPECTED_FAILS" | tr ' ' '\n' | grep -v '^$' | sort > "$EXPECTED_SORTED"
            
            echo "DEBUG: Actual failed tests: $(tr '\n' ' ' < "$ACTUAL_SORTED")"
            echo "DEBUG: Expected failed tests: $(tr '\n' ' ' < "$EXPECTED_SORTED")"
            
            # Find missing in actual (in expected but not in actual)
            MISSING=$(comm -23 "$EXPECTED_SORTED" "$ACTUAL_SORTED" | tr '\n' ' ')
            # Find extra in actual (in actual but not in expected)
            EXTRA=$(comm -13 "$EXPECTED_SORTED" "$ACTUAL_SORTED" | tr '\n' ' ')
            
            # Clean up temporary files
            rm -rf "$TEMP_DIR"
            
            echo "Test(s) that should have failed: $MISSING"
            echo "Test(s) that shouldn't have failed: $EXTRA"
            
            if [ -z "$MISSING" ] && [ -z "$EXTRA" ]; then
                echo "PASS: Actual failed tests match expected."
                exit 0
            else
                echo "FAIL: Actual failed tests do not match expected."
                exit 1
            fi
        else
            echo "Error: sssd-test.log not found"
            exit 1
        fi
    # ----- NET-SNMP -----
    elif [ "$TEST_SUITE" = "net-snmp" ]; then
        if [ -f "net-snmp-test.log" ]; then
            # The failed test count depends on the net-snmp version and build
            NET_SNMP_EXPECTED_FAILS="${NET_SNMP_EXPECTED_FAILS:-29}"
            if grep -q "We failed these $NET_SNMP_EXPECTED_FAILS tests:" net-snmp-test.log && grep -q "Result: FAIL" net-snmp-test.log; then
                echo "PASS: net-snmp tests failed as expected with force fail enabled"
                exit 0
            else
                echo "FAIL: net-snmp tests unexpectedly succeeded with force fail enabled"
                exit 1
            fi
        else
            echo "Error: tests/net-snmp-test.log not found"
            exit 1
        fi
    # ----- NGINX -----
    elif [ "$TEST_SUITE" = "nginx" ]; then
        if [ -f "nginx-test.log" ]; then
            # Check if the test result shows FAIL
            if grep -q "Result: FAIL" nginx-test.log; then
                echo "PASS: nginx tests failed as expected with force fail enabled"
                exit 0
            else
                echo "FAIL: nginx tests unexpectedly succeeded with force fail enabled"
                exit 1
            fi
        else
            echo "Error: nginx-test.log not found"
            exit 1
        fi
    # ----- STUNNEL -----
    elif [ "$TEST_SUITE" = "stunnel" ]; then
        if [ -f "stunnel-test.log" ]; then
            # Check for expected error patterns
            if grep -q "failed: 41" "stunnel-test.log"; then
                echo "PASS: stunnel tests failed as expected with force fail enabled"
                exit 0
            else
                echo "FAIL: stunnel tests unexpectedly succeeded with force fail enabled"
                exit 1
            fi
        else
            echo "Error: stunnel-test.log not found"
            exit 1
        fi
    # ----- OPENSSH -----
    elif [ "$TEST_SUITE" = "openssh" ]; then
        if [ -f "openssh-test.log" ]; then
            # Check for expected PRNGD socket error and exit code 255
            if grep -q "Couldn't connect to PRNGD socket" openssh-test.log && grep -q "Error 255" openssh-test.log; then
                echo "PASS: OpenSSH tests failed as expected with PRNGD socket error"
                exit 0
            else
                echo "FAIL: OpenSSH tests did not fail as expected"
                exit 1
            fi
        else
            echo "Error: openssh-test.log not found"
            exit 1
        fi
    # ----- LIBOAUTH2 -----
    elif [ "$TEST_SUITE" = "liboauth2" ]; then
        if [ -f "liboauth2-test.log" ]; then
            # Check for expected error patterns
            if grep -q "FAIL: check_liboauth2" "liboauth2-test.log"; then
                echo "PASS: liboauth2 tests failed as expected with force fail enabled"
                exit 0
            else
                echo "FAIL: liboauth2 tests unexpectedly succeeded with force fail enabled"
                exit 1
            fi
        else
            echo "Error: liboauth2-test.log not found"
            exit 1
        fi
    # ----- TCPDUMP -----
    elif [ "$TEST_SUITE" = "tcpdump" ]; then
        if [ -f "tcpdump-test.log" ]; then
            # Expect 7 failed tests (ESP/crypto segfaults) in non-FIPS
            # and 2 failed tests in FIPS mode
            if grep -q "Tests passed successfully" tcpdump-test.log; then
                echo "FAIL: tcpdump tests did not fail as expected"
                exit 1
            else
                echo "PASS: tcpdump tests failed as expected with force fail enabled"
                exit 0
            fi
        else
            echo "Error: tcpdump-test.log not found"
            exit 1
        fi
    # ----- IPERF -----
    elif [ "$TEST_SUITE" = "iperf" ]; then
        # The client must fail on an OpenSSL error before sending any data
        if [ "$TEST_RESULT" -ne 0 ] \
            && [ -f "iperf-test.log" ] \
            && grep -q 'error:[0-9A-F]\{8\}:' iperf-test.log \
            && grep -q 'unable to send parameters to server' iperf-test.log \
            && ! grep -q 'sender$' iperf-test.log; then
            echo "PASS: iperf client failed to send its encrypted credentials as expected with force fail enabled"
            exit 0
        elif [ "$TEST_RESULT" -eq 0 ]; then
            echo "FAIL: iperf tests unexpectedly succeeded with force fail enabled"
            exit 1
        else
            echo "FAIL: iperf exited $TEST_RESULT but iperf-test.log is missing or does not show the credential encryption failure"
            exit 1
        fi
    # ----- MOSQUITTO -----
    elif [ "$TEST_SUITE" = "mosquitto" ]; then
        # The broker must fail to create its TLS context
        if [ "$TEST_RESULT" -ne 0 ] \
            && [ -f "mosquitto-test.log" ] \
            && grep -q 'Error: Unable to create TLS context' \
                mosquitto-test.log; then
            echo "PASS: mosquitto broker failed to create its TLS context as expected with force fail enabled"
            exit 0
        elif [ "$TEST_RESULT" -eq 0 ]; then
            echo "FAIL: mosquitto tests unexpectedly succeeded with force fail enabled"
            exit 1
        else
            echo "FAIL: mosquitto exited $TEST_RESULT but mosquitto-test.log is missing or does not show the TLS context failure"
            exit 1
        fi
    # ----- PAM_PKCS11 -----
    elif [ "$TEST_SUITE" = "pam_pkcs11" ]; then
        # Only the authentication without force fail may succeed, and the one
        # under force fail must stop at SoftHSM's PIN check
        if [ "$TEST_RESULT" -ne 0 ] \
            && [ -f "pam-pkcs11-test.log" ] \
            && [ "$(grep -c '^pamtester: successfully authenticated' pam-pkcs11-test.log)" -eq 1 ] \
            && grep -q 'Error 2320: Wrong smartcard PIN' pam-pkcs11-test.log; then
            echo "PASS: pam_pkcs11 authentication failed at the token PIN check as expected with force fail enabled"
            exit 0
        elif [ "$TEST_RESULT" -eq 0 ]; then
            echo "FAIL: pam_pkcs11 tests unexpectedly succeeded with force fail enabled"
            exit 1
        else
            echo "FAIL: pam_pkcs11 exited $TEST_RESULT but pam-pkcs11-test.log does not show one successful authentication and then the token PIN check failure"
            exit 1
        fi
    # ----- GIT-SSH-DR -----
    elif [ "$TEST_SUITE" = "git-ssh-dr" ]; then
        # Every client operation must fail on wolfProvider's RNG
        if [ "$TEST_RESULT" -ne 0 ] \
            && [ -f "git-ssh-dr-test.log" ] \
            && grep -Eq '^Result: 0 succeeded, [1-9][0-9]* failed on the RNG, 0 failed otherwise, 0 skipped$' \
                git-ssh-dr-test.log; then
            echo "PASS: every git over SSH operation failed on the RNG as expected with force fail enabled"
            exit 0
        elif [ "$TEST_RESULT" -eq 0 ]; then
            echo "FAIL: git over SSH tests unexpectedly succeeded with force fail enabled"
            exit 1
        else
            echo "FAIL: git-ssh-dr exited $TEST_RESULT but git-ssh-dr-test.log is missing or shows operations that did not fail on the RNG"
            exit 1
        fi
    else
        if [ $TEST_RESULT -eq 0 ]; then
            echo "$TEST_SUITE tests unexpectedly succeeded with force fail enabled"
            exit 1 # failure was not seen when expected
        else
            echo "$TEST_SUITE tests failed as expected with force fail enabled"
            exit 0 # expected failure occurred
        fi
    fi
elif [ $TEST_RESULT -ne 0 ]; then
    echo "Tests failed unexpectedly"
    exit 1
else
    echo "Tests passed successfully"
    exit 0
fi
