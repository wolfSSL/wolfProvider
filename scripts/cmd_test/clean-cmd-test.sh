#!/bin/bash
#
# Copyright (C) 2006-2025 wolfSSL Inc.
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

if [ -z "${DO_CMD_TESTS:-}" ]; then
    echo "This script is designed to be called from do-cmd-tests.sh"
    echo "Do not run this script directly - use do-cmd-tests.sh instead"
    exit 1
fi

# Function to clean up specific command test artifacts
clean_cmd_test() {
    local test_type=$1

    # Clean up specific log file
    rm -f "./scripts/cmd_test/${test_type}-test.log"

    # Clean up corresponding output directory
    rm -rf "./${test_type}_outputs"
}

# Function to clean up all command test artifacts
clean_all_cmd_tests() {
    clean_cmd_test "aes"
    clean_cmd_test "ecc"
    clean_cmd_test "hash"
    clean_cmd_test "req"
    clean_cmd_test "rsa"
}
