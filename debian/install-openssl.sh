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

# Script to install openSSL packages for Debian
# Clones from Debian repository and builds from source

set -e

REPO_ROOT=${GITHUB_WORKSPACE:-$(git rev-parse --show-toplevel)}

openssl_clone() {
    local debian_version=${1:-bookworm}

    printf "\tDownloading OpenSSL from Debian for $debian_version\n"
    # Ensure deb-src is enabled for each of main, security, and updates.
    # A single "deb-src" entry for main is not sufficient: without the
    # security and updates pockets, 'apt-get source' resolves to the
    # original release version (e.g. 3.0.18) instead of the latest
    # security-patched source (e.g. 3.5.5), which quietly produces stale
    # .debs whose runtime libssl gets clobbered by test-time apt upgrades.
    touch /etc/apt/sources.list
    add_deb_src() {
        local line="$1"
        if ! grep -Fqx "$line" /etc/apt/sources.list; then
            printf "\tAdding: %s\n" "$line"
            echo "$line" >> /etc/apt/sources.list
        fi
    }
    add_deb_src "deb-src http://deb.debian.org/debian ${debian_version} main"
    add_deb_src "deb-src http://deb.debian.org/debian-security ${debian_version}-security main"
    add_deb_src "deb-src http://deb.debian.org/debian ${debian_version}-updates main"

    apt update
    # No -t release pin: apt treats bookworm-security / bookworm-updates as
    # distinct suites, so '-t bookworm' would exclude them even with their
    # deb-src lines configured and always resolve to the original release
    # version. Letting apt pick the highest available version across the
    # configured suites selects the security-patched source (e.g. 3.0.19)
    # when one exists.
    apt-get source openssl

    openssl_dir=$(ls -td openssl-* | head -n 1)
    printf "OpenSSL source directory: $openssl_dir\n"
    cd $openssl_dir
}

# Fetch one exact Debian 13 openssl source version from a snapshot.debian.org
# archive snapshot that carries it, then rework its packaging for Debian 12.
# apt checks the snapshot's Release signature and the source hashes.
openssl_clone_snapshot() {
    local version=$1
    local snapshot=$2
    local apt_dir
    local apt_opts

    if ! [[ "$version" =~ ^[0-9][0-9A-Za-z.+~-]*$ ]] || ! [[ "$snapshot" =~ ^[0-9]{8}T[0-9]{6}Z$ ]]; then
        echo "Invalid --debian-source '$version' or --debian-snapshot '$snapshot'" >&2
        exit 1
    fi

    printf "\tDownloading OpenSSL ${version} source from Debian snapshot ${snapshot}\n"
    apt-get update
    apt-get install -y --no-install-recommends dpkg-dev debhelper libzstd-dev zlib1g-dev

    # Private source list and list cache, so the system's apt never sees Debian 13.
    apt_dir=$(mktemp -d)
    chmod 755 "$apt_dir"
    mkdir -p "$apt_dir/lists/partial"
    echo "deb-src [check-valid-until=no] http://snapshot.debian.org/archive/debian/${snapshot} trixie main" \
        > "$apt_dir/sources.list"
    apt_opts=(-o "Dir::Etc::sourcelist=$apt_dir/sources.list" -o "Dir::Etc::sourceparts=-" \
        -o "Dir::State::lists=$apt_dir/lists")
    apt-get "${apt_opts[@]}" update
    apt-get "${apt_opts[@]}" source "openssl=${version}"
    rm -rf "$apt_dir"

    openssl_dir=$(ls -td openssl-*/ | head -n 1)
    printf "OpenSSL source directory: $openssl_dir\n"
    cd $openssl_dir
    openssl_backport_to_bookworm
}

# Debian 13 packaging -> Debian 12: libssl3 again with the legacy provider in
# it, no FIPS provider (replace-default refuses one), and no Breaks, which
# name Debian 12's own openssh and would block the install.
openssl_backport_to_bookworm() {
    local f
    for f in debian/libssl3t64.*; do
        mv "$f" "debian/libssl3.${f#debian/libssl3t64.}"
    done
    sed -i 's/libssl3t64/libssl3/g' debian/control debian/rules \
        debian/libssl3.symbols debian/libssl3.lintian-overrides
    awk 'BEGIN{RS=""; ORS="\n\n"}
         !/^Package: openssl-provider-(legacy|fips)\n/' debian/control > debian/control.new
    mv debian/control.new debian/control
    sed -i -e 's/dpkg-dev (>= [^)]*)/dpkg-dev/' \
        -e '/^Provides: \${t64:Provides}$/d' \
        -e '/^Replaces: libssl3$/d' \
        -e '/^Breaks: /d' \
        -e 's/, openssl-provider-legacy$//' debian/control
    cat debian/openssl-provider-legacy.install >> debian/libssl3.install
    rm -f debian/openssl-provider-legacy.install debian/openssl-provider-fips.install
    sed -i 's/ enable-fips$//' debian/rules
    sed -i '/fipsmodule.cnf/d' debian/not-installed

    if grep -q 't64\|openssl-provider-\|enable-fips' debian/control debian/rules; then
        echo "Debian 12 backport of the openssl packaging is incomplete" >&2
        exit 1
    fi
}

openssl_patch_version() {
    local replace_default=${1:-0}
    printf "\tPatching OpenSSL version"
    # Patch the OpenSSL version with our BUILD_METADATA
    if [ "$replace_default" = "1" ]; then
        sed -i 's/BUILD_METADATA=.*/BUILD_METADATA=wolfProvider-replace-default/g' VERSION.dat
    else
        sed -i 's/BUILD_METADATA=.*/BUILD_METADATA=wolfProvider/g' VERSION.dat
    fi
    # Patch the OpenSSL RELEASE_DATE field with the current date in the format DD MMM YYYY
    sed -i "s/RELEASE_DATE=.*/RELEASE_DATE=$(date '+%d %b %Y')/g" VERSION.dat
}

openssl_is_patched() {
    # Return 0 if patched, 1 if not
    local file="crypto/provider_predefined.c"

    # File must exist to be patched
    [[ -f "$file" ]] || return 1

    # Any time we see libwolfprov, we're patched
    if grep -q 'libwolfprov' -- "$file"; then
        return 0
    fi

    # Not patched
    return 1
}

openssl_patch() {
    local replace_default=${1:-0}

    if openssl_is_patched; then
        printf "\tOpenSSL already patched\n"
    elif [ "$replace_default" = "1" ]; then
        printf "\tInstalling wolfProvider replace-default provider_predefined.c ... "

        # Drop-in replacement of crypto/provider_predefined.c. We used to
        # apply a unified-diff patch here, but its context lines tracked
        # trivial upstream whitespace reshuffles (e.g. '#ifdef' vs
        # '# ifdef' around STATIC_LEGACY), making it break on every other
        # openssl point release. The replacement file below is output-
        # identical to what the old patch produced and is independent of
        # which upstream version we started from.
        cp ${REPO_ROOT}/patches/provider_predefined.c.replace-default \
            crypto/provider_predefined.c
        if [ $? != 0 ]; then
            printf "ERROR.\n"
            printf "\n\nReplacement copy failed.\n"
            exit 1
        fi
        printf "Done.\n"
    fi
    # Patch the OpenSSL version with our metadata
    openssl_patch_version $replace_default

    DEBFULLNAME="${DEBFULLNAME:-WolfSSL Developer}" DEBEMAIL="${DEBEMAIL:-support@wolfssl.com}" dch -l +wolfprov "Adjust VERSION.dat for custom build"
    DEBIAN_FRONTEND=noninteractive EDITOR=true dpkg-source --commit . adjust-version-dat
}

openssl_build() {
    DEB_BUILD_OPTIONS="parallel=$(nproc) nocheck" dpkg-buildpackage -us -uc
}

openssl_install() {
    # Install all packages in the parent directory
    for file in ../*.deb; do
        if [ -f "$file" ]; then
            packages+=("$file")
        fi
    done

    if [ ${#packages[@]} -eq 0 ]; then
        echo "No packages found in parent directory"
        exit 1
    fi

    printf "Installing packages:\n"
    printf "\t%s\n" "${packages[@]}"
    dpkg -i --force-overwrite ${packages[@]}
}

main() {
    local replace_default=0
    local no_install=0
    local debian_source=
    local debian_snapshot=
    local work_dir=
    local output_dir=

    # Parse command line arguments
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --replace-default)
                replace_default=1
                shift
                ;;
            --no-install)
                no_install=1
                shift
                ;;
            --debian-source)
                debian_source=$2
                shift 2
                ;;
            --debian-snapshot)
                debian_snapshot=$2
                shift 2
                ;;
            -h|--help)
                echo "Usage: $0 [options]"
                echo "  --replace-default      Apply patch to replace default provider"
                echo "  --no-install           Build only, do not install packages"
                echo "  --debian-source VER    Build this exact Debian 13 openssl source version"
                echo "                         (e.g. 3.5.5-1~deb13u1) instead of the release's own"
                echo "  --debian-snapshot TS   snapshot.debian.org timestamp whose Debian 13 carries VER"
                echo "                         (e.g. 20260320T000000Z); required with --debian-source"
                echo "  -h, --help             Show this help message"
                echo "Arguments:"
                echo "  output-directory       Directory to to store built packages (default: mktemp -d)"
                exit 0
                ;;
            --)
                shift
                break
                ;;
            *)
                if [ -z "$output_dir" ]; then
                    output_dir=$1
                else
                    echo "Too many arguments" >&2
                    echo "Use --help for usage information" >&2
                    exit 1
                fi
                shift
                ;;
        esac
    done

    if [ -z "$debian_source" ] || [ -z "$debian_snapshot" ]; then
        if [ -n "$debian_source$debian_snapshot" ]; then
            echo "--debian-source and --debian-snapshot must be given together" >&2
            exit 1
        fi
    fi

    if [ $replace_default -eq 0 ] && [ $no_install -eq 0 ] && [ -z "$debian_source" ]; then
        printf "Using standard OpenSSL build\n"
        apt install -y --reinstall --allow-downgrades --allow-change-held-packages \
            openssl libssl3 libssl-dev
        exit 0
    fi

    if [ -n "output_dir" ]; then
        output_dir=$(realpath $output_dir)
    fi

    work_dir=$(mktemp -d)
    printf "Working directory: $work_dir\n"
    pushd $work_dir 2>&1 > /dev/null

    if [ -n "$debian_source" ]; then
        openssl_clone_snapshot "$debian_source" "$debian_snapshot"
    else
        openssl_clone
    fi
    openssl_patch $replace_default
    openssl_build

    if [ $no_install -eq 0 ]; then
        openssl_install
    fi

    if [ -n "$output_dir" ]; then
        if [ ! -d "$output_dir" ]; then
            printf "Creating output directory: $output_dir\n"
            mkdir -p "$output_dir"
        fi
        cp ../openssl*.deb $output_dir || true
        cp ../libssl*.deb $output_dir || true
    else
        printf "No output directory specified, packages stored in $work_dir\n"
    fi

    printf "Done.\n"
}

# Run main function with all arguments
main "$@"
