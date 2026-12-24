#!/usr/bin/env bash
# Builds wstunnel from upstream's release tag with the patches in external/wstunnel/patches, until upstream releases
# what they carry.
#
# Usage: build-wstunnel.sh build <target> <out-dir>   writes <out-dir>/wstunnel[.exe] and <out-dir>/LICENSE, then runs
#                                                      the stdio tests on that binary; run it on the target's runner
#        build-wstunnel.sh pack <bins-dir> <out-dir>   packs <bins-dir>/<target>/ for every target into <out-dir>,
#                                                      with SHA256SUMS
#        build-wstunnel.sh --pins                      prints the pins as name=value lines, and nothing else
#        build-wstunnel.sh --matrix                    prints the targets as a GitHub Actions matrix (JSON)
#        build-wstunnel.sh --notes <sha>               prints release notes for a build of commit <sha>
# Release archives come only from .github/workflows/wstunnel-build.yaml on fresh hosted runners. Elsewhere the build
# also takes the caller's environment (RUSTFLAGS, CFLAGS and the like) and any .cargo/config.toml in a directory above
# the temporary one, which on Windows includes the user's own ~/.cargo/config.toml.
#
# Needs bash 4.4+, git, rustup with the pinned Rust and the target installed, and on Linux musl-gcc. `pack` needs GNU
# tar, gzip, zip and sha256sum.
#
# To move to upstream tag <new>: rebase <old>..rt/<old> of github.com/bindreams/wstunnel onto <new> as branch rt/<new>,
# leaving Cargo.lock alone (the build fits it to the patched manifests); set rust_version to the newest patch release
# of <new>'s RUST_VERSION; rewrite the patches with
#   git format-patch --zero-commit --no-signature -o external/wstunnel/patches <new>..rt/<new>
# Then a new release. Before publishing one of a new tag, copy at least 10 GiB with scp from Windows through the draft's
# wstunnel and compare the hashes: a stall can start only after several GiB, which CI's 32 MiB does not reach. A new
# release, of a new tag or a new revision, also moves its users: the release tag and version in README.md's "Set up a
# client", and the URL, directory name and sha256 in the e2e job of .github/workflows/ci.yaml.
set -euo pipefail
shopt -s inherit_errexit

source "$(dirname -- "${BASH_SOURCE[0]}")/pack.sh"

# renovate: depName=erebe/wstunnel
wstunnel_tag=v11.1.0
wstunnel_commit=d1bc22c48a26f29d87d2c8de1d09a018e602b7fa
wstunnel_version="${wstunnel_tag#v}"
rust_version=1.97.1

patches="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../external/wstunnel/patches" && pwd)"

# <target> <rust triple> <runner> <cargo profile> [cargo flags...], as upstream's release workflow builds them. Each
# target runs on a runner of its own OS and architecture, because `build` also runs the tests.
targets=(
    "linux_amd64 x86_64-unknown-linux-musl ubuntu-latest release --features=jemalloc"
    "linux_arm64 aarch64-unknown-linux-musl ubuntu-24.04-arm release --features=jemalloc"
    "darwin_amd64 x86_64-apple-darwin macos-26-intel release --features=jemalloc"
    "darwin_arm64 aarch64-apple-darwin macos-latest release --features=jemalloc"
    "windows_amd64 x86_64-pc-windows-msvc windows-2022 release-with-symbols"
)

# Sets triple, runner, profile, flags, exe, kind and archive for target $1; fails on an unknown target.
find_target() {
    local entry
    for entry in "${targets[@]}"; do
        local fields
        read -ra fields <<<"$entry"
        if [[ "${fields[0]}" == "$1" ]]; then
            triple="${fields[1]}"
            runner="${fields[2]}"
            profile="${fields[3]}"
            flags=("${fields[@]:4}")
            exe=""
            kind=unix
            if [[ "$triple" == *-windows-* ]]; then
                exe=.exe
                kind=windows
            fi
            archive="wstunnel_${wstunnel_version}-patched_$1"
            return
        fi
    done
    echo "error: unknown target '$1'" >&2
    exit 2
}

use_pinned_rust() {
    export RUSTUP_TOOLCHAIN="$rust_version" CARGO_HOME="$work/cargo-home" CARGO_TARGET_DIR="$work/target"
    local version; version="$(rustc --version)"
    if [[ "$version" != "rustc $rust_version "* ]]; then
        echo "error: need rustc $rust_version, found $version" >&2
        exit 1
    fi
}

# Clones the pinned tag into $src and checks it is the pinned commit.
clone() {
    # --config writes the setting into the clone, so that `git am` writes LF too; GitHub's Windows images set
    # core.autocrlf=true.
    git clone --quiet --config core.autocrlf=false --depth 1 --branch "$wstunnel_tag" \
        https://github.com/erebe/wstunnel.git "$src"
    local head; head="$(git -C "$src" rev-parse HEAD)"
    if [[ "$head" != "$wstunnel_commit" ]]; then
        echo "error: $wstunnel_tag is $head upstream, pinned $wstunnel_commit" >&2
        exit 1
    fi
}

# Prints "<name> <version>@<source>" for each registry or git package in lock file $1; a git source carries its commit.
lock_packages() {
    awk '/^name = / { name = $3 } /^version = / { version = $3 } /^source = / { print name, version "@" $3 }' "$1" \
        | tr -d '"' \
        | sort -u
}

# Fails if fitting the lock moved a crate off a version upstream locks (one version gone, another come), so that the
# binary is built from upstream's dependency versions. Gaining a version (for what the patches add) or losing one (that
# only removed code used) is allowed.
check_lock_kept() {
    lock_packages "$work/upstream.lock" > "$work/upstream.packages"
    lock_packages Cargo.lock > "$work/fitted.packages"
    local listing
    for listing in upstream fitted; do
        if [[ ! -s "$work/$listing.packages" ]]; then
            echo "error: read no packages from the $listing Cargo.lock" >&2
            exit 1
        fi
    done
    local changed
    changed="$(awk '
        NR == FNR { upstream[$0]; names[$1]; next }
        { fitted[$0]; if (!($0 in upstream) && ($1 in names)) gained[$1] = gained[$1] " " $2 }
        END {
            for (pair in upstream) {
                split(pair, f, " ")
                if (!(pair in fitted) && (f[1] in gained)) print f[1] ": " f[2] " ->" gained[f[1]]
            }
        }' "$work/upstream.packages" "$work/fitted.packages" | sort -u)"
    if [[ -n "$changed" ]]; then
        echo "error: the patches move crates off upstream's locked versions:" >&2
        echo "$changed" >&2
        exit 1
    fi
}

# Fails unless upstream built this tag with our Rust's major.minor.
check_upstream_rust() {
    local workflow="$src/.github/workflows/release.yaml"
    local line
    if ! line="$(grep -E '^[[:space:]]*RUST_VERSION:' "$workflow")"; then
        echo "error: no 'RUST_VERSION:' line in $workflow; pick rust_version by hand" >&2
        exit 1
    fi
    local upstream; upstream="$(sed -E 's/^[[:space:]]*RUST_VERSION:[[:space:]]*"?([0-9]+\.[0-9]+).*$/\1/' <<<"$line")"
    if [[ "$upstream" != "$(cut -d. -f1,2 <<<"$rust_version")" ]]; then
        echo "error: upstream builds $wstunnel_tag with Rust $upstream, rust_version is $rust_version" >&2
        exit 1
    fi
}

# The runners have the DLL, so nothing else here fails when the flag is lost, as it is once upstream sets rustflags for
# a target: cargo then ignores build.rustflags.
check_static_runtime() {
    if grep -qai vcruntime140 "$1"; then
        echo "error: $1 needs VCRUNTIME140.dll, which is not part of Windows" >&2
        exit 1
    fi
}

build() {
    local target="$1" out="$2"
    local triple runner profile flags exe kind archive
    find_target "$target"
    mkdir -p "$out"
    out="$(CDPATH= cd -- "$out" && pwd)"
    work="$(mktemp -d)"
    trap 'rm -rf -- "$work"' EXIT
    src="$work/src"

    use_pinned_rust
    clone
    check_upstream_rust
    git -C "$src" -c user.name=build-wstunnel -c user.email=build-wstunnel@invalid am --quiet "$patches"/*.patch

    local lg_page=12
    if [[ "$triple" == aarch64-* ]]; then
        lg_page=14
    fi
    export JEMALLOC_SYS_WITH_LG_PAGE="$lg_page"
    # cc-rs looks for aarch64-linux-musl-gcc on an aarch64 host; Ubuntu's musl-tools has only musl-gcc. Ubuntu's arm64
    # gcc outlines atomics into libgcc helpers that need glibc's __getauxval, which a musl link lacks.
    if [[ "$triple" == aarch64-unknown-linux-musl ]]; then
        export CC_aarch64_unknown_linux_musl=musl-gcc CFLAGS_aarch64_unknown_linux_musl=-mno-outline-atomics
    fi
    # Links the C runtime in: VCRUNTIME140.dll is not part of Windows.
    # --config joins upstream's build.rustflags; the RUSTFLAGS variable would replace them.
    if [[ "$kind" == windows ]]; then
        flags+=(--config 'build.rustflags=["-Ctarget-feature=+crt-static"]')
    fi

    cd "$src"
    # Fits upstream's Cargo.lock to the patched manifests.
    cp Cargo.lock "$work/upstream.lock"
    cargo metadata --format-version 1 > /dev/null
    check_lock_kept
    cargo build --locked --bin wstunnel --target "$triple" --profile "$profile" "${flags[@]}"

    # Copied before the tests, which build their own variant of the binary into the same path and are pointed at this
    # one instead.
    install -m 755 "$CARGO_TARGET_DIR/$triple/$profile/wstunnel$exe" "$out/"
    install -m 644 LICENSE "$out/"
    if [[ "$kind" == windows ]]; then
        check_static_runtime "$out/wstunnel.exe"
    fi

    WSTUNNEL_BIN="$out/wstunnel$exe" \
        cargo test --locked -p wstunnel-cli --test stdio --target "$triple" --profile "$profile" "${flags[@]}"
}

pack() {
    local bins="$1" out="$2"
    local archives=()
    local entry
    for entry in "${targets[@]}"; do
        local target="${entry%% *}"
        local triple runner profile flags exe kind archive
        find_target "$target"
        archives+=("$(pack_archive "$out" "$archive" "$kind" "$bins/$target/LICENSE" "$bins/$target/wstunnel$exe")")
    done
    write_sums "$out" "${archives[@]}"
}

matrix() {
    local rows=()
    local entry
    for entry in "${targets[@]}"; do
        local target="${entry%% *}"
        local triple runner profile flags exe kind archive
        find_target "$target"
        local ext=.tar.gz
        if [[ "$kind" == windows ]]; then
            ext=.zip
        fi
        rows+=("{\"target\":\"$target\",\"triple\":\"$triple\",\"runner\":\"$runner\",\"archive\":\"$archive$ext\"}")
    done
    local IFS=,
    echo "{\"include\":[${rows[*]}]}"
}

notes() {
    local sha="$1"
    echo "wstunnel $wstunnel_version from upstream tag $wstunnel_tag (commit $wstunnel_commit), with these patches, which"
    echo "upstream has not released:"
    echo
    local patch
    for patch in "$patches"/*.patch; do
        # mailinfo unfolds the Subject header that format-patch wraps, and drops its [PATCH n/m].
        local subject; subject="$(git mailinfo /dev/null /dev/null < "$patch" | sed -n 's/^Subject: //p')"
        if [[ -z "$subject" ]]; then
            echo "error: no subject in $patch" >&2
            exit 1
        fi
        echo "- $subject"
    done
    echo
    echo "Built by scripts/build-wstunnel.sh at $sha."
}

main() {
    case "${1:-}" in
        --pins)
            printf '%s\n' "wstunnel_version=$wstunnel_version" "wstunnel_tag=$wstunnel_tag" \
                "wstunnel_commit=$wstunnel_commit" "rust_version=$rust_version"
            ;;
        --matrix)
            matrix
            ;;
        --notes)
            if [[ $# -ne 2 ]]; then
                echo "usage: $0 --notes <sha>" >&2
                exit 2
            fi
            notes "$2"
            ;;
        build)
            if [[ $# -ne 3 ]]; then
                echo "usage: $0 build <target> <out-dir>" >&2
                exit 2
            fi
            build "$2" "$3"
            ;;
        pack)
            if [[ $# -ne 3 ]]; then
                echo "usage: $0 pack <bins-dir> <out-dir>" >&2
                exit 2
            fi
            pack "$2" "$3"
            ;;
        *)
            echo "usage: $0 build <target> <out-dir> | pack <bins-dir> <out-dir> | --pins | --matrix | --notes <sha>" >&2
            exit 2
            ;;
    esac
}

main "$@"
