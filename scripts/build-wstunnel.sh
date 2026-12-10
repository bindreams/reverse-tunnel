#!/usr/bin/env bash
# Builds wstunnel from upstream's release tag with the patches in external/wstunnel/patches, until upstream releases
# what they carry.
#
# Usage: build-wstunnel.sh build <target> <out-dir>   writes <out-dir>/wstunnel[.exe] and <out-dir>/LICENSE, then runs
#                                                      the stdio tests; run it on a host of the target's OS and arch
#        build-wstunnel.sh pack <bins-dir> <out-dir>   packs <bins-dir>/<target>/ for every target into <out-dir>,
#                                                      with SHA256SUMS
#        build-wstunnel.sh --pins                      prints the pins as name=value lines, and nothing else
# Needs bash 4.4+, git, rustup with the pinned Rust and the target installed, and on Linux musl-gcc. `pack` needs GNU tar, gzip,
# zip and sha256sum.
#
# To move to a new upstream tag: rebase branch rt/<tag> of github.com/bindreams/wstunnel onto it, leaving Cargo.lock
# alone (the build fits it to the patched manifests); set rust_version to the newest patch release of the new tag's
# RUST_VERSION; rewrite the patches with
#   git format-patch --zero-commit --no-signature -o external/wstunnel/patches <tag>..rt/<tag>
# Then a new release, and the README and e2e moved to it.
set -euo pipefail
shopt -s inherit_errexit

source "$(dirname -- "${BASH_SOURCE[0]}")/pack.sh"

# renovate: depName=erebe/wstunnel
wstunnel_tag=v11.1.0
wstunnel_commit=d1bc22c48a26f29d87d2c8de1d09a018e602b7fa
wstunnel_version="${wstunnel_tag#v}"
rust_version=1.97.1

patches="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../external/wstunnel/patches" && pwd)"

# <target> <rust triple> <cargo flags...>, as upstream's release workflow builds them.
targets=(
    "linux_amd64 x86_64-unknown-linux-musl --release --features=jemalloc"
    "linux_arm64 aarch64-unknown-linux-musl --release --features=jemalloc"
    "darwin_amd64 x86_64-apple-darwin --release --features=jemalloc"
    "darwin_arm64 aarch64-apple-darwin --release --features=jemalloc"
    "windows_amd64 x86_64-pc-windows-msvc --profile release-with-symbols"
)

# Sets `triple` and `flags` for target $1; fails on an unknown target.
find_target() {
    local entry
    for entry in "${targets[@]}"; do
        local fields
        read -ra fields <<<"$entry"
        if [[ "${fields[0]}" == "$1" ]]; then
            triple="${fields[1]}"
            flags=("${fields[@]:2}")
            return
        fi
    done
    echo "error: unknown target '$1'" >&2
    exit 2
}

# Settings that change the binary are fixed, and no config or cache of the caller's takes part: cargo's and those cc-rs
# reads for the C in aws-lc-sys and jemalloc.
fix_cargo_env() {
    unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS RUSTC RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER
    local name
    while IFS= read -r name; do
        unset "$name"
    done < <(compgen -e \
        | grep -E '^(CARGO_(BUILD|PROFILE|TARGET)_|((TARGET|HOST)_)?(CC|CXX|AR|CFLAGS|CXXFLAGS|CPPFLAGS|LDFLAGS|ARFLAGS)($|_)|CRATE_CC_)' \
        || true)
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

# Cargo also reads .cargo/config.toml in every directory above the one it runs in, and the temporary directory may be
# under the caller's home: on Windows it always is.
check_no_parent_config() {
    local dir; dir="$(dirname -- "$src")"
    # Git Bash's /tmp is a mount; cargo sees the Windows path, so walk that.
    if command -v cygpath > /dev/null; then
        dir="$(cygpath -m "$dir")"
    fi
    while true; do
        local config
        for config in "$dir/.cargo/config.toml" "$dir/.cargo/config"; do
            if [[ -e "$config" ]]; then
                echo "error: $config would apply to the build; set TMPDIR to a directory outside it" >&2
                exit 1
            fi
        done
        if [[ "$dir" == "$(dirname -- "$dir")" ]]; then
            return
        fi
        dir="$(dirname -- "$dir")"
    done
}

# Prints "<name> <version>" for each registry or git package in lock file $1.
lock_packages() {
    awk '/^name = / { name = $3 } /^version = / { version = $3 } /^source = / { print name, version }' "$1" \
        | tr -d '"' \
        | sort -u
}

# Fails if fitting the lock moved a crate off a version upstream locks (one version gone, another come), so that the
# binary is built from upstream's dependency versions. A crate may gain a second version for what the patches add, or
# lose one only what the patches remove used.
check_lock_kept() {
    local changed
    changed="$(awk '
        NR == FNR { upstream[$0]; names[$1]; next }
        { fitted[$0]; if (!($0 in upstream) && ($1 in names)) gained[$1] = gained[$1] " " $2 }
        END {
            for (pair in upstream) {
                split(pair, f, " ")
                if (!(pair in fitted) && (f[1] in gained)) print f[1] ": " f[2] " ->" gained[f[1]]
            }
        }' <(lock_packages "$work/upstream.lock") <(lock_packages Cargo.lock) | sort -u)"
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

build() {
    local target="$1" out="$2"
    local triple flags
    find_target "$target"
    mkdir -p "$out"
    out="$(CDPATH= cd -- "$out" && pwd)"
    work="$(mktemp -d)"
    trap 'rm -rf -- "$work"' EXIT
    src="$work/src"

    fix_cargo_env
    clone
    check_no_parent_config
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

    cd "$src"
    # Fits upstream's Cargo.lock to the patched manifests.
    cp Cargo.lock "$work/upstream.lock"
    cargo metadata --format-version 1 > /dev/null
    check_lock_kept
    cargo build --locked --bin wstunnel --target "$triple" "${flags[@]}"

    local profile=release
    if [[ "${flags[*]}" == *release-with-symbols* ]]; then
        profile=release-with-symbols
    fi
    local exe=""
    if [[ "$triple" == *windows* ]]; then
        exe=.exe
    fi
    # Copied before the tests: they build their own variant of the binary into the same path.
    install -m 755 "$CARGO_TARGET_DIR/$triple/$profile/wstunnel$exe" "$out/"
    install -m 644 LICENSE "$out/"

    cargo test --locked -p wstunnel-cli --test stdio --target "$triple" "${flags[@]}"
}

pack() {
    local bins="$1" out="$2"
    mkdir -p "$out"
    out="$(CDPATH= cd -- "$out" && pwd)"
    local archives=()
    local entry
    for entry in "${targets[@]}"; do
        local target="${entry%% *}"
        local kind=unix exe=""
        if [[ "$target" == windows_* ]]; then
            kind=windows
            exe=.exe
        fi
        local archive
        archive="$(pack_archive "$out" "wstunnel_${wstunnel_version}-patched_${target}" "$kind" \
            "$bins/$target/LICENSE" "$bins/$target/wstunnel$exe")"
        archives+=("$archive")
    done
    write_sums "$out" "${archives[@]}"
}

main() {
    case "${1:-}" in
        --pins)
            printf '%s\n' "wstunnel_version=$wstunnel_version" "wstunnel_tag=$wstunnel_tag" \
                "wstunnel_commit=$wstunnel_commit" "rust_version=$rust_version"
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
            echo "usage: $0 build <target> <out-dir> | pack <bins-dir> <out-dir> | --pins" >&2
            exit 2
            ;;
    esac
}

main "$@"
