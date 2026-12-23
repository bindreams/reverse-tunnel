#!/usr/bin/env bash
# Builds frp from the Go module proxy with the pinned Go and packs it in upstream's archive layout.
#
# Usage: build-frp.sh <out-dir>
#        build-frp.sh --pins    prints frp_version, go_version and frp_sum as name=value lines, and nothing else
#        build-frp.sh --matrix  prints the targets as a GitHub Actions matrix (JSON); needs jq
# Writes one archive per target, each with frp's LICENSE (Apache-2.0 asks for it), and SHA256SUMS (archives only) into
# <out-dir>. Needs the pinned Go, bash 4.4+, GNU tar, gzip, zip and sha256sum. Fails if the module's sum is not the pinned one.
# Go gets its own GOPATH and caches in a temporary directory, so every run downloads and builds from scratch. Settings
# saved with `go env -w` are ignored; GOTOOLCHAIN, GOSUMDB, GOPRIVATE and GONOSUMDB are fixed; other download settings
# come from the environment.
set -euo pipefail
# `build` runs in $(...), which does not inherit -e otherwise.
shopt -s inherit_errexit

source "$(dirname -- "${BASH_SOURCE[0]}")/pack.sh"

frp_module=github.com/fatedier/frp
# renovate: datasource=github-tags depName=fatedier/frp
frp_version=0.71.1
# renovate: datasource=golang-version depName=go
go_version=1.27.4
# The module zip's hash, as go.sum writes it. The zip's go.mod fixes each dependency's version; `go install` checks
# their hashes against the checksum database.
frp_sum='h1:ZxKvRjQO19Y6XAVGJh3kYHQ6Jp9LDoPhUEtSN79Txk4='

# <os> <arch> <runner that checks it> <tools...>.
targets=(
    "linux amd64 ubuntu-latest frpc frps"
    "linux arm64 ubuntu-24.04-arm frpc frps"
    "darwin amd64 macos-26-intel frpc"
    "darwin arm64 macos-latest frpc"
    "windows amd64 windows-latest frpc"
)

check_go() {
    local version; version="$(go env GOVERSION)"
    if [[ "$version" != "go$go_version" ]]; then
        echo "error: need go$go_version, found $version" >&2
        exit 1
    fi
}

check_sum() {
    local json
    # On failure, the reason is in the JSON on stdout.
    if ! json="$(go mod download -json "$frp_module@v$frp_version")"; then
        echo "$json" >&2
        exit 1
    fi
    local sum; sum="$(sed -n 's/^[[:space:]]*"Sum": "\([^"]*\)",\{0,1\}$/\1/p' <<<"$json")"
    if [[ "$sum" != "$frp_sum" ]]; then
        echo "error: $frp_module@v$frp_version has sum '$sum', want '$frp_sum'" >&2
        exit 1
    fi
}

# Prints the path of the built binary. `go install` with no GOBIN keeps `mod github.com/fatedier/frp` in the build
# info, and puts a cross-compiled binary in bin/<os>_<arch>/.
build() {
    local goos="$1" goarch="$2" tool="$3"
    GOOS="$goos" GOARCH="$goarch" go install -trimpath -ldflags "-s -w" -tags "$tool,noweb" \
        "$frp_module/cmd/$tool@v$frp_version" >&2

    local dir="$GOPATH/bin"
    if [[ "$goos/$goarch" != "$(go env GOHOSTOS)/$(go env GOHOSTARCH)" ]]; then
        dir="$dir/${goos}_${goarch}"
    fi
    local ext=""
    if [[ "$goos" == windows ]]; then
        ext=.exe
    fi
    echo "$dir/$tool$ext"
}

main() {
    if [[ $# -ne 1 ]]; then
        echo "usage: $0 <out-dir> | --pins | --matrix" >&2
        exit 2
    fi
    if [[ "$1" == --pins ]]; then
        printf '%s\n' "frp_version=$frp_version" "go_version=$go_version" "frp_sum=$frp_sum"
        return
    fi
    if [[ "$1" == --matrix ]]; then
        printf '%s\n' "${targets[@]}" | jq -Rnc \
            '{include: [inputs | split(" ") | {target: "\(.[0])_\(.[1])", runner: .[2]}]}'
        return
    fi
    mkdir -p "$1"
    out="$(CDPATH= cd -- "$1" && pwd)"
    work="$(mktemp -d)"
    # Go makes the module cache read-only.
    trap 'chmod -R u+w -- "$work" || true; rm -rf -- "$work"' EXIT

    # Settings that change the binaries or skip the checksum database are fixed. Under GOENV=off an empty value is
    # the default.
    export GOENV=off CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS= GOEXPERIMENT= GOFIPS140=off GOAMD64=v1 GOARM64=v8.0 \
        GOSUMDB=sum.golang.org GOPRIVATE= GONOSUMDB= GO111MODULE=on
    unset GOBIN GOCACHEPROG
    # bin/ holds only this run's builds, and no cache of the caller's takes part.
    export GOPATH="$work/gopath" GOMODCACHE="$work/modcache" GOCACHE="$work/gocache"

    check_go
    check_sum
    license="$GOMODCACHE/$frp_module@v$frp_version/LICENSE"
    if [[ ! -s "$license" ]]; then
        echo "error: no LICENSE at $license" >&2
        exit 1
    fi

    archives=()
    local target
    for target in "${targets[@]}"; do
        local fields
        read -ra fields <<<"$target"
        local goos="${fields[0]}" goarch="${fields[1]}"
        local bins=()
        local tool
        for tool in "${fields[@]:3}"; do
            local bin; bin="$(build "$goos" "$goarch" "$tool")"
            go version -m "$bin"
            bins+=("$bin")
        done
        local kind=unix
        if [[ "$goos" == windows ]]; then
            kind=windows
        fi
        local archive
        archive="$(pack_archive "$out" "frp_${frp_version}-go${go_version}_${goos}_${goarch}" "$kind" "$license" "${bins[@]}")"
        archives+=("$archive")
    done

    write_sums "$out" "${archives[@]}"
}

main "$@"
