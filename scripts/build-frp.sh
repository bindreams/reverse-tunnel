#!/usr/bin/env bash
# Builds frp from the Go module proxy with the pinned Go and packs it in upstream's archive layout.
#
# Usage: build-frp.sh <out-dir>
#        build-frp.sh --pins   prints frp_version, go_version and frp_sum as name=value lines, and nothing else
# Writes one archive per target, each with frp's LICENSE (Apache-2.0 asks for it), and SHA256SUMS (archives only) into
# <out-dir>. Needs the pinned Go, bash 4.4+, GNU tar, gzip, zip and sha256sum. Fails if the module's sum is not the pinned one.
set -euo pipefail
# `build` runs in $(...), which does not inherit -e otherwise.
shopt -s inherit_errexit

frp_module=github.com/fatedier/frp
frp_version=0.71.1
go_version=1.27.4
# The module zip's hash, as go.sum writes it. The zip's go.mod fixes each dependency's version; `go install` checks
# their hashes against the checksum database.
frp_sum='h1:ZxKvRjQO19Y6XAVGJh3kYHQ6Jp9LDoPhUEtSN79Txk4='

# <os> <arch> <tools...>
targets=(
    "linux amd64 frpc frps"
    "linux arm64 frpc frps"
    "darwin amd64 frpc"
    "darwin arm64 frpc"
    "windows amd64 frpc"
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

# Packs the binaries into <out>/<name>.zip on Windows, <out>/<name>.tar.gz elsewhere, with fixed metadata.
pack() {
    local goos="$1" name="$2"
    shift 2
    local stage="$work/stage/$name"
    mkdir -p "$stage"
    chmod 755 "$stage"
    install -m 644 "$license" "$stage/LICENSE"
    local files=("$name/LICENSE")
    local bin
    for bin in "$@"; do
        install -m 755 "$bin" "$stage/"
        files+=("$name/$(basename "$bin")")
    done

    if [[ "$goos" == windows ]]; then
        # A zip stores local time from 1980 on.
        TZ=UTC touch -d '1980-01-01 00:00:00' "$stage"/*
        # zip adds to an existing archive.
        rm -f "$out/$name.zip"
        (cd "$work/stage" && TZ=UTC zip -X -q "$out/$name.zip" "${files[@]}")
        archives+=("$name.zip")
    else
        tar --sort=name --format=gnu --owner=0 --group=0 --numeric-owner --mtime=@0 \
            -C "$work/stage" -cf - "$name" \
            | gzip -n > "$out/$name.tar.gz"
        archives+=("$name.tar.gz")
    fi
}

main() {
    if [[ $# -ne 1 ]]; then
        echo "usage: $0 <out-dir> | --pins" >&2
        exit 2
    fi
    if [[ "$1" == --pins ]]; then
        printf '%s\n' "frp_version=$frp_version" "go_version=$go_version" "frp_sum=$frp_sum"
        return
    fi
    mkdir -p "$1"
    out="$(CDPATH= cd -- "$1" && pwd)"
    work="$(mktemp -d)"
    # Go makes the module cache read-only; it is under $work when the caller has none.
    trap 'chmod -R u+w -- "$work"; rm -rf -- "$work"' EXIT

    # Settings with a fixed value are exported, which overrides `go env -w`. Download and cache settings stay the
    # caller's.
    export CGO_ENABLED=0 GOTOOLCHAIN=local GOFIPS140=off GOAMD64=v1 GOARM64=v8.0 GOSUMDB=sum.golang.org
    unset GOBIN GOCACHEPROG
    # An empty environment value does not override `go env -w`, so these are checked instead: each changes the
    # binaries or skips the checksum database.
    local changed; changed="$(go env -changed GOFLAGS GOEXPERIMENT GOBIN GOCACHEPROG GOPRIVATE GONOSUMDB)"
    if [[ -n "$changed" ]]; then
        echo "error: this build needs these at their defaults (unset them, or go env -u <name>):" >&2
        echo "$changed" >&2
        exit 1
    fi

    # The caller's module cache stays, though the fresh GOPATH below would move a default one. With no HOME or GOPATH
    # there is none, and the cache goes under $work.
    GOMODCACHE="$(go env GOMODCACHE)"
    if [[ -n "$GOMODCACHE" ]]; then
        export GOMODCACHE
    fi
    # A fresh GOPATH, so that bin/ holds only this run's builds.
    export GOPATH="$work/gopath"
    GOMODCACHE="$(go env GOMODCACHE)"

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
        for tool in "${fields[@]:2}"; do
            local bin; bin="$(build "$goos" "$goarch" "$tool")"
            go version -m "$bin"
            bins+=("$bin")
        done
        pack "$goos" "frp_${frp_version}-go${go_version}_${goos}_${goarch}" "${bins[@]}"
    done

    (cd "$out" && sha256sum "${archives[@]}" > SHA256SUMS)
    cat "$out/SHA256SUMS"
}

main "$@"
