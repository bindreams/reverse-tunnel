# Archive packing shared by the build scripts; sourced, not run. Needs GNU tar, gzip, zip and sha256sum.

# Usage: pack_archive <out-dir> <name> <windows|unix> <license-file> <file>...
# Packs <out-dir>/<name>.zip (windows) or <out-dir>/<name>.tar.gz holding <name>/LICENSE and each file, with fixed
# modes and times so that the same inputs give the same bytes. Prints the archive's file name.
pack_archive() (
    mkdir -p "$1"
    local out; out="$(CDPATH= cd -- "$1" && pwd)"
    local name="$2" kind="$3" license="$4"
    shift 4
    local stage; stage="$(mktemp -d)"
    # The body is a subshell, so this trap is its own.
    trap 'rm -rf -- "$stage"' EXIT
    mkdir "$stage/$name"
    chmod 755 "$stage/$name"
    install -m 644 "$license" "$stage/$name/LICENSE"
    local files=("$name/LICENSE")
    local file
    for file in "$@"; do
        install -m 755 "$file" "$stage/$name/"
        files+=("$name/$(basename "$file")")
    done

    local archive
    if [[ "$kind" == windows ]]; then
        archive="$name.zip"
        # A zip stores local time from 1980 on.
        TZ=UTC touch -d '1980-01-01 00:00:00' "$stage/$name"/*
        # zip adds to an existing archive.
        rm -f "$out/$archive"
        (cd "$stage" && TZ=UTC zip -X -q "$out/$archive" "${files[@]}")
    else
        archive="$name.tar.gz"
        tar --sort=name --format=gnu --owner=0 --group=0 --numeric-owner --mtime=@0 \
            -C "$stage" -cf - "$name" \
            | gzip -n > "$out/$archive"
    fi
    echo "$archive"
)

# Usage: write_sums <out-dir> <archive>...
# Writes <out-dir>/SHA256SUMS for the archives and prints it.
write_sums() {
    local out="$1"
    shift
    (cd "$out" && sha256sum "$@" > SHA256SUMS)
    cat "$out/SHA256SUMS"
}
