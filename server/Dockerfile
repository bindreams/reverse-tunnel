# syntax=docker/dockerfile:1

# frps from this repository's Go 1.27.4 build of frp (its TLS accepts ML-DSA), pinned by SHA-256 per architecture
FROM alpine:3.23 AS frp
ARG TARGETARCH
RUN <<-EOF
	set -eu
	case "$TARGETARCH" in
	amd64) sha256=d8769e81b2f12e63846d3506d50c500abd0c75bad058d96c932ed534b0af3ea9 ;;
	arm64) sha256=578b014839b08f876c5d3cd1caff119e53ad793381ec0ea830ab0363f199c7a9 ;;
	*) echo "no pinned frp for $TARGETARCH" >&2; exit 1 ;;
	esac
	dir="frp_0.71.1-go1.27.4_linux_${TARGETARCH}"
	wget -O frp.tar.gz "https://github.com/bindreams/reverse-tunnel/releases/download/frp-v0.71.1-go1.27.4-1/${dir}.tar.gz"
	echo "$sha256  frp.tar.gz" | sha256sum -c -
	tar -xzf frp.tar.gz -C /usr/local/bin --strip-components=1 "$dir/frps"
EOF

FROM alpine:3.23 AS frps
COPY --from=frp /usr/local/bin/frps /usr/local/bin/frps
ENTRYPOINT ["frps"]
CMD ["-c", "/etc/frps/frps.toml"]

# plugin: ruamel.yaml, the release uv.lock pins (a test checks); the registries are mounted
FROM python:3.13-slim AS plugin
WORKDIR /app
RUN pip install --no-cache-dir --require-hashes -r /dev/stdin <<-EOF
	ruamel.yaml==0.19.1 --hash=sha256:27592957fedf6e0b62f281e96effd28043345e0e66001f97683aa9a40c667c93
EOF
COPY ctl ctl
USER nobody
CMD ["python", "-m", "ctl.plugin", "/state"]
