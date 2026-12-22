# reverse-tunnel bridge

The server side of reverse-tunnel: `frps` accepts one QUIC connection per host, and a small plugin lets in only
registered hosts and only their own names. Traefik, already running on the Docker network `gateway`, serves the public
side. Hosts are set up with the `reverse-tunnel` binary from the main repository.

Needs a Linux server (`ctl` uses `fcntl`, and the images are Linux) with Docker Compose and
[uv](https://docs.astral.sh/uv/), and on `gateway` a Traefik that selects containers with `traefik.expose=true`, has
the entrypoint `websecure`, and has a `letsencrypt` resolver using the DNS-01 challenge (host certificates are
wildcards).

## Bring-up

All commands run in this folder.

1. DNS: your tunnel domain (`tunnel.example.com` in the examples, `T` below) and `*.T` point at this server. Open
   `7000/tcp` and `7000/udp` in its firewall.
2. `cp .env.example .env`, and edit its `TUNNEL_DOMAIN` line to your tunnel domain (the template's is a placeholder).
3. `uv run ctl init` checks the network and DNS, creates the token, the certificate (`tls/`) and the registries
   (`state/`), builds and starts the bridge, and prints the join code last.
   `uv run ctl join-code` prints it again. Every other `ctl` command also starts whatever of the bridge is not running.
   No `ctl` command builds for, removes or recreates an existing `reverse-tunnel-frps` container, which would drop
   every tunnel; it starts a stopped one as it is, and `init` says so when it finds one. To apply a change to its
   image, `compose.yaml`, `.env` or `etc/` on purpose, run
   `docker compose up -d --build --force-recreate reverse-tunnel-frps`, which drops every tunnel.

Joining a host and publishing a service: see the main README. The commands are `uv run ctl add`, `revoke`, `alias`,
`unalias`, `list`; `uv run ctl <command> --help` says what each takes.

After `uv run ctl add`, the host is registered; the next step is to reach it from your own machine: see
[Set up a client](../README.md#set-up-a-client) in the main README.

## Verify

- `docker compose ps` lists `reverse-tunnel-frps` and `reverse-tunnel-plugin` running.
- `docker compose logs reverse-tunnel-frps | grep 'frps started successfully'` prints a line.
- `docker compose config` prints the frps router rule ending in your domain followed by `$$` (Compose's escape for `$`).
- A joined host's `frpc.log` (in `/var/log/reverse-tunnel` on Linux, `/Library/Logs/reverse-tunnel` on macOS,
  `%ProgramData%\reverse-tunnel\logs` on Windows) shows `login to server success`. "host not registered" means
  `uv run ctl add` has not been run for it.

## Upgrade

In this folder, a git checkout of the bridge:

1. `git fetch --tags && git checkout <new tag>`. Hosts upgrade on their own schedule, with `reverse-tunnel upgrade`.
2. `uv run ctl init` checks the network and DNS, builds and updates the plugin, and prints the join code again. It
   keeps an existing `reverse-tunnel-frps`. If it fails, fix what it names and run it again before going on.
3. `docker compose up -d --build --force-recreate reverse-tunnel-frps` builds frps and starts it again from the new
   image, `compose.yaml`, `.env` and `etc/`. It drops every tunnel once.
4. `uv run ctl list` shows each host `online since` its reconnection, and `offline` until then. Right after step 3
   frps may not answer yet, and presence is `unknown`: run it again. If it stays `unknown`, `docker compose ps -a` shows
   whether frps keeps restarting, and `docker compose logs reverse-tunnel-frps` says why.

## Teardown

`docker compose down` removes the containers and the private network; `.env`, `tls/` and `state/` stay, so
`docker compose up -d` brings the same bridge back. To remove it for good, delete this folder as well. Hosts then
retry forever; uninstall them with `reverse-tunnel uninstall`.

## Footguns

- Restarting or recreating `reverse-tunnel-frps` drops every tunnel once; hosts reconnect on their own. frps reads
  `etc/` only at start: after a change to it outside an [upgrade](#upgrade), run
  `docker compose restart reverse-tunnel-frps`.
- Every host trusts the certificate in `tls/trust.pem`. Deleting `tls/` or replacing the certificate outside the
  procedure below locks every host out; `ctl` refuses to regenerate it while `tls/trust.pem` exists or a host is
  registered. Recovery without a backup of `tls/` is not documented yet
  ([#168](https://github.com/bindreams/reverse-tunnel/issues/168)).
- `tls/frps.key` and `.env` (the shared frps token) are secrets, and so are backups of this folder.
- `compose.generated.yaml` is rewritten by `ctl`; don't edit it. `.env` selects it through `COMPOSE_FILE`. A
  `COMPOSE_FILE` exported in your shell overrides `.env`, so a plain `docker compose up -d` then drops the generated
  labels until the next `ctl` command.
- The plugin reads `state/` as a directory mount. Don't change it to a file mount: `ctl` replaces files, and a file
  mount keeps pointing at the old one.
- The registries are YAML; `ctl` edits them in place and keeps your comments. A comment on its own line may move to a
  neighbouring entry when `ctl` adds or removes one; a comment at the end of an entry's line stays with it.
- If the plugin is down, connected tunnels keep running, and logins and new names are refused until it is back.
- `ctl revoke` does not cut the host's current session; it prints the command that does.
- frps's API (port 7500) listens on the frps container's own loopback only, without a password; `uv run ctl list` asks
  it by running `wget` inside that container, and waits at most 15 seconds for an answer. When frps does not answer on its API,
  `ctl list` says `unknown` and why: a frps created before this version has not read the API settings, and
  `docker compose restart reverse-tunnel-frps` makes it read them (it drops every tunnel once); right after a start it
  may not listen yet.
- Services behind frps always see `X-Forwarded-Proto: http`, even over HTTPS.

## Layout

| Path | What |
|---|---|
| `compose.yaml` | `reverse-tunnel-frps` and `reverse-tunnel-plugin`; the frps router is its labels |
| `compose.generated.yaml` | the plugin's labels (certificates and aliases), generated |
| `Dockerfile` | target `frps` (the pinned release, checked by SHA-256) and target `plugin` |
| `etc/frps.toml` | frps config; names no host and no service |
| `LICENSE`, `.env.example`, `.gitignore`, `.dockerignore` | license, `.env` template, ignore lists |
| `ctl/`, `pyproject.toml`, `uv.lock` | the plugin and `uv run ctl` |
| `tls/` | `frps.crt`, `frps.key`, and `trust.pem`, the certificates hosts trust |
| `state/` | `hosts.yaml` and `aliases.yaml`, the registries |
| `.env` | `TUNNEL_DOMAIN`, `FRPS_TOKEN`, `COMPOSE_FILE` |

`tls/`, `state/`, `.env` and `compose.generated.yaml` are gitignored.

## Rotating the certificate

Hosts verify frps against `bridge.pem`, which may hold several certificates, so a rotation stages the new one and
nobody is locked out. `make_cert` makes an ML-DSA-65 certificate; a bridge set up before v0.1.4 holds an ECDSA P-256
one, and this rotation replaces it. Before rotating, [upgrade](#upgrade) the bridge to v0.1.4 or later, recreating
`reverse-tunnel-frps`: an older frps cannot load an ML-DSA key, and step 3's restart keeps the frps image it has.

1. Make the new pair, and trust it first:

   ```sh
   (umask 077; . ./.env; uv run python -c 'import sys; from ctl.certs import make_cert; c, k = make_cert(sys.argv[1]); open("tls/new.crt", "w").write(c); open("tls/new.key", "w").write(k)' "$TUNNEL_DOMAIN")
   cat tls/new.crt >> tls/trust.pem
   ```

2. `uv run ctl join-code`. On every host, run `sudo reverse-tunnel upgrade`, then
   `sudo reverse-tunnel install --join "<code>"` (on Windows, RHEL or Fedora, see
   [Set up a host](../README.md#set-up-a-host)). Do not go on until `reverse-tunnel --version` on each host prints
   0.1.4 or later: a host runs the frpc of its reverse-tunnel version, and before v0.1.4 that is upstream's frpc, which
   cannot check an ML-DSA certificate and is refused once frps switches. Over the tunnel itself, the session drops when
   `install` restarts the service, before its last lines arrive; reconnect and check the version.
3. Keep the old pair, then switch frps:

   ```sh
   cp tls/frps.key tls/old.key && cp tls/frps.crt tls/old.crt
   mv tls/new.key tls/frps.key && mv tls/new.crt tls/frps.crt && chmod 644 tls/frps.crt
   docker compose restart reverse-tunnel-frps
   ```

   frps keeps no sessions across a restart, so every host `uv run ctl list` shows as `online since` has connected with
   the new certificate. Go on to step 4 only once every host is online, switched off (it took step 2's join code, so it
   connects when it is back), or revoked. frpc waits at most about 20 seconds between attempts, so a running host still
   offline a minute after the restart is being refused. `unknown` for every host means `ctl` could not get presence
   from frps: run it again; if it stays, `docker compose ps -a` shows whether frps keeps restarting, and
   `docker compose logs reverse-tunnel-frps` says why (see also [Footguns](#footguns)). Until step 4, switching back
   reconnects every host that trusts the old certificate:

   ```sh
   mv tls/frps.key tls/new.key && mv tls/frps.crt tls/new.crt
   mv tls/old.key tls/frps.key && mv tls/old.crt tls/frps.crt
   docker compose restart reverse-tunnel-frps
   ```

   Then redo step 2 on each host that was offline, and run this step again. Redoing step 2 fixes the usual causes:
   a frpc older than step 2's version (`tls: handshake failure`) and a host that did not take step 2's join code
   (`x509: certificate signed by unknown authority`). If a host stays offline after that, switch back, then read its
   `frpc.log`, or `frpc.log.1` if the log has rotated since (see [Verify](#verify)): it keeps the error from while frps
   was switched. Fix what it names, such as a wrong clock, and run this step again.

4. Delete `tls/old.key` and `tls/old.crt`, and the old certificate from `tls/trust.pem`, leaving the new one. New join
   codes carry only that.
5. `uv run ctl join-code` again, and run `sudo reverse-tunnel install --join "<code>"` on every host again. Until a host
   has, it still trusts the old certificate. Only after step 4: a code made earlier still carries the old one. (On
   RHEL and Fedora, use the full path, as in step 2.)
