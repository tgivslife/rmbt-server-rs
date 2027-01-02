# rmbt-server

A server for network speed tests. Clients that speak the RMBT protocol, such as those of
[RTR-NetTest](https://www.netztest.at), connect to it and measure download, upload and ping: over
plain TCP or TLS, directly or through a WebSocket.

It is based on [open-rmbt-server](https://github.com/rtr-nettest/open-rmbt-server) v1.10.1 by
RTR-NetTest and has the same protocol, tokens and options. What it does differently is listed
[below](#differences-from-the-original).

## How it works

A measurement goes like this:

1. The client, such as an app or a website, asks the **control server** for a measurement.
2. The control server answers with the address of a measurement server and a signed token.
3. The client shows the token to the **measurement server**, which is this program, and measures. At the
   end it sends its results to the control server.

So for real measurements you need a control server as well, such as
[RTR's](https://github.com/rtr-nettest/open-rmbt-control). Both servers have the same
[secret key](#key-file). To try this server, you need neither a control server nor a key.

## Download

The [releases page](https://github.com/tgivslife/rmbt-server-rs/releases) has the program for each
version, for Linux and Windows on x64 processors (Intel and AMD). It is a single file that needs
nothing else installed. The folder `licenses` next to it has the licenses of the libraries that are a
part of the program.

- Linux: for Ubuntu 22.04, Debian 12 and other systems with glibc 2.35 or newer. On Alpine and older
  systems, [build it](#build) there.
- Windows: the program is not signed, so Windows may warn before the first start.

There is also an image for [Docker](#docker) and an example for [Kubernetes](#kubernetes).

## Try it

On Linux, in the folder with the download:

```sh
tar xzf rmbt-server-linux-x64.tar.gz
cd rmbt-server
./rmbt-server -l 127.0.0.1:8080 --no-token-check -log info
```

On Windows, unpack the zip file, open PowerShell in its folder `rmbt-server`, and start
`.\rmbt-server.exe` with the same options.

The server now runs until you press Ctrl+C. In a second terminal, or in a browser, ask for its version:

```sh
curl http://127.0.0.1:8080/version
```

`--no-token-check` lets everybody measure, so it is only for trying things out.

## Run it

1. Put the secret key of your control server into a [key file](#key-file).
2. Get a certificate for the name of the server, as PEM files: the certificate with its chain, and the
   private key.
3. On Linux, allow the program to use port 443, as normally only root may use ports below 1024. Repeat
   this for each new version, or use a higher port, such as `-L '[::]:8443'` in the next step:

   ```sh
   sudo setcap cap_net_bind_service=+ep rmbt-server
   ```

4. Start the server:

   ```sh
   ./rmbt-server -c fullchain.pem -k privkey.pem -S secret.key -log info
   ```

It now takes TLS connections on port 443, over IPv4 and IPv6. All settings are on the command line,
there is no configuration file. Certificate and keys are read once, so restart the server when they
change.

Do not put a proxy in front of it: the server has to see [the address of the client](#the-address-of-the-client).

## Docker

The image is [stsdockerhub/rmbt-server](https://hub.docker.com/r/stsdockerhub/rmbt-server) on Docker
Hub. Its tags are the versions, such as `v0.4.0`, and `latest`. They are based on Debian; there is also a
smaller image, see below. To try it:

```sh
docker run --rm -p 8080:8080 stsdockerhub/rmbt-server -l 8080 --no-token-check -log info
```

For measurements, on Linux and with key file and certificate in `/srv/rmbt-server`:

```sh
docker run -d --name rmbt-server --network host \
  --stop-timeout 15 --restart unless-stopped \
  -v /srv/rmbt-server:/etc/rmbt-server:ro stsdockerhub/rmbt-server:v0.4.0 \
  -L '[::]:8443' -c fullchain.pem -k privkey.pem -S secret.key -log info
```

The same for Docker Compose:

```yaml
services:
  rmbt-server:
    image: stsdockerhub/rmbt-server:v0.4.0
    network_mode: host
    restart: unless-stopped
    stop_grace_period: 15s
    volumes:
      - /srv/rmbt-server:/etc/rmbt-server:ro
    command: >-
      -L [::]:8443 -c fullchain.pem -k privkey.pem -S secret.key
      -t ${WORKERS:-200} -log info
```

Compose can take parts of it from variables, here the number of workers from `WORKERS`, or 200 without it.
The variables can also be in a file `.env` next to it. The server itself reads no options from variables.

- **`--network host`:** the server uses the network of the machine directly, and sees
  [the address of the client](#the-address-of-the-client).
- **Not root:** the server runs as user 10001. This user has to be able to read the files, and cannot
  open ports below 1024 with `--network host`.
- **Smaller image:** the tag of a version with `-distroless` at the end, or `distroless` for the newest one.
  It has the same server but no shell, takes about 36 instead of 87 MB, and gives security scanners less to
  report.
- **Your own image:** `docker build -t rmbt-server .`, for the smaller one with
  `--build-arg BASE=gcr.io/distroless/cc-debian13`.
- **Licenses:** they are in `/usr/share/doc` in the image. The other packages in both images are from Debian,
  which has their [source](https://sources.debian.org).

## Kubernetes

[kubernetes.yaml](https://github.com/tgivslife/rmbt-server-rs/blob/main/packaging/kubernetes.yaml)
is an example that starts one server on each machine with a certain label. How to use it is at the top of the file. If you write your own:

- **Network:** use `hostNetwork`, so that the server sees
  [the address of the client](#the-address-of-the-client).
- **Health checks:** do not use `/version` for a `livenessProbe`. It does not answer while all workers are
  busy, and Kubernetes would then end running measurements.
- **CPU:** set no limit, and run nothing else on the machine if possible. Otherwise the results are too
  low.
- **Memory and number of connections:** see [How many clients](#how-many-clients).

## The address of the client

The server has to see the address of the client itself. If it sees another one, such as that of a proxy:

- it refuses v2 tokens
- `/ip` answers with the wrong address
- all clients share the [limit for one address](#limits)

| Where | What to do |
|---|---|
| Behind a proxy | Let the clients connect to the server directly. |
| Docker | Use `--network host`. Otherwise the server may see an address of Docker. |
| Kubernetes | Use `hostNetwork`, or a Service with `externalTrafficPolicy: Local`. With other Services and behind an Ingress the server sees an address of the cluster. |

If that is not possible, set a higher [limit for one address](#limits) with `--logins-per-address`, or `0` for
none, also in the queue.

## How many clients

`-t` decides how many clients can measure at the same time. When all connections are in use, the others
wait for their turn. A higher number shortens the wait, but if too many measure at once, the results are
too low. The CPU and the line of the server each set a limit: use the lower of the two.

**The CPU** cannot keep up with too many clients. For one CPU:

| Clients with lines of 1 Gbit/s | `-t` | Clients at the same time, with 5 connections each |
|---|---|---|
| None, all have up to 100 Mbit/s | 250 | 50 |
| Up to 1 in 5 | 200, the default | 40 |
| More | 100 | 20 |

Give the server 1 GB of memory. If in doubt, take the lower number: a wait does no harm, a wrong result
does.

With lines of up to 100 Mbit/s and clients that arrive evenly, the default is enough for 7,200
measurements an hour without any waiting. With 250, 12,600 an hour are possible with waits of a few
seconds.

This was measured with one core of a fast desktop processor (AMD Ryzen 9 7950X), TLS and simulated lines,
with RTR's Rust client and a version of it that uploads like RTR's apps. A slower processor needs lower
numbers.

**The line of the server** is shared by all clients that measure at the same time. If it is full, the results
are too low. RTR's clients measure with 3 to 5 connections each, so `-t` should be at most:

```text
3 x speed of the server's line / speed of the clients' lines
```

With 1 Gbit/s for the server and up to 100 Mbit/s for the clients, that is 30. In a test with 20 such
clients, all results were right with it. With `-t 250` all were too low, some of them only a fifth.
Clients with 1 Gbit/s need a server with a faster line than that.

## Options

| Option | Meaning |
|---|---|
| `-l ADDRESS` | Listen for plain TCP. Off by default. |
| `-L ADDRESS` | Listen for TLS. Default with a certificate: `[::]:443` and `0.0.0.0:443`. |
| `-c PATH`, `-k PATH` | Certificate and private key, both PEM. Without them there is no TLS. |
| `--tls13-only` | Refuse TLS 1.2. |
| `--hsts` | Tell browsers to use only HTTPS for this host, for one year. |
| `-S PATH` | Key file. Default: `secret.key`. |
| `-t N` | Number of workers, which is how many connections are served at the same time. Default: 200. See [How many clients](#how-many-clients). |
| `--logins-per-address N` | How many workers one address may hold [without a login](#limits). Default: a quarter of them, at least 20. `0` turns the limit off. |
| `--no-token-check` | Accept any token for a measurement. Only for tests. `/ip` still checks tokens. |
| `--v2-only` | Accept only [v2 tokens](#tokens) for a measurement. Does not apply to `/ip`. |
| `-log LEVEL` | `error`, `warn`, `info`, `debug`, `trace` or `off`. Default: `off`. |
| `--syslog ADDRESS` | Send [events](#events) to this IP address, by default to port 514. |
| `--log-full-ip` | Full client addresses in log and events, instead of `203.0.113.*`. |
| `-h`, `--help` | Show the options. |
| `-v`, `--version` | Show the version. |

An address is a port (`8080`, only IPv4) or an IP address with a port (`127.0.0.1:8080`, `[::1]:8080`).
`[::]:8080` alone also takes IPv4. Together with an IPv4 address on the same port it only takes IPv6. `-l`
and `-L` can be given several times.

On a machine without IPv6 the server leaves out `[::]` if there is an IPv4 address on the same port, as in
the default. With `[::]` alone it does not start there: use `0.0.0.0` instead.

## Key file

The control server signs the token of each measurement with a secret key, and this server checks it
with the same one. The file has one key per line:

```text
# Lines like this one are ignored.
the-long-random-key-of-the-first-server production
the-key-of-another-one test
```

- A key ends at the first space or tab. The rest of the line is its label, which is shown in log and
  events, so that you can see which key a token was signed with.
- Several keys are all valid, so that tokens are accepted all the time while you replace one: add the
  new key and restart the server, switch the control server, then a few minutes later remove the old
  key and restart again. Each restart ends the measurements that need [more than 8 s](#stopping).
- With a key of fewer than 5 characters the server does not start. But 5 are not enough either, as
  whoever guesses a key can make tokens. Use a long random one, for example from
  `openssl rand -hex 32`.
- Only the server should be able to read the file. It is text in UTF-8.

## Tokens

A token is valid from 20 s before its start time, when the client has to wait, until 90 s after it.

The clocks of this server and of the control server must be right, for example with NTP. The client's
clock does not matter. If the control server is up to 20 s ahead, each client waits that long before its
test. If it is further ahead, or more than 90 s behind, all tokens are refused. The log then has
`client is 25s early` or `client is 95s late` at info level.

There are two kinds of tokens, and a control server can send both in one:

- **v1** is signed with HMAC-SHA1 and works from any address.
- **v2** is signed with HMAC-SHA256 and works only from the address that the control server saw. If a
  token has a v2 part, only that one is checked for a measurement.

With `--v2-only` a stolen token is of no use elsewhere. Use it when both of these are true:

- All your control servers send v2 tokens. As long as one does not, the log has
  `v1 token HMAC accepted` at info level, and there are `auth` events with `"token":"v1"`.
- Clients reach both servers from the same address. A proxy or NAT in front of only one of them breaks
  that, and so does IPv4 to one and IPv6 to the other.

It does not apply to `/ip`, which always needs the v1 part.

## Limits

| What | Limit |
|---|---|
| Connections at the same time | One per worker (`-t`). A measurement usually has several. |
| Connections waiting for a free worker | 8 per worker, at most 4,096. One address can take three quarters of these places, but always 20. More are closed at once. |
| Workers that serve one address without having a token from it yet | A quarter, at least 20 (`--logins-per-address`). More connections are closed. |
| Time until the client has sent its token | 30 s |
| Everything after the login | 5 minutes |
| One upload | 60 s |
| One download | 30 s or 300,000 chunks, but longer if the client reads slowly |
| Waiting at the end for the closing message of a WebSocket client that has logged in | 1 s |
| Client that neither sends nor reads anything | 30 s; on Linux about 60 s during a download |
| Size of a chunk | 4 KiB to 4 MiB |

A single computer could otherwise hold all workers with connections that send nothing. A client sends its
token within moments and then no longer counts, so many users can share an address. Requests for
`/version` and `/ip` count too. If an address reaches a limit, the log has `refusing connections from ...`
at warn level.

- **Shared addresses:** if one computer behind an address reaches the limit, the server refuses the others
  behind it as well, until its connections have ended.
- **IPv6:** all addresses of a /56 count as one. A home connection often has that many, but up to 256
  phones can share one too. Whoever has a larger block, such as a /48, can get around the limit.
- **Behind a proxy and in some networks of Docker and Kubernetes,** all clients may come from the same
  address, see [The address of the client](#the-address-of-the-client).
- **With 20 workers or fewer** the default does not help. Set a lower limit. With 1 or 2 workers, one
  address can still fill the queue, whatever the limit is.

It does not help against many addresses at once, nor against clients with a valid token. Those can hold
a worker for 5 minutes, and then need a new token.

**Open files:** on Linux each connection needs one, and with the default settings there can be 1,800
connections. The server raises its limit by itself, as far as the system allows (`ulimit -Hn`). If that is
not enough, the log has a warning: raise the hard limit, or use fewer workers (`-t`). When the files run
out, new clients wait.

## Stopping

Ctrl+C or SIGTERM stops the server. It takes no new connections, but open ones have 8 s to finish. A
second signal ends it at once.

In Docker, give it more time than that, as Docker kills it otherwise: `docker run --stop-timeout 15`,
or `stop_grace_period: 15s` in Compose.

| Exit code | Meaning |
|---|---|
| 0 | Stopped |
| 1 | Could not start; the reason is on stderr |
| 130, 143 | Ended at once, after a second signal: Ctrl+C or SIGTERM |

## Log

The log goes to stderr. Without `-log` there is none, except for the reason why the server does not start.

Times are in the time zone of the system, in a container usually UTC, and end with the difference from UTC,
such as `+02:00`. The last line of a connection has the reason why it ended, such as `(quit)`, see
[Events](#events).

## `/version` and `/ip`

`GET /version` answers with the version:

```json
{"version":"v1.2.3"}
```

If you build the program yourself, the git branch may follow, such as `v1.2.3(main)`.

`HEAD /version` gets the same without the content. Some monitoring tools ask this way.

Clients of a measurement see another number: the server always greets them with `RMBTv1.10.1`, the
version of the original whose protocol it has. RTR's web client uses large chunks only with a server of
version 1, and measures too little on fast lines otherwise. Clients send this number to the control
server with their results.

`POST /ip` tells a client which address the server sees, for example to find out about NAT. Both fields
are optional:

```sh
curl -H 'Content-Type: application/json' \
  -d '{"client_ip_local":"192.168.1.5","token":"<token of the measurement>"}' https://<host>/ip
```

```json
{"v":"4","ip":"203.0.113.7","nat_type":"nat_local_to_public_ipv4","matching_ip":true,"signature":"..."}
```

- `client_ip_local` is the address that the client has itself. It is only used for `nat_type`.
- With a `token` the answer is signed, so that the control server can check it. `matching_ip` tells
  whether the v2 part was made for this address. A token without a valid v1 part gets 403.

RTR describes the signature in
[ip-signature.md](https://github.com/rtr-nettest/open-rmbt-server/blob/v1.10.1/ip-signature.md).

## Events

With `--syslog` the server sends an event for each step of a connection, as syslog messages (RFC 5424)
over UDP with JSON in them. They are not encrypted, and one that gets lost is not sent again. Each has the
name of the machine, or what the environment variable `HOSTNAME` says (without spaces).

| Event | When | Fields |
|---|---|---|
| `startup` | The server has started | `version`, `workers`, `tcp_listeners`, `tls_listeners` |
| `connect` | A worker takes a connection | `conn`, `client`, `tls` |
| `refused` | A connection is closed without being served | `conn`, `client`, `tls`, `reason` |
| `auth` | A client has sent a token | `conn`, `client`, `uuid`, `token` (`v1` or `v2`), `result`, and `secret` (the label of the key) or `reason` |
| `close` | A connection has ended | `conn`, `uuid`, `token`, `secret`, `tls`, `end`, `duration_ms`, `commands`, and what was measured: `dl_...`, `ul_...`, `ping_...` |

`conn` is the number of the connection, also in the log. It starts at 1 again after each restart, so use
it only together with the machine and the time. The `uuid` is the open test UUID of the control server,
without the `O` that it puts in front. It is what the client says: for v2 tokens the server cannot check it.

The `result` of a token is `accepted`, `rejected`, or `not_checked` with `--no-token-check`.

| `reason` | Why the token was refused |
|---|---|
| `invalid_hmac` | Signed with another key, or changed |
| `invalid_ip` | A v2 token for another address |
| `too_early`, `too_late` | Outside its time. If there are many, a [clock](#tokens) is probably wrong |
| `parse_error` | It does not look like a token |
| `v2_required` | A v1 token with `--v2-only` |

A connection with `refused` has no other events. Its `reason` is `busy` if all workers and the queue are full,
or `address_limit` if its address has too many, see [Limits](#limits). These are connections, not users:
one measurement has several.

`dl_bytes`, `dl_ms` and `dl_mbps` are for the real download, without the short pretest that clients do
first. `dl_total_bytes` has both. `ul_...` is the same for uploads. One measurement uses several
connections, each with an event of its own. For its speed, add up the `dl_mbps` of those with the same
`uuid`. A connection that only did a pretest has only the total. The sum is not exactly what the client
shows, as each client has its own formula, and on bad lines the difference is larger.

The real test is `GETTIME` and `PUT`, the pretest `GETCHUNKS` and `PUTNORESULT`. A `PUTNORESULT` that is
the only upload of its connection counts as the test, as RTR's clients for the command line do it so.

`ping_count` is the number of pings, `ping_min_ms` and `ping_max_ms` are the shortest and the longest.

A test that the client broke off is included up to that moment. On Windows and behind a proxy `dl_...` can
be too high then, as data that is still on its way to the client counts as received.

| `end` | Why the connection ended |
|---|---|
| `quit` | The client was done and said so |
| `disconnect` | The client left without saying so |
| `timeout` | One of the [limits](#limits) |
| `shutdown` | The server was stopped |
| `auth_failed` | No valid token |
| `tls_failed`, `upgrade_failed` | No valid TLS handshake, or no valid HTTP request |
| `upgrade_disconnect` | The client left before it had sent a request |
| `ip_check`, `version` | `/ip` or `/version` was answered |
| `error` | Another error of the connection |
| `panic` | A bug in the server |

## Differences from the original

- It does not start if something is wrong with its settings, and says what. The original starts with all
  of these:
  - a certificate that it cannot use, or a private key that belongs to another one
  - `-c` without `-k` or the other way round, or `-L` without both
  - a key with fewer than 5 characters in the key file
  - `-t 0`, or an option without its value
- A connection waits only if all workers are busy, not if a certain one is.
- The login, each upload and the whole measurement have a time limit, so that slow clients cannot hold
  the workers.
- One address can only have a [limited number](#limits) of connections without a login.
- SIGTERM works like Ctrl+C, and open connections can finish.
- On Linux it raises its limit for [open files](#limits) by itself.
- A client that speaks TLS on the port without TLS is refused at once, instead of holding a worker for 30
  seconds.
- `/version` also answers `HEAD` requests.
- WebSocket and TLS connections end with their closing messages, so that a client can tell a regular end
  from a broken connection.
- Downloads with small chunks are faster, as many chunks are sent at once.
- An upload takes little memory, whatever its chunk size.
- The log has no tokens and no signatures, and its times say how far they are from UTC. After a login, it
  also says why a connection ended.
- Events come from `rmbt-server` instead of `rmbtd`, and `end` is more exact. Downloads in them are what
  the client got and how long that took. The pretest only counts for two new fields, `dl_total_bytes` and
  `ul_total_bytes`. Connections that are turned away have an event as well, `refused`.
- The greeting has a fixed version, see [above](#version-and-ip).

## Build

You need the current stable [Rust](https://rustup.rs) and a C compiler, as a part of the TLS library
is written in C.

```sh
cargo build --release
```

The program is then `target/release/rmbt-server`, on Windows with `.exe`. It needs no other files of
the project.

It reports the last git tag as its version, or `0.0.0-dev` if there is none. The environment variables
`RMBT_SERVER_VERSION` and `RMBT_SERVER_BRANCH` override what git says during the build.

## Development

```sh
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt
```

GitHub runs these checks on Linux and Windows for each push to `main` and each pull request, see
[ci.yml](https://github.com/tgivslife/rmbt-server-rs/blob/main/.github/workflows/ci.yml).

A new version is made by a tag that starts with `v`:

```sh
git tag v1.0.0
git push origin v1.0.0
```

GitHub then tests and builds the program, puts it on the releases page and both images on Docker Hub,
see [release.yml](https://github.com/tgivslife/rmbt-server-rs/blob/main/.github/workflows/release.yml).

All tests are in `tests/`, in the same folders as the code in `src/` that they test. List a new file in
`tests/main.rs` or in the `mod.rs` of its folder, otherwise it does not run.

RTR describes the protocol in
[RMBT_specification.md](https://github.com/rtr-nettest/open-rmbt-server/blob/v1.10.1/RMBT_specification.md)
and the tokens in
[token-migration.md](https://github.com/rtr-nettest/open-rmbt-server/blob/v1.10.1/token-migration.md).

## License

Apache License 2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE).
