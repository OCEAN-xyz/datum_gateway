# Stratum V2

DATUM Gateway can serve Stratum V2 mining devices next to its Stratum V1
server. A Stratum V2 miner connects to the gateway over an encrypted,
authenticated connection (the Noise NX handshake, with the gateway's
authority key), opens one or more mining channels and gets work built from
the gateway's own templates. Nothing changes upstream: the gateway keeps
talking to the pool over the DATUM protocol, and a Stratum V2 share goes to
the pool exactly as a Stratum V1 share does.

This is the Mining Protocol only. Templates keep coming from the node with
`getblocktemplate`, so Template Distribution and Job Declaration are not
used.

## Building

The server, `src/datum_sv2.c`, runs on a protocol layer (Noise, framing,
encoding and the mining channels) that is picked when the gateway is
configured:

| `-DDATUM_SV2_BACKEND=` | Protocol layer | Needs |
|------------------------|----------------|-------|
| `sri` (default) | The Stratum V2 Reference Implementation (SRI) crates, through SRI's C library, `libsv2_ffi` ([stratum-mining/sv2-ffi](https://github.com/stratum-mining/sv2-ffi)) | an installed `libsv2_ffi` that pkg-config finds as `sv2_ffi`, or cargo, rustc 1.75 or newer and network access to build it here |
| `c` | [libsv2](https://github.com/vincenzopalazzo/libsv2), Stratum V2 in C | libsecp256k1 0.4 or newer, built with the `ellswift`, `schnorrsig` and `extrakeys` modules; an installed libsv2 or network access to build it here; no Rust |

The default build is the usual one:

    cmake -S . -B build
    cmake --build build

CMake asks pkg-config for `sv2_ffi` first. With none installed, the first
configure downloads sv2-ffi from GitHub at the commit `CMakeLists.txt`
pins, since SRI has not tagged a release of it yet, and checks the archive
against its SHA-256 hash. cargo builds it inside the build directory, with
the versions its `Cargo.lock` pins, and fetches the SRI crates on the first
build, so both steps need network access. To build a checkout of sv2-ffi
instead of the download, pass `-DDATUM_SV2_FFI_SOURCE_DIR=<dir>`. To link a
`libsv2_ffi` built elsewhere, install it with its own `build.sh <prefix>`
and point pkg-config at it:

    PKG_CONFIG_PATH=<prefix>/lib/pkgconfig cmake -S . -B build

Both layers take the message records from libsv2's headers. CMake asks
pkg-config for `libsv2` too, and with none installed downloads libsv2
from GitHub at the commit `CMakeLists.txt` pins, checked the same way;
`-DDATUM_LIBSV2_SOURCE_DIR=<dir>` builds a checkout of it instead. The
SRI layer uses only those headers and builds no part of libsv2.

Without Rust, build on libsv2 instead. Nothing in that build is Rust, and
no Rust toolchain has to be installed:

    cmake -S . -B build -DDATUM_SV2_BACKEND=c

Debian 13 and Alpine 3.22 ship libsecp256k1 0.5, which is enough: install
the distribution's development package (`libsecp256k1-dev`). Debian 12 and
Ubuntu 24.04 ship 0.2, which is too old. Build it from source there:

    git clone --depth 1 -b v0.7.1 https://github.com/bitcoin-core/secp256k1
    cmake -S secp256k1 -B secp256k1/build -DSECP256K1_ENABLE_MODULE_ELLSWIFT=ON \
        -DSECP256K1_BUILD_TESTS=OFF -DSECP256K1_BUILD_EXHAUSTIVE_TESTS=OFF \
        -DSECP256K1_BUILD_BENCHMARK=OFF
    cmake --build secp256k1/build && sudo cmake --install secp256k1/build

To see what a build directory is configured for without building
anything, run its `preview` target (`make preview` with the default
generator). It prints the protocol layer, Rust or C, with its toolchain
(cargo and rustc, or the installed `libsv2_ffi`, or the libsecp256k1
version), and the C compiler, standard and flags:

    cmake --build build --target preview

Both layers produce the same bytes for every message and accept each
other's handshakes. The SRI layer checks shares with `channels_sv2`'s own
rules, which differ from libsv2's in a few details, such as the error
code a refused share gets. The SRI layer makes the binary larger: on
x86_64, about 1.4 MB stripped against 0.4 MB, for the Rust standard
library, SRI's crates and libsecp256k1, which the C core loads as a shared
library instead. The build links with `--gc-sections`, without which the
binary is 5.8 MB, and builds libsecp256k1 with its small precomputed
tables.

## Configuration

The `stratum_v2` section of the configuration file. Every key is optional;
the server is on by default.

| Key | Default | Meaning |
|-----|---------|---------|
| `listen_addr` | `""` (all addresses) | Address to listen on |
| `listen_port` | `23335` | Port to listen on; `0` disables the Stratum V2 server |
| `max_threads` | `4` | Server threads |
| `max_clients_per_thread` | `128` | Connections per thread |
| `max_clients` | `512` | Connections and open channels together, before more are refused |
| `max_channels_per_connection` | `64` | Mining channels one connection may open (1 to 1024); a proxy without channel aggregation opens one per miner |
| `authority_key_file` | `datum_sv2_authority.key` | The authority secret key; created with mode 0600 on first start if missing |
| `certificate_validity_hours` | `24` | Validity of the certificate each handshake carries; renewed at half life, at most a year |
| `require_address_usernames` | `false` | Refuse a channel whose username is not a Bitcoin address on this network (a `.worker` after it is fine) |

For example:

```json
"stratum_v2": {
	"listen_port": 23335,
	"authority_key_file": "datum_sv2_authority.key",
	"require_address_usernames": true
}
```

Difficulty, vardiff, idle timeouts and miner fingerprinting reuse the
`stratum` section's settings, applied to each channel. Every channel is a
miner of its own to the gateway: its own session id, target, vardiff and
share counts.

The authority public key is printed in the log at startup, in the base58
form miners ask for. Miners pin it to authenticate the gateway. Keep the key file safe: whoever has it can impersonate the
gateway to miners that trust its public key.

A gateway that serves miners other than its operator's, as a pool's hosted
endpoint does, should turn on `require_address_usernames`: with
`datum.pool_pass_full_users` the username is where the pool pays.

## Connecting a miner

A Bitaxe on AxeOS 2.14.2 or newer:

- Protocol: SV2
- URL: the gateway's address; port: `listen_port` (23335 by default)
- Channel type: extended
- Authority key: the one the gateway prints at startup
- User: a Bitcoin address, optionally followed by `.workername`

AxeOS up to 2.14 drops Stratum V2 frames over 2,048 bytes. The gateway
gives a Bitaxe DATUM's 500-byte coinbase, which keeps its jobs under that
limit.

Stratum V2 wants the extranonce as the last push of the coinbase's
scriptSig. DATUM's default coinbase for Stratum V1 miners puts it in an
`OP_RETURN` output instead, so a Stratum V2 miner that would get that one
gets the 500-byte coinbase. While the Stratum V2 server is on, long coinbase
tags are cut to leave room for the extranonce in the scriptSig: the
secondary tag first, never the pool's. This holds for the Stratum V1 jobs
too, since every job has the same scriptSig.

Stratum V1 miners can join through SRI's Translator Proxy, with or without
channel aggregation.

## Monitoring

The dashboard shows the Stratum V2 server alongside the V1 server under
`SV1` / `SV2` tabs (selecting `SV2` automatically when SV2 channels are
open and no V1 miners are subscribed):

- Status: its `stratum2+tcp://<host>:<port>/<authority_key>` endpoint URI
  (Section 4.7 of the Stratum V2 specification), threads, connections, open
  channels and estimated hashrate inside the Stratum Server Info card.
- Clients: an `SV2` tab with a row per open channel (`ext` or `std`), so a
  proxy with several channels on one connection has several rows, and one
  row for a connection with no channel open. Kick on a channel's row closes
  its whole connection.
- Threads: an `SV2` tab listing the SV2 server's active threads.

The gateway's periodic stats line in the log also counts the open channels
and their estimated hashrate, and `/v1/stratum_server_info` includes a
`stratumV2` summary object.
