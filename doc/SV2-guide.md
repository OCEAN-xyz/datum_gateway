# Running DATUM Gateway with Stratum V2 on OCEAN (Step-by-Step Guide)

With this guide, miners who have devices running native Stratum V2 firmware, such as **Bitaxe**, **BraiinsOS**, **NerdAxe**, **Luxor**, **Mujina**, and **Proto (Block Inc.)**, can connect to **OCEAN Pool** and construct their own block templates by running their own Bitcoin node with **DATUM Gateway**.

In this setup:
1. **Bitcoin Core** runs on your machine, validates the blockchain, and supplies local block templates (`getblocktemplate`).
2. **DATUM Gateway** turns those templates into encrypted, authenticated **Stratum V2** mining jobs on your local network (port `23335`), submits any blocks you find directly through your node, and coordinates pooled reward payouts with **OCEAN** over the encrypted DATUM protocol.
3. **Your Stratum V2 miners** connect directly to your Gateway on your LAN using its `stratum2+tcp://` endpoint and Authority Public Key.

For protocol architecture and build-backend reference details, see [STRATUM_V2.md](STRATUM_V2.md). For general non-SV2 installation methods (Debian APT packages, systemd, solo-only mode), see [INSTALL.md](INSTALL.md).

---

## Prerequisites

- A machine on the same local network (LAN) as your mining hardware (Linux, macOS, or Windows with Docker; Linux recommended for production farms).
- **[Bitcoin Core 29.0 or newer](https://bitcoincore.org/en/download/)** (required for `blockreservedweight`).
- **Docker** (Docker Desktop or OrbStack on macOS/Windows, or Docker Engine on Linux) if using Option A — make sure the Docker daemon is running before Step 3.
- A **Bitcoin mainnet address** you control for mining payouts.
- Your Gateway machine's **LAN IP address** (for example `192.168.1.66`; run `hostname -I` on Linux or `ipconfig getifaddr en0` on macOS). Miners on your network will connect to this IP.

---

## Step 1: Configure and Sync Bitcoin Core

DATUM Gateway requires RPC access to a **fully synced** Bitcoin Core node with reserved coinbase weight for pooled payouts.

1. Add the following settings to your `bitcoin.conf` (located in `~/.bitcoin/bitcoin.conf` on Linux, or `~/Library/Application Support/Bitcoin/bitcoin.conf` on macOS). If the file already exists, replace any duplicate `rpcuser`/`rpcpassword` lines and keep your existing `prune=` setting if you run a pruned node:

   ```ini
   server=1
   rpcuser=datumrpc
   rpcpassword=REPLACE_WITH_A_STRONG_PASSWORD
   rpcallowip=127.0.0.1
   # Needed for Docker bridge mode on Linux (native installs can omit these two lines):
   rpcallowip=172.16.0.0/12
   rpcbind=0.0.0.0

   # Required by DATUM for pooled payout outputs in the coinbase transaction:
   blockreservedweight=66000

   # Recommended: instant new-block notification to DATUM Gateway's local API port (falls back automatically if omitted):
   blocknotify=curl -fsS --connect-timeout 2 --max-time 5 --output /dev/null http://127.0.0.1:7152/NOTIFY
   ```

2. Start (or restart) Bitcoin Core and wait until Initial Block Download (IBD) finishes. If using Bitcoin-Qt on macOS/Windows, wait until the GUI shows fully synced; otherwise verify via CLI:

   ```bash
   bitcoin-cli getblockchaininfo
   ```

   Verify that:
   - `"chain": "main"`
   - `"initialblockdownload": false`
   - `"blocks"` matches `"headers"`

> **Important:** While `initialblockdownload` is `true`, Bitcoin Core returns HTTP `500` on `getblocktemplate`. DATUM Gateway intentionally waits to open Stratum ports `23334` and `23335` until it fetches its first valid block template from your synced node.

---

## Step 2: Create Your DATUM Gateway Configuration

Create a folder for your DATUM configuration and save the following as `config.json`:

```bash
mkdir -p ~/datum-config
```

Edit `~/datum-config/config.json`:

```json
{
  "bitcoind": {
    "rpcurl": "http://host.docker.internal:8332",
    "rpcuser": "datumrpc",
    "rpcpassword": "REPLACE_WITH_A_STRONG_PASSWORD"
  },
  "stratum_v2": {
    "authority_key_file": "/app/config/datum_sv2_authority.key"
  },
  "mining": {
    "pool_address": "REPLACE_WITH_YOUR_BITCOIN_MAINNET_ADDRESS",
    "coinbase_tag_secondary": "My SV2 Node"
  },
  "api": {
    "listen_port": 7152,
    "admin_password": "REPLACE_WITH_DASHBOARD_PASSWORD",
    "allow_insecure_auth": true
  }
}
```

*(Stratum V2 on port `23335`, Stratum V1 on port `23334`, OCEAN pooled mining via `datum-beta1.mine.ocean.xyz:28915`, and console logging are all enabled by default and don't need to be repeated here.)*

### Key Settings to Check
- **`mining.pool_address`**: Must be a valid mainnet Bitcoin address (`bc1...`, `1...`, or `3...`).
- **`stratum_v2.authority_key_file`**: Keep this file safe and persistent. On first start, DATUM generates your Gateway's cryptographic keypair here; if you delete it, a new key is generated and your SV2 miners will reject the connection until updated.
- **`api.admin_password`**: Must be non-empty to view `/clients` or `/config` in the web dashboard (login username is always `admin`); leaving it blank disables admin pages with a `403` error. Keep `"allow_insecure_auth": true` if you access the dashboard from Safari.

---

## Step 3: Build and Start DATUM Gateway

Clone the repository:

```bash
git clone https://github.com/OCEAN-xyz/datum_gateway.git
cd datum_gateway
```

Choose **Option A (Docker)** or **Option B (Build from Source)**.

### Option A: Run with Docker (Linux, macOS, Windows)

1. Build the image (automatically compiles the Stratum V2 Reference Implementation protocol layer):
   ```bash
   docker build -t datum_gateway .
   ```

2. Start the container, replacing `192.168.1.66` with your machine's actual LAN IP:
   ```bash
   docker run -d \
     --name datum-gateway \
     --restart unless-stopped \
     --add-host=host.docker.internal:host-gateway \
     -e DATUM_HOST_IP=192.168.1.66 \
     -p 23334:23334 \
     -p 23335:23335 \
     -p 7152:7152 \
     -v ~/datum-config:/app/config \
     datum_gateway
   ```
   *(Note: `-p 23335:23335` exposes the Stratum V2 port to your LAN miners, and `-e DATUM_HOST_IP` ensures the web dashboard displays your LAN IP in connection strings even if you open `http://localhost:7152`. On Linux, add `--user "$(id -u):$(id -g)"` to the `docker run` command so the container can write `datum_sv2_authority.key` into `~/datum-config` without a permission error.)*

3. Check the startup logs:
   ```bash
   docker logs -f datum-gateway
   ```

### Option B: Build Natively from Source (Linux)

1. Install C build dependencies and Rust (`1.75` or newer, used to compile the default SRI Stratum V2 protocol layer):
   ```bash
   sudo apt update
   sudo apt install git build-essential cmake pkgconf libcurl4-openssl-dev libjansson-dev libsodium-dev libmicrohttpd-dev psmisc curl
   curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
   source "$HOME/.cargo/env"
   ```
   *(To build without Rust, see [STRATUM_V2.md](STRATUM_V2.md#building).)*

2. Compile DATUM Gateway:
   ```bash
   cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
   cmake --build build -j$(nproc)
   ```

3. Update `~/datum-config/config.json` for a native host run — set `"rpcurl": "http://127.0.0.1:8332"` and set `"authority_key_file"` to an absolute path inside `datum-config` (for example `"/home/<user>/datum-config/datum_sv2_authority.key"`; `~` is not expanded in `config.json`). Then run:
   ```bash
   ./build/datum_gateway -c ~/datum-config/config.json
   ```

---

## Step 4: Get Your Stratum V2 Endpoint & Authority Key

Stratum V2 encrypts traffic between your miners and your Gateway using a Noise `NX` handshake. To prevent man-in-the-middle attacks on your network, miners authenticate your Gateway using its **Authority Public Key**.

Once DATUM Gateway is running:

1. Open the web dashboard in your browser:
   ```text
   http://<YOUR_GATEWAY_LAN_IP>:7152/
   ```
2. Check **Decentralized Client Stats** on the left:
   - **Status** should show green **`Connected and Ready`** with **Pool Host** `datum-beta1.mine.ocean.xyz:28915`.
3. Under **Stratum Server Info** on the right, click the **`SV2`** tab and copy your **`Endpoint:`** URI, formatted per [Stratum V2 Specification §4.7](https://stratumprotocol.org/specification/04-protocol-security/#47-url-scheme-and-pool-authority-key):

![DATUM Gateway dashboard showing the SV2 tab and stratum2+tcp endpoint URI](images/sv2-gateway-endpoint.png)

```text
stratum2+tcp://192.168.1.66:23335/9cSfZhaSJszgHaTkYKXUR6Mh1mVSm1otXoDk7e9wpfEwVciisfG
```

This URI contains the three values your Stratum V2 miners need:
- **Stratum Host:** `192.168.1.66` (your Gateway's LAN IP)
- **Stratum Port:** `23335`
- **SV2 Authority Public Key:** `9cSfZha...` (the Base58 string after `/`, also printed in startup logs as `Stratum V2 authority public key: ...`)

---

## Step 5: Point Your Stratum V2 Miners to DATUM Gateway

Open your miner's firmware web interface (Bitaxe / AxeOS `2.14.2+`, BraiinsOS, NerdAxe, Luxor, Mujina, or Proto) and enter the values from your `stratum2+tcp://` endpoint:

- **If your firmware accepts a single Stratum V2 URL:**
  - **Pool URL:** `stratum2+tcp://<YOUR_GATEWAY_LAN_IP>:23335/<YOUR_AUTHORITY_PUBLIC_KEY>`
- **If your firmware uses separate fields (e.g., Bitaxe / AxeOS and NerdAxe):**
  - **Stratum Protocol:** `Stratum V2`
  - **Stratum Host:** `<YOUR_GATEWAY_LAN_IP>` (e.g. `192.168.1.66`, omitting `stratum2+tcp://` and port when entering into a bare host field)
  - **Stratum Port:** `23335`
  - **SV2 Channel Type:** `Extended Channels` (recommended; DATUM Gateway supports both `Extended` and `Standard` SV2 mining channels)
  - **SV2 Authority Public Key:** `<YOUR_AUTHORITY_PUBLIC_KEY>` (the Base58 key after `/` in your endpoint URI)
- **User / Username:**
  ```text
  YOUR_BITCOIN_ADDRESS.worker1
  ```
  *(Give each device a distinct worker name after the dot, e.g., `bc1q...xyz.bitaxeSV2`, `bc1q...xyz.nerdaxeSV2`, `bc1q...xyz.s21`. You can also use `.worker1` with a leading dot to inherit `mining.pool_address` from `config.json`; see [usernames.md](usernames.md).)*
- **Password:** `x` (or any placeholder if required by the UI)

### Example: Bitaxe (AxeOS 2.14.2+)

![Bitaxe AxeOS Stratum V2 configuration pointing to DATUM Gateway](images/sv2-bitaxe-config.png)

### Example: NerdAxe

![NerdAxe Stratum V2 configuration pointing to DATUM Gateway](images/sv2-nerdaxe-config.png)

> **Watch out for accidental spaces in usernames:** Make sure there are **no leading or trailing spaces** in the miner's Username field (for example `" bc1q....worker1"`). A leading space prevents address parsing and causes the pool to group your devices together under a single `default` worker.

*(Tip: Set your miner's Fallback Pool to OCEAN's standard pool endpoint so your hardware keeps hashing if you reboot your node or Gateway machine.)*

---

## Step 6: Verify Everything Is Working

1. **DATUM Gateway Dashboard, Clients tab (`http://<YOUR_GATEWAY_LAN_IP>:7152/clients`):**
   - Log in with username **`admin`** and your `api.admin_password`.
   - The **`SV2`** tab selects automatically when SV2 miners connect and lists each open channel (`ext` or `std`), its authenticated username, difficulty (`VDiff`, typically `131072` minimum on OCEAN), coinbase type, and accepted shares.
2. **DATUM Gateway Dashboard, Status tab (`http://<YOUR_GATEWAY_LAN_IP>:7152/`):**
   - Confirm **`Open Channels`** under the `SV2` tab matches your connected miners.
   - Once your miners submit shares meeting OCEAN's minimum difficulty, **`Shares Accepted`** under **Decentralized Client Stats** will increment.
3. **OCEAN Pool Stats (`https://ocean.xyz/stats/<YOUR_BITCOIN_ADDRESS>`):**
   - After each miner submits its first share(s), verify that your address and individual worker names (`bitaxeSV2`, `nerdaxeSV2`, etc.) appear on OCEAN.
   - *Note for smaller home miners (Bitaxe / NerdAxe):* At OCEAN's minimum share difficulty (`131072`), a ~1 TH/s miner submits roughly one share every 9 to 10 minutes on average, so allow 15 to 20 minutes for every worker and hashrate estimate to populate on both the Gateway dashboard and `ocean.xyz`.
