# Shared Communication Protocol (`PROTOCOL.md`)
**Project:** ESP32-S3 Hardware Password Manager, 2FA & FIDO2 Dongle + Android Companion  
**Version:** `1.2.4`  
**Target Firmware:** ESP-IDF (C/C++), NimBLE, TinyUSB Composite (`ESP32-S3FH4R2` — 4 MB Flash, 2 MB PSRAM)  
**Target Client:** Android (Kotlin, Jetpack Compose, Material 3)

> **Contract Rule:** Both the ESP32-S3 firmware and the Android companion app MUST implement this exact specification byte-for-byte. All multi-byte integers are **Little-Endian** unless explicitly stated otherwise.

---

## 1. Unified Transport Layer

The protocol runs identically over **BLE GATT** and **USB-OTG Vendor Bulk**. Both transports deliver framed binary packets.

### 1.1 BLE GATT Specification (NimBLE Peripheral)
- **Device Name:** `VaultKey-S3` (or `VaultKey-XXXX` using last 2 MAC bytes)
- **Advertising:** Connectable undirected advertising with Primary Service UUID.
- **Preferred MTU:** Request `517` bytes (fallback to negotiated `ATT_MTU - 3`).
- **Custom Service UUID:** `6e400001-b5a3-f393-e0a9-e50e24dcca9e`
- **Characteristics:**
  - **RX Characteristic (Phone → ESP32):** `6e400002-b5a3-f393-e0a9-e50e24dcca9e` (`WRITE` / `WRITE_NR`)
  - **TX Characteristic (ESP32 → Phone):** `6e400003-b5a3-f393-e0a9-e50e24dcca9e` (`NOTIFY`)

### 1.2 USB-OTG Composite Device (TinyUSB)
To stay safely within the ESP32-S3 DWC2 limit (**5 active IN endpoints / 5 TX FIFOs**, including EP0), the firmware uses **all 5 IN endpoints** (EP0 plus the 4 below) when it is built with the optional smart card, so no further IN endpoint can be added:
1. **Interface 0 — USB HID Keyboard (PC Auto-Type):** `1 IN` endpoint (EP1 IN, 8-byte boot keyboard report).
2. **Interface 1 — USB Vendor (Phone Companion):** `1 OUT` endpoint (EP2 OUT, 64-byte Full-Speed Bulk) for requests; replies are read with control transfers.
   - `bInterfaceClass = 0xFF` (Vendor Specific)
   - `bInterfaceSubClass = 0x56` (`'V'`)
   - `bInterfaceProtocol = 0x01`
   - **Reading replies:** control request `bmRequestType = 0xC1`, `bRequest = 0x01`, `wIndex = 1` (interface), `wLength` 2 to 512. The answer is the number of bytes that still wait after it (2 bytes), then up to `wLength - 2` bytes of the frame stream. The host polls. `wValue = 1` first discards replies that were not read: send it once after connecting, before the first request; otherwise `wValue = 0`.
   - Firmware with `bcdDevice` below `0x0130` has a Bulk IN endpoint (EP2 IN) for replies instead, and no control request. The app supports both. App versions that only know the Bulk IN endpoint cannot use USB with newer firmware; BLE is not affected.
   - Android connects natively via `UsbManager` + `UsbDeviceConnection` (no `usb-serial-for-android` required).
3. **Interface 2 — USB FIDO2 CTAPHID:** `1 IN + 1 OUT` endpoints (`EP3 IN 0x83`, `EP3 OUT 0x03`, 64-byte Interrupt, `HID Usage Page 0xF1D0`, `Usage 0x01`, `CONFIG_TINYUSB_HID_COUNT=2`).
   - Supports CTAPHID (`INIT`, `PING`, `CBOR`, `CANCEL`, `WINK`, `LOCK`, `ERROR`, `KEEPALIVE` with `PROCESSING=1` / `UPNEEDED=2` every 100 ms).
   - Supports CTAP2.0 Discoverable Credentials (Passkeys, `ES256` / COSE `-7`, `fmt: "none"`), `authenticatorGetInfo (0x04)`, `authenticatorClientPIN (0x06)` PIN Protocol v1 (16-byte `pinToken`, NVS retry counter, max 8), `authenticatorMakeCredential (0x01)`, `authenticatorGetAssertion (0x02)`, `authenticatorGetNextAssertion (0x08)`, and boot-window `authenticatorReset (0x07)` (10 s after `ESP_RST_POWERON` power-on + physical `BOOT` press, preserves password vault; non-power-on resets keep the per-boot consecutive PIN fail limit). Assertions fail with `CTAP2_ERR_PROCESSING` if sign counter persistence fails.
   - Private keys are stored encrypted at rest in LittleFS `/vault/passkeys.bin` using 256-bit `FIDO_KEY` (`AES-256-GCM`). `/vault/fido_meta.bin` wraps `FIDO_KEY` with `VEK` and (when `clientPin` is set) with `PBKDF2-HMAC-SHA256(LEFT(SHA-256(pin), 16), salt, 100000)` for standalone PC Passkey logins without the phone. Both discoverable (`rk: true`) and non-discoverable (`rk: false` / omitted) credentials are persisted encrypted in `/vault/passkeys.bin` with a `"discoverable"` flag so desktop security keys remain visible, manageable, and backed up (`allowList` and empty-`allowList` Passkey logins both match stored credentials for that `rp_id_hash`, emitting `0x04: user` for empty-`allowList` or discoverable assertions). Legacy 92-byte AES-256-GCM wrapped non-discoverable credential IDs remain accepted on lookup/exclude.
4. **Interface 3 — USB CCID Smart Card (optional, not in the default build):** `2 IN + 1 OUT` endpoints (`EP4 IN 0x84`, `EP4 OUT 0x04`, 64-byte Bulk; `EP2 IN 0x82`, 8-byte Interrupt; `bInterfaceClass = 0x0B`).
   - The slot is empty until PIV is set up. Changes made in the app look like a card that is removed or inserted. The reader reports them on the interrupt endpoint with `RDR_to_PC_NotifySlotChange` (`50 02` removed, `50 03` inserted), because Windows does not poll the slot:

     | Change | Messages |
     | :--- | :--- |
     | PIV erased | `50 02` |
     | PIV set up | `50 03` |
     | Key generated, replaced or deleted; certificate stored or deleted | `50 02`, at least 300 ms later `50 03`. The card ID (GUID in CHUID and CCC) is different. |
     | PIN or PUK changed in the app | `50 02`, at least 300 ms later `50 03`. Same card ID. |

     A card command that is running at that moment fails with "no card", and its PIN or PUK change is not stored. PIN and PUK operations by the PC are not reported.
   - One slot with a virtual `T=1` card, short + extended APDU level exchange, `dwMaxCCIDMessageLength = 3072`.
   - One applet: PIV (NIST SP 800-73), AID `A0 00 00 03 08 00 00 10 00 01 00`, with key slots `9A`, `9C` and `9D` (P-256, P-384, RSA-2048). Card commands: `SELECT`, `GET DATA`, `VERIFY`, `CHANGE REFERENCE DATA`, `RESET RETRY COUNTER`, `GENERAL AUTHENTICATE`, `GET RESPONSE`, with command and response chaining. `PUT DATA` and `GENERATE ASYMMETRIC KEY PAIR` return `6982`: keys and certificates are managed only through opcodes `0x70`–`0x77`.
   - PIN 6 to 8 digits (5 tries), PUK 8 digits (3 tries). `9A` and `9D` need the PIN once per card session, `9C` once per signature. Keys generated with `touch` also need a `BOOT` press (15 s) for each use.
   - While a command runs, the reader sends a CCID time extension every second.

- **USB VID / PID (Development):** VID `0x303A` (Espressif), PID `0x4005` (Custom Dev PID).

---

## 2. Packet Framing & Chunking

Because BLE MTU and USB Bulk packets (64 bytes) may split larger messages, every logical message is wrapped in a simple framing header and reassembled by the receiver:

```text
+------------+------------+------------+------------------+------------------+
| Magic (2B) | Flags (1B) | Seq (1B)   | Length (2B LE)   | Payload (N B)    |
+------------+------------+------------+------------------+------------------+
| 0x56, 0x4B | bitmask    | 0..255     | 0..4096          | Plain or AEAD    |
+------------+------------+------------+------------------+------------------+
```

- **Magic:** `0x56 0x4B` (`"VK"`).
- **Flags:**
  - `0x00`: Plaintext control frame (allowed **ONLY** for `CMD_HELLO` handshake & `CMD_PING`).
  - `0x01`: Encrypted AEAD frame (`AES-256-GCM`).
- **Seq:** Rolling frame sequence number (`0..255`).
- **Length:** Byte length of `Payload` (max `4096` bytes per message; vault backups use chunked transfer commands).
- **Transport Chunking:** If a framed packet exceeds `MTU - 3` (BLE) or `64` bytes (USB Bulk), the sender writes it sequentially in chunks; the receiver buffers until `6 + Length` bytes are collected.

---

## 3. Session Cryptography & Vault Security

### 3.1 Ephemeral Session Handshake (`X25519` + `AES-256-GCM`)
Before sending the master password or any sensitive command, the client and dongle establish an encrypted session:
1. Client generates ephemeral `X25519` keypair `(C_priv, C_pub)` and sends `CMD_HELLO (0x01)` with `C_pub` (32 bytes) + `client_nonce` (16 bytes).
2. ESP32 generates ephemeral `X25519` keypair `(D_priv, D_pub)` and computes `shared_secret = X25519(D_priv, C_pub)`.
3. Both sides derive two 32-byte session keys using `HKDF-SHA256`:
   - `salt = client_nonce || device_nonce` (32 bytes)
   - `info = "VaultKey-Session-v1"`
   - `K_c2d` (32 bytes, Client → Device) and `K_d2c` (32 bytes, Device → Client).
4. ESP32 replies with `RSP_HELLO` containing `D_pub` (32 bytes), `device_nonce` (16 bytes), `fw_version` (3 bytes), `lock_state` (1 byte: `0=Locked`, `1=Unlocked`, `2=Uninitialized`), and `features` (4 bytes LE).
   - **Features:** One bit for each optional part the firmware was built with: bit 0 = PIV smart card. Ignore unknown bits; an assigned bit is never reused. Older firmware ends after `lock_state`, which means no features, and later versions may append more bytes. Like `fw_version`, this field is neither encrypted nor authenticated: it can be changed in transit without breaking the session. Use it only to decide what to offer, never for a security decision; the firmware checks every command itself.
   - **Session-Bound Lock Visibility:** If another transport has unlocked the vault, `RSP_HELLO` and `CMD_PING` report `lock_state=0` (`Locked`) and `entry_count=0` until the current transport session authenticates with `CMD_UNLOCK`.
5. **All subsequent frames** MUST set `Flags = 0x01` and encrypt the inner command payload with `AES-256-GCM`:
   - **Nonce (12 bytes):** `direction_prefix (4B: 0x00000001 for C->D, 0x00000002 for D->C) || msg_counter (8B LE)` (strictly incremented per message; resets on disconnect).
   - **Payload format:** `[Ciphertext (N B)] || [GCM Tag (16 B)]`.

### 3.2 Vault Encryption at Rest (No eFuse Required)
- **Master KDF:** Hardware-accelerated `PBKDF2-HMAC-SHA256` (`100,000` iterations) with a random 16-byte `vault_salt` stored in NVS/LittleFS.
- **Key Hierarchy:**
  - `KEK = PBKDF2(master_password, vault_salt, 100000)` (32 bytes).
  - `VEK` (Vault Encryption Key, 32 bytes random) is wrapped with `KEK` via `AES-256-GCM` and stored in `/vault/header.bin`.
  - All vault entries and TOTP secrets are encrypted with `VEK` using `AES-256-GCM` with unique random 12-byte nonces.
  - `VEK` lives **ONLY in internal SRAM** while unlocked and is securely zeroized (`mbedtls_platform_zeroize`) on `CMD_LOCK`, owning-session disconnect / re-handshake / AEAD failure, auto-lock timeout (default 5 min), 3-second `BOOT` press, or power loss.
  - **Session-Bound Unlock:** Unlock state is bound strictly to the transport session handle that performed `CMD_UNLOCK` (or `CMD_INIT_VAULT`). Any vault command from another transport is rejected with `ERR_LOCKED` (`0x01`) unless authenticated on its own session. When the last owning session disconnects (or BLE drops while connected to a PC via USB), the vault locks immediately, `VEK` is zeroized in SRAM, and the LED returns to Red (Locked).
- **Brute-Force Rate Limiting:** Failed unlock counter is persisted in NVS **before** verifying the password:
  - Attempts 1–3: immediate.
  - Attempt 4: 5 s delay.
  - Attempt 5: 15 s delay.
  - Attempt 6+: 60 s delay (capped).
  - Counter resets to `0` upon successful unlock.

---

## 4. Inner Command Protocol

Inside the decrypted payload (or plaintext for `HELLO`/`PING`), every message has a 2-byte header:
`[Opcode (1B)] + [Status/Reserved (1B)] + [Body (JSON or Binary)]`

> **Encoding:** Command bodies use compact **JSON (UTF-8)** (max 4 KB per message, `CONFIG_CJSON_NESTING_LIMIT=8`), except binary backup chunks which use raw bytes. While locked or uninitialized, only `CMD_HELLO`, `CMD_PING`, `CMD_INIT_VAULT`, `CMD_UNLOCK`, `CMD_LOCK`, `CMD_TIME_SYNC`, `CMD_IMPORT_BEGIN`/`CHUNK`, and `CMD_GET_FIDO_STATUS` are accepted; all other opcodes return `ERR_LOCKED` before JSON parsing.

### 4.1 Opcode Table

| Opcode | Name | Direction | Encrypted? | Description & Body |
| :--- | :--- | :--- | :--- | :--- |
| `0x01` | `CMD_HELLO` | Both | No | `X25519` handshake (`C_pub`, `client_nonce` → `D_pub`, `device_nonce`, `fw_ver`, `lock_state`, `features`). |
| `0x02` | `CMD_PING` | Both | Optional | Keep-alive & battery/state check. Returns `lock_state`, `time_synced` (bool), `entry_count`. |
| `0x10` | `CMD_INIT_VAULT` | C → D | Yes | First-time setup (`UNINIT` only): `{"password": "..."}` (non-empty). Requires physical `BOOT` tap (10 s cap, `ERR_TOUCH_TIMEOUT`) before generating `vault_salt` & `VEK`. |
| `0x11` | `CMD_UNLOCK` | C → D | Yes | `{"password": "...", "unix_time": 1735689600}`. Verifies KEK, loads VEK to RAM, syncs RTC. |
| `0x12` | `CMD_LOCK` | C → D | Yes | Immediately zeroizes VEK from RAM and locks vault. No-op when already `LOCKED`/`UNINIT` (preserves PIN-unlocked USB `FIDO_KEY`). |
| `0x13` | `CMD_TIME_SYNC` | C → D | Yes | `{"unix_time": 1735689600}`. Updates ESP32 system clock (`settimeofday`) for TOTP. |
| `0x15` | `CMD_CHANGE_MASTER_PASSWORD` | C → D | Yes | Unlocked session only. `{"current_password":"...","new_password":"..."}` (`new_password` >= 8 chars). Verifies current password with NVS failed-attempt rate limit (`ERR_BAD_PASSWORD` / `ERR_RATE_LIMITED` + `retry_after_sec`), re-wraps existing in-RAM `VEK` with a fresh 16-byte salt + 100k PBKDF2, and atomically replaces `/vault/header.bin` without touching entries or Passkeys. |
| `0x20` | `CMD_LIST_ENTRIES` | C → D | Yes | Returns lightweight metadata ONLY (no passwords/seeds), up to **256** stored entries. Supports optional pagination request `{"offset": 0, "limit": 15}` (`limit` clamped `1..50`, auto-capped under `3800 B` JSON). When `offset` or `limit` is provided, responds with `{"entries": [...], "total": N, "has_more": bool}`; when omitted (legacy clients), responds directly with the JSON array `[...]`. Each entry: `{"id":1,"title":"GitHub","user":"...","domain":"github.com","pkg":"com.github.android","tag":"Dev","pinned":true,"has_totp":true}` (`tag` and `pinned` omitted when empty/false and default cleanly for legacy vaults). |
| `0x21` | `CMD_GET_ENTRY` | C → D | Yes | `{"id": 1}`. Returns decrypted password + metadata including `tag` and `pinned` (NEVER returns raw TOTP seed). |
| `0x22` | `CMD_UPSERT_ENTRY` | C → D | Yes | Create (`id=0`) or update entry: `{"id":0,"title":"...","user":"...","pass":"...","domain":"...","pkg":"...","tag":"...","pinned":false,"totp_secret":"BASE32...","totp_digits":6,"totp_period":30}`. Optional `tag` (max 24 chars) and `pinned` preserve existing values when omitted. |
| `0x23` | `CMD_DELETE_ENTRY` | C → D | Yes | `{"id": 1}`. Permanently deletes entry from LittleFS. |
| `0x30` | `CMD_GET_TOTP` | C → D | Yes | `{"id": 1}`. Computes RFC 6238 TOTP inside ESP32; returns `{"code": "482910", "remaining_sec": 18}`. |
| `0x40` | `CMD_AUTO_TYPE` | C → D | Yes | `{"id": 1, "mode": "user_pass_enter" \| "pass_only" \| "totp_only", "require_touch": false, "win_alt_mode": false}`. Types immediately via USB HID Keyboard. `require_touch` defaults to `false`. When `win_alt_mode` is `true`, printable ASCII (`0x20`–`0x7E`) is sent via Windows `Left Alt + Numpad 0xxx` (auto-toggling/restoring `NumLock` if OFF) so typing works on non-English layouts; `Tab`/`Enter` stay standard keys. When `false`, US QWERTY scancodes are used with `CapsLock` compensation for letters. |
| `0x50` | `CMD_EXPORT_BEGIN` | C → D | Yes | Prepares encrypted vault snapshot blob (`"VKBK"` v2 includes encrypted `fido_meta.bin` + `passkeys.bin` when present); returns `{"total_size": N, "chunk_size": 1024, "sha256": "..."}`. |
| `0x51` | `CMD_EXPORT_CHUNK` | C → D | Yes | `{"offset": 0}` → returns raw encrypted bytes. |
| `0x52` | `CMD_IMPORT_BEGIN` | C → D | Yes | `{"total_size": N, "sha256": "..."}` (`total_size` max 512 KB) to clone backup onto a second ESP32-S3 (accepts `"VKBK"` v1 vault-only and v2 vault+Passkeys; PBKDF2 bounds `10k–200k`; rejects v2 passkeys without FIDO metadata). Locked imports are rejected over BLE (`ERR_LOCKED`); locked restore is allowed over USB-OTG. Unlocked import requires the owning session. Pending buffers clear on lock, unlock, and disconnect, and cross-session aborts are rejected. |
| `0x53` | `CMD_IMPORT_CHUNK` | C → D | Yes | `[offset (4B LE)] || [raw_bytes]`. On final chunk, verifies SHA-256 and structure, then requires a physical `BOOT` tap (10 s cap, `ERR_TOUCH_TIMEOUT`) before atomic swap. Unlinks stale `passkeys.bin` if v2 restores metadata without passkeys, and resets vault/PIN fail counters only when credentials actually change. |
| `0x60` | `CMD_LIST_PASSKEYS` | C → D | Yes | Vault unlocked only. Returns metadata ONLY (private keys NEVER leave ESP32), up to **64** discoverable Passkeys. Supports optional pagination request `{"offset": 0, "limit": 15}` (`limit` clamped `1..50`, auto-capped under `3800 B` JSON). When `offset` or `limit` is provided, responds with `{"passkeys": [...], "total": N, "has_more": bool}`; when omitted (legacy clients), responds directly with `[...]`. Each item: `{"id":1,"rp_id":"github.com","rp_name":"GitHub","user_name":"...","user_display_name":"...","sign_count":3,"created_at":1735689600}`. |
| `0x61` | `CMD_DELETE_PASSKEY` | C → D | Yes | Vault unlocked only. `{"id": 1}`. Deletes discoverable Passkey from encrypted `/vault/passkeys.bin`. |
| `0x62` | `CMD_GET_FIDO_STATUS` | C → D | Yes | Returns `{"pin_set": bool, "retries_remaining": 0..8, "max_retries": 3..8, "blocked": bool, "passkey_count": N, "last_trace": [...]}` (`passkey_count` is `0` while locked; hitting `0` retries locks FIDO2 non-destructively without wiping `/vault/passkeys.bin`; optional zero-secret `last_trace` holds up to 12 recent CTAP2 command/status tags). |
| `0x63` | `CMD_SET_FIDO_PIN` | C → D | Yes | Unlocked session only. Supports three modes: (1) Set/change PIN with `{"current_pin":"..." (if set),"new_pin":"...","max_retries":optional 3..8}` (`4..63` UTF-8 bytes; verifies `current_pin` against NVS retry counter, resets to `max_retries`). (2) Non-destructive Master-Password recovery (works when blocked at `0` retries or forgotten) with `{"master_password":"...","new_pin":"...","max_retries":optional 3..8}` (verifies Master Password against `/vault/header.bin` with NVS rate limiting, re-wraps existing `FIDO_KEY`, resets retries to `max_retries`, preserves 100% of `/vault/passkeys.bin`). (3) Update max retry policy only with `{"max_retries":3..8}` (clamps current retries down if lowered). |
| `0x70` | `CMD_PIV_GET_STATUS` | C → D | Yes | `{}` → `{"configured": bool, "manageable": bool, "pin_retries": 0..5, "puk_retries": 0..3, "job": {"state": "idle"\|"running"\|"done"\|"failed", "slot": "9a"}, "slots": [{"slot": "9a", "alg": "p256"\|"p384"\|"rsa2048"\|null, "touch": bool, "has_cert": bool, "cert_len": N, "pubkey": "<base64>"}]}`. `manageable` is `false` after a vault restore: the PIN still works on a PC, but the app can only reset PIV. `pubkey` is `04 \|\| X \|\| Y` or the 256-byte RSA modulus (exponent 65537). |
| `0x71` | `CMD_PIV_SET_PIN` | C → D | Yes | First use: `{"new_pin": "...", "new_puk": "..."}` (PIN 6 to 8 digits, PUK 8 digits). Later: `{"master_password": "..."}` with either `"new_pin"` or `"new_puk"`. Restores the retry counter. Returns `{"pin_retries": 5, "puk_retries": 3}`. |
| `0x72` | `CMD_PIV_GENERATE_KEY` | C → D | Yes | `{"slot": "9a"\|"9c"\|"9d", "alg": "...", "touch": bool, "overwrite": bool}` + `BOOT` press. Returns OK when generation has started; poll `CMD_PIV_GET_STATUS`. RSA-2048 can take minutes. Replacing a key deletes its certificate. |
| `0x73` | `CMD_PIV_SIGN` | C → D | Yes | `{"slot": "...", "digest": "<base64>"}` + `BOOT` press → `{"signature": "<base64>"}`. SHA-256 digest for P-256 and RSA (PKCS#1 v1.5 padding added by the firmware), SHA-384 for P-384. ECDSA signatures are DER, RSA signatures 256 raw bytes. Used for self-signed certificates and CSRs. |
| `0x74` | `CMD_PIV_PUT_CERT` | C → D | Yes | `{"slot": "...", "offset": 0, "total": N, "data": "<base64>"}`: DER certificate, `N` at most 2800, chunks of at most 1024 bytes in order. Stored when the last chunk arrives. |
| `0x75` | `CMD_PIV_GET_CERT` | C → D | Yes | `{"slot": "...", "offset": N}` → `{"total": N, "data": "<base64>"}`, at most 1024 bytes per reply. |
| `0x76` | `CMD_PIV_DELETE` | C → D | Yes | `{"slot": "...", "key": bool, "cert": bool}`. `BOOT` press when `key` is `true`. |
| `0x77` | `CMD_PIV_RESET` | C → D | Yes | `{"master_password": "..."}` + `BOOT` press. Erases all PIV keys, certificates, the PIN and the PUK. |

Firmware built without PIV (`CONFIG_VAULTKEY_PIV=n`, the default) answers `0x70` to `0x77` with `ERR_INVALID_FORMAT`, like any unknown opcode and like firmware older than these commands. With `CONFIG_VAULTKEY_CCID=n` there is no USB interface 3 either.

### 4.2 Standard Status Codes (Byte 1 of Response)
- `0x00` `OK`
- `0x01` `ERR_LOCKED` (Vault must be unlocked first)
- `0x02` `ERR_BAD_PASSWORD` (Body includes `{"retry_after_sec": N}`)
- `0x03` `ERR_RATE_LIMITED` (Wait `retry_after_sec`)
- `0x04` `ERR_TIME_NOT_SYNCED` (TOTP requested before time sync)
- `0x05` `ERR_NOT_FOUND`
- `0x06` `ERR_TOUCH_TIMEOUT` (User did not press `BOOT` button within 10 s)
- `0x07` `ERR_INVALID_FORMAT`
- `0x08` `ERR_STORAGE_FULL` (Storage or internal failure)
- `0x09` `ERR_NO_SPACE` (PIV setup, key generation and certificates need 64 KB of free storage. Refused before the `BOOT` prompt; nothing was changed)

---

## 5. Hardware UX Contract (`BOOT` Button & Onboard LED)

- **LED States:**
  - **Solid Red / Slow Red Blink:** Locked (waiting for unlock).
  - **Solid Blue:** BLE/USB Connected (Locked).
  - **Solid Green:** Unlocked & Ready.
  - **Fast Yellow Blink:** Waiting for physical `BOOT` button confirmation (Auto-Type).
  - **Pulsing Cyan:** Waiting for physical `BOOT` button User Presence confirmation (FIDO2 / Passkeys, PIV keys that require touch).
  - **Brief White/Cyan Wink:** `CTAPHID_WINK` device identification.
- **Physical `BOOT` Button:**
  - **Short Press:** Confirms pending `CMD_INIT_VAULT`, `CMD_IMPORT_CHUNK`, `CMD_PIV_GENERATE_KEY`, `CMD_PIV_SIGN`, `CMD_PIV_DELETE` (with `key`) or `CMD_PIV_RESET` (10 s cap, cancelled on disconnect; concurrent touch waits rejected), opt-in Auto-Type (when `require_touch=true`), FIDO2 User Presence (15 s timeout), or the use of a PIV key that requires touch (15 s timeout).
  - **Long Press (3 seconds):** Immediately locks the vault (zeroizes RAM) and ends the PIV card session.