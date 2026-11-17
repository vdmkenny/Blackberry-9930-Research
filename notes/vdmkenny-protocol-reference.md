### 12.1 JL put tier at 507 recovery

- Session: select(RIM_JavaLoader→sock) → open-socket → hello(0x65) →
  SET_UNKNOWN1(0x64). USB d.reset() frees the select slot on the same boot.
  0x72 CLOSE_AND_RESET: ack `64000200`, no reboot.
- Put open: two-write form — jlcmd(0x67,unk,4) then jldata(BE-u32 total).
  unk: 1 = valid; 0 = no reply; 2 = valid only with no prior record this boot.
- Chunks: two-write form — jlcmd(0x68,0,len) then jldata(data).
  Concatenated/single-frame forms stall or double-count.
- Limits: 4×2040 = 8,160 B accepted per record; 5th chunk → (0,4) guard.
  Append across sessions: refused (unk=2 open dead with existing record).
  Stalled chunks are counted; re-sending double-counts.
- Single-chunk put (1,420 B) completes: verdict 0x64.
- net_rim_cldc (72,492 B) cannot be installed via this channel.

# BBOS7 Flash & USB Protocol — Complete Reference

**Project:** stanw47/Blackberry-9930-Research (vdmkenny sessions 1–2)
**Scope:** BlackBerry Bold 9900 (MSM8655, BBOS 7.0.0.585) — all USB protocol tiers from connector to flash, as reverse-engineered from RIM's own binaries (BBCFPCOM.dll, Loader-2012.exe, javaloader.exe, Jvm.dll, BbDevMgr.exe, loader-9900-2012.bin, the device OSBL at 0x40005ef4) plus open-source ground truth (Sachesi, bb-usbdl, Barry, CODExtract).

**Status legend:** ✅ live-proven · 🔓 decompile-verified · 📖 OSS-verified · ❓ static gap (see §10)

---

### 12.2 Software bootrom entry

1. At 0x8004: raw ctl SetMode(0x07, `"RIM-RAMLoader\0\0\0\1"` padded 16) on
   EP 0x02. Reply: 09ff + name echo. Then raw ctl(0x03). Reply: `04`.
2. Warm 0x0001 appears ~2 s later (poll ≤0.05 s); it serves the control tier.
   ctl(0x03) WITHOUT the SetMode arming yields a transitional 0x0001 (~9.5 s)
   that does not serve control.
3. Flow: SetMode("RIM-BootLoader"+01, first frame mode=0xFF) → 08 ack;
   SetMode when already in mode → 09 ack; proceed. ctl(0x0A) → `..0100`;
   device sends 0x13 (`00000c0013..`); write startSend raw-16; device sends
   768 B info (format below).
4. Info burst (768 B): u16 LE `{1, 756, 5364, 62704, 752, 0, 0, 0xff01}`,
   strings "RIM BlackBerry Device", "ec_agent", "Jul  7 2011", "14:26:50",
   region/entry table, trailing 12 B = appended 0x13 frame. Field semantics
   undetermined.
5. Data phase: exactly ONE bulk write accepted (2,048 B verified). Any second
   write wedges the parser; ctl(0x0B) then also times out. Chunk pacing,
   credit packets, back-to-back writes, and single-call full-image writes
   all fail identically. Pacing/format: mask ROM, no corpus source.
6. Wedged 0x0001 enumerations persist; no software recovery (USB reset,
   clear_halt, reconfigure, alternate endpoints all fail). USB replug does
   not reboot the RAMLoader persona. Recovery: battery pull only.
 Contents

1. Architecture — six worlds on one connector
2. BootROM control protocol (PID 0x0001)
3. RTAS / BootImage tier
4. F-frame sendrecv tier (serial/COM world)
5. OSBL flash command set + RAM-loader library
6. The SB/composite world (PID 0x8004)
7. Host stack: BbDevMgr, drivers, RPC services
8. Security architecture
9. Exploit investigation
10. Gap register + hidden/service features
11. Carrier branding & OS customization

---

## 1. Architecture — six worlds on one connector

```
USB ─┬─ PID 0x0001  BootROM (battery-out; control + upload + RTAS)
     ├─ PID 0x0004  post-load state (dead-battery screen, no battery)
     ├─ PID 0x100E  transient loader window (observed once)
     └─ PID 0x8004  Composite OS device: SB channel world
                       (JL socket 5, JVMDebug 6, Desktop 7, Bypass 8)
Flash-mode PIDs 0x8008/0x800A/0x800B — never entered (day-1 map)
```

Every world has its own framing; three frame formats recur (cross-verified host+device side):

| Format | Layout | Where |
|---|---|---|
| **F-frame** | `[crc u32][total u32][seq u16][cmd u16][fields]`, crc = reflected-complement over total..end | serial/COM sendrecv tier (BBCFPCOM FUN_1002c760/1002d4e0) 🔓 |
| **RTAS** | `[u16 total][u8 cmd][u8 seq][payload][u32 crc32]`, crc over header+payload | BootImage tier (FUN_10039090) = device OSBL send path 0x40018fcc 🔓 |
| **Control** | `[u16 type=0][u16 size][u8 cmd][u8 mode][u16 pktid][data]` | BootROM control (Sachesi boot.cpp) 📖✅ |

**Universal rule (proven at four tiers):** the device interleaves async packets (0x13 seq-sync, 0x0b socket-close) with replies; an unread full IN queue blocks the device's OUT processing. **Drain before every write.**

---

## 2. BootROM control protocol (PID 0x0001) — ✅ live-proven end to end

Entry: **battery out + USB in** — device parks indefinitely (📖 Sachesi, ✅ observed). One control session per enumeration (soft-wedge otherwise; physical replug resets).

| cmd | name | reply | notes |
|---|---|---|---|
| 0x01 | Ping | 0x02 | 📖; wedges some flows on 9900 (session07) |
| 0x03 | Reboot | 0x04 | 📖 |
| 0x05 | GetVariable | 0x06 | var 2 = device info (PIN, build, HW IDs) 📖 |
| 0x07 | SetMode | 0x08 / 0x09 | mode string 16B+\x01: 0 RIM REINIT, 1 RIM-BootLoader, 2 RIM-RAMLoader, 3 RIM UPL, 4 BootNUKE 📖✅ |
| 0x0A | GetPasswordInfo | 0x10 (none set) / 0x0E challenge | size-8 reply = no password ✅ |
| 0x0B | **LoadTransferredData** | 0x0C / 0x0D | **commits+runs everything streamed since startSend** ✅ (empty load → boots fallback) |
| 0x0F | SendPassword | 0x10 | SHA-512 iterated challenge (📖 Sachesi) |
| 0x11 | *Unkn1* | 0x12 | ❓ never probed — undocumented |
| 0x13 | ReadyForDataTransfer (device→host) | — | must be READ; flow signal ✅ |

**The upload flow (Sachesi boot.cpp, byte-exact + live-corrected):**

1. SetMode(1)
2. **Password flow ×2** (required before the loader — SendPass, then SendPass again; each must reply 0x10):
   - 0x0A GetPasswordInfo → 0x0E challenge packet; parse challenge `@payload+4` (4 B), salt `@payload+12` (8 B), iterations `LE32 @payload+20`
   - hash loop: `state = password bytes (empty for no-password)`; for count = 0..iterations−1: `state = SHA512(LE32(count) + salt + state)`; at count == iterations−1 (first pass): prepend the 4-B challenge to state, reset count = −1, run the full loop once more
   - final blob = `00 00 40 00` + state = **68 B**; send as 0x0F → expect reply cmd 0x10
3. device pushes 0x13 ready (control frame on 0x82) — wait for it
4. **`startSend` = the 16 magic bytes `01 00 10 00 7b 09 2b 96 0c 00 00 00 00 00 01 f0` as a RAW bulk write on EP 0x02 — NO frame header** (framing it = malformed, stalls the pipe — live-proven wrong-way)
5. exactly one info reply arrives — read it
6. **raw image bytes streamed on EP 0x02** (raw bulk writes, no framing)
7. 0x0B → 0x0C → image runs

Validated live to the 0x0C commit (empty load) ✅.

**Live-session findings (tonight, image-stream campaign):**
1. The frame header's mode byte must track the session state (`header->mode = _bootloaderMode`, Sachesi) — frames with stale mode 0xFF are silently discarded after SetMode.
2. On this no-password device, 0x0A answers `0000080010010200` (8-B 0x10 = READY, no challenge) — password math skipped entirely. Re-sending 0x0A after READY wedges the session.
3. The data tier uses **type-0x0001 frames** `{u16 type=1, u16 size, payload}` — startSend itself is one (type 1, size 0x10); the info reply is one (type 1, size 0x2f4 = 756 B total — read ALL of it or the unread IN data blocks OUT).
4. **Exactly ONE type-1 0x1000 frame is accepted after info; a second write stalls** (reproduced ×2). The device sends 0x13-ready signals (`…13 01 00…` payload 01000000 form) at various points; the per-chunk flow contract after the first frame is unresolved — next probe: write one frame then listen 30 s.
5. One control session per enumeration (a single bad data write consumes it; USB replug resets).
6. **ec_agent identified in the corpus**: the OSBL's own descriptor block sits at initial-image VA 0x40000178 — {version fields, u32 0x1cc, ptr 0x40000320, ptr 0x4000031c, checksum 0x49acf230, then "ec_agent\0", "Mar 10 2012", "17:44:15", "RIM BlackBerry Device"} — the SAME template the bootrom echoed in its info (with the bootrom's Jul 7 2011 date). The bootrom's USB agent persona = the OSBL's ec_agent template. **Corpus-wide negative:** NO Windows binary (Loader.exe, both BbDevMgrs, both BBCFPCOMs) contains the bootrom wire constants (RIM-BootLoader string, startSend magic) — the raw 0x0001 tier has no host-side implementation in the acquired corpus; only Sachesi/bb-usbdl (both stop at info, both derived from sniffs) and the device itself know it. The image-frame format post-info = the sole open item; the ec_agent server code is in the initial image (native2) awaiting a deep anchor-free dive.
7. **The info block decoded** (recon/device-day/info-full.bin): frame[0] type-1/756 B = bootrom identity — ID 0xf4f014f4, protocol 6, flags 0x80000000, rates 0x19000600-class, **OS version field 0x07001204 (= 7.0.0.1204, the device's exact build)**, strings "RIM BlackBerry Device" + **"ec_agent"** (the bootrom agent's name) + build "Jul 7 2011 14:26:50". frame[1] = **type 0x0113** (the ready signal is a FRAME TYPE in a 0x01xx data-plane family, not a control cmd) payload 01000000. Data frames' correct type within the family: pending the Loader.exe connection-class decode.
8. **Transfer-format campaign CLOSED (exhaustive, live):** every corpus-grounded data format tested post-info — raw stream, type-1 frames with payload-length and total-length conventions, 64-B packet and 0x800/0x1000 windows, F-frames (brm_frame from session-1's host_cfp_upload_verify_execute_ram) both bare and post-handshake, on EP 0x02 and EP 0x01, with bare-loader and full-MFI content. **Uniform result: ~2 KB consumed, session wedges, no signal, recovery only by replug.** The data-phase entry for BBOS7's bootrom exists in no corpus binary (Loader.exe's F-frame path targets a different state; Sachesi/bb-usbdl stop at info — likely never captured for BB7). The 0x11 command answers (params 01 03) and modulates the window but doesn't open the phase. **Final update — the OSBL codec is COMPLETE but belongs to the loader era:** builder `FUN_40005ef4` + receiver `FUN_40006318` + handler `FUN_40005b68` decode the full SLIP/X.25 link: frames `7E …escaped payload… CRC 7E`, 0x7D^0x20 escapes, **CRC-16/X.25 (table @0x400f7d60, init FFFF, final-XOR, magic residue 0xF0B8)**, payload `{type, seq, pad, cmd, addr u32 BE, len u32 BE, data}`; **cmd 0x02 = validated memory-READ** (range-check FUN_40017278; reply = the 0x13-report `{0x13, addr BE, len BE, data}`); handler requires session-state byte == 2 (the OSBL download-mode persona — active AFTER a bootrom handoff, not at the 0x0001 wait). **Live: the codec-exact 16-B read frame (residue self-check PASS) is ACCEPTED by the bootrom without wedging — the only data write all session that didn't kill the link — but gets no reply in that state.** The bootrom's own data-phase parser is mask-ROM code: not in any corpus binary, both trace paths closed. The transfer problem ends here pending new corpus; the SLIP/X.25 link layer is fully ours for the loader era.
**Update — a third source surfaced: the OSBL's own download-frame builder (native2 `FUN_40005ef4` → byte-append `FUN_40005714` → finalize `FUN_40005794` → transmit `FUN_40020874`): frame shape `{0x13 marker, addr u32 BIG-ENDIAN, len u16 BE, data BE, CRC}`** — a format none of the live tests tried (all mine were LE). The builder validates ranges (FUN_40017278, error path FUN_400062d8(0xb)). Next session pickup: decompile `FUN_40020874`'s callers and the true receive entry (the 0x40018ecc anchor lands in datetime parsing in the current project state — re-derive from the builder's transport), then live-test the BE format. The Wireshark/USBPcap trace path closed (no Windows host available); mask ROM remains the ground-truth fallback. The JL repair path (battery in) remains fully proven for restoring the phone.
9. **Matrix complete (live):** startSend → info → 0x0B with ZERO data frames = **clean 0x0C commit, device reboots** (control plane fully alive after startSend). Therefore the earlier channel-death after my {type-1, 0x1000, raw-image} frame = **the frame format itself wedges the bootrom parser** — malformed data frames kill the session irrecoverably. The correct image-frame format is the sole remaining unknown of the transfer tier; source: the transport class under ARMProgrammer (this+0x54 vtable object, Loader.exe).

---

## 3. RTAS / BootImage tier (post-load) — 🔓

Frames in RTAS format (session-1 device decode). Reply classification by **tag byte** (frame byte 2 of reply):

| tag | meaning |
|---|---|
| 0x1F | timeout — retry (≤3, Sleep 300) |
| 0x0F | CRC error on host |
| 0x2E `'.'` | security failure on device |
| 0x2D `'-'` | USB driver lacks RTAS |
| 0xB5 | bugdisp log packet |
| 0xD0 | **Connected to BootImage** (handshake success) |
| 0xC8 | flash-ID data |
| 0xC9 | MemCfgTable data |
| 0x15 +04 | command not supported |

**Command set (FUN_10039090 first arg):** `0xB1` GET_FLASH_ID · `0xD9` GET_MEMCFGTABLE · `0xB2` `0xD1` `0xD2` `0xD3` `0xD8` `0xE1` = SVN / OS / Kernel / Installer / DSP-OS / App metrics retrievals.

Post-connect handshake sequence: FUN_10030eb0 (rate config via +0x28 ladder, 1382400-bps class with slow fallbacks) → send/recv loop → tag 0xD0.

**Reply success pattern (F-frame tier, applies family-wide):** reply cmd = request+0xF000 echo, status `6`, `0x80000000`. Retry status `-0x7ffffff9`.

### 3.1 fledge oracle plumbing

RIM_NO_RTAS and BOOTROM_LINK_ADDRESS are SIMULATOR OPTION FLAGS (cPlatform option table) — bootrom/RTAS emulation is config-gated. Version-report site @0x100187ca. The oracle's emulation code path is behind the option dispatcher.

---

## 4. F-frame sendrecv tier (serial/COM world) — 🔓

Builders verified against FUN_1002d4e0 (F004 loop) and FUN_1002c910 (F001):

- `F001` RetrieveBootromMetrics (total 0x0c) — first command after connect
- `F002` (FUN_1002ca30) · `F006` PASSWORD (FUN_1002cb40) · `F008` NukeDevice · `F009` setup{base,total} · `F004` chunk{addr,len,data} total=0x14+data, chunk 0x100 · `F00A` verify (total 0x0c) · `F005` execute{base} (total 0x10)
- Upload retry ladder 10×; on RAM-image rate mismatch: `"RAM image load at 1,382,400 bps may have failed due to cabling issues"`

**Where this tier runs on Windows:** BBCFPCOM → COM (BbDevMgr usbser) → SB ChannelPackets. On raw USB at 0x0001 the equivalent rides... ❓ (gap: whether F001 is accepted raw/SLIP post-handshake — never tested with the rate-set pre-step).

---

## 5. OSBL flash command set + RAM-loader library — 🔓 session 1

### 5.1 Flash commands (loader runtime, RTAS-framed)

From the 9900 OSBL download loop @ 0x40005ef4 (device side, byte-exact builders in tools/vdmkenny_cfp_host.py):

| cmd | name | layout |
|---|---|---|
| 0xFD | program block | {block, offset, data, reserved} |
| 0xC0 | complete | flush/verify flags |
| 0xE5 | read | {block, length} |
| 0xF1 | table→intervals | – |
| 0xF2 | reshape | {type_sel, new_span} |
| 0xF6 | table→19a1 | – |
| 0xF3 | table query | – |
| 0xF4 | component count | – |
| 0xF5 | component get | – |
| 0xE8 | set item2814 bit4 | arg `[0:4]=8` required, handler @40001a84 |
| 0xEF | exit | sets finish flag → shutdown+spin (400167f8); device resets on the restart path |
| 0xEE · 0xDC · 0xE4 · 0xEB · 0xDA · 0xAF · 0xB3 · 0xE0 | handoff tail | DA=159a4 op · AF=120d0 · B3=metadata 11ba4 · E0=12428(0) |

**Device-side gates (session 1, statically proven):** memory-read 0x12 triple-gated (session flag + `b8000958` fuse shadow + range); **FD path = CRC-ONLY** — no signature verification in download mode; OSBL policy getter (9930 `[0x45d32e20]+0x1c`) returning zero skips ALL download-mode signature checks — one-instruction patch = permanent unsigned acceptance, writable via the FD path itself.

### 5.2 SFI container format (validated round-trip)

- Header magic `0x59AB797D` + ARM vectors = the initial image (6,816,632 B on the 9900 SFI)
- Record stream from 0x68038c: `{u32 dest, u32 len, u16 flags}` + payload + FF pad; 5,637 records
- Dest bases 46/49/4a/4c/4d/4e/4f/ff (2133/370/1014/28/1043/406/640/3)
- Flags: 0x20 = data, 0x21 = fill (zero-payload)
- Tail 17,545,164 B = signed manifest clusters (see §8.3)
- `rebuild()` round-trip IDENTICAL — parser is exact (tools/vdmkenny_sfi_rebuild.py)

### 5.3 RAM-loader library (55 images from Loader-2012.exe)

Extracted from Loader-2012.exe (55 gzip images → recon/loader-family/); every loader is an ARM vector-table image (head `02 00 00 EA`), sizes 55,744–201,264 B.

| offset | identity |
|---|---|
| `986ae8` | **9900 loader — byte-identical to our standalone copy** |
| `90d9e0` | **9930 loader — byte-identical** |
| `86a4e8` | near-9930 variant (789-byte delta) |
| `9247a8` / `96fd38` | 9930-family variants (~1,051) |
| `6d3918` / `6ea6b0` | other-chip families (~50 KB deltas) |

Extraction: zlib streams (wbits 31, trailing-data tolerant) at 55 gzip sites in the exe. Every loader carries the session-1 underflow window (byte-identical 0x2c80–0x2d60 across 9900/9930 per part 5) — the E1 bug is family-wide.

---

## 6. The SB/composite world (PID 0x8004) — ✅ extensively live-proven

SB packet: `[u16 socket][u16 size=len+8][u8 cmd][u8 target][u8 unk][u8 seq][data]` (BbDevMgr builder 0x411c9b = our bb_jl pkt() — byte-exact 🔓✅).

**Mode arbiter:** per-mode named sockets — RIM_JavaLoader 5, RIM_JVMDebug 6, RIM Desktop 7, **RIM Bypass 8** (ChannelPacket mode, max 0x3FFC — the loader channel 📖). Lock reply 09ff names the holder; arbitration is per-mode (JVMDebug granted while JL locked ✅).

### 6.1 JavaLoader dispatcher (Jvm.dll FUN_1011fef0, complete)

0x66 baud · 0x67 install-open (unk=1, BE-u32 len) · 0x68 chunks/final-verdict · 0x69/0x7b delete-module · 0x6a delete-all · 0x6d handles · 0x7e/0x7d module info · 0x71 device-info · 0x72 CLOSE_AND_RESET · 0x78/0x79 metrics · 0x7c time · 0x82 groups · 0x87 screen-dump · 0x89 RECOVER_FLASH (repair cmd, no mode entry) · 0x8a–0x8c OTASL · 0x8d close (0x64 clean / 0x78 reset-required) · 0x8e stack traces · 0x91 factory reset · 0x95 force-pending-updates.

### 6.2 Install pipeline (live-proven end-to-end)

open → chunks (0x7F8 max, two-frame, **background reader mandatory**) → final chunk carries the verdict:

| reply | meaning |
|---|---|
| `0x64` | accept (verdict case 1 = install + reset, codfile overwritten) |
| `0x6f` | signature reject (verdict cases 2/3) |
| `0x68` | header reject |
| `0x6a` | alloc-fail (code_size > 0xFFFF, FUN_10079a10) |
| `0x0004` | overflow-guard: chunk size + accumulated > declared total |

Two-pass validation (door alloc-check + finalize consistency). ~2–3 puts per boot.

### 6.3 CMM signature court (FUN_10054a40 verdicts + FUN_100574a0 accept chain)

- Module type must be 8
- Policy read FUN_1005a500(h, 0x18, 0x74, &f) requires (f & 8)
- Three verifiers FUN_10052ad0(ctx, mod, KEYID, pubkey, 0x80):
  - KEYID `0x33` → pubkey @Jvm.dll 0x104b6c90 (sha256 80a66afd…)
  - KEYID `"RBA"` (0x414252) → 0x104b6eb0 (7e7bd0d4…)
  - KEYID `"CTPC"` (0x43505443) → 0x104b6da0 (ae6f68ae…)
- Third-party fallback: FUN_10058720(h, 1, &f) bit 1 = allow-3rd-party-install (IT policy)
- Header sentinels: data_ptr/modinfo_ptr = 0xFFFFFFFF (layout computed; finite wild values rejected at the door)
- Reject string: "no sig from 0x33 or RBA or CTPC and 3rd party app install not allowed"

### 6.4 JVMDebug

Crash primitive (malformed SB 0x00 kills USB for the boot; phone keeps running) ✅; commands need attach ❓.

### 6.5 OSS cross-validation + on-device install route

**CODExtract (sc0ty, 2011; recon/oss/):** COD header struct matches our live-derived layout VERBATIM (flashid/section/vtable/timestamp/user_version/fieldref/maxtype+reserved/data_section=0xFFFF/module_info=0xFFFF/version/code_size/data_size/flags) — triple-sourced now (RIM parser + live fuzzer + independent OSS). COD v5+ variants are ZIP-wrapped (0x04034B50); sibling-COD resources {type_ptr, size, data_ptr} u16s into the data segment.

**On-device install route (2026 gist, recon/oss/jad-local-install-gist.md):** the MIDlet installer accepts JADs with `RIM-COD-URL: file:///SDCard/...` or `file:///store/home/user/...` — LOCAL FILE installs, no desktop/USB. JAD integrity = RIM-COD-SHA1 per module (transport-level); the CMM court presumably still applies at install — but the route is the OTASL pipeline (JL 0x8a–0x8c) reached from the device UI, gated by the third-party-downloads IT-policy (same policy-bit family as the CMM third-party bit). Multi-module apps = sibling CODs (.cod-1..N) with per-file SHA1+size.

---

## 7. Host stack — BbDevMgr, drivers, RPC services

### 7.1 BbDevMgr service layer (part 20)

COM classes IVSP/IVSPMgr/IVSPConnection; handshake: SB 0x01 echo w/ QPC timestamp → 0x05 attr ladder → 0x1b (version-gated) → BbUsbDevice channel opens. Password: SB 0x0f + 0x44-byte HCRYPTKEY blob. BbUsbDevice writes via overlapped WriteFile to `\\.\{SetupAPI}\MAIN` + ioctl cluster 0x222038/3c/44/48/4e/54 (RimUsb.sys) — semantics decoded in §7.3.

### 7.2 loaderclient.dll — RPC options client

RPC *client* only — no reset command lives here. `LoaderRpcConnectionSpec/Result` + `LoaderRpcVersionCheckOptions` structs marshal a property bag over COM to the Loader RPC SERVICE: connect_device / disconnect_device / connection_type / max_attempts / tries_left / device_pin + version-check properties (upd_msg, imei, bundle_ver, os_ver…). **`bootrom_secure` and `connection_no_bootrom` are property NAMES in the spec** (consumers @100106b0/100108c0/10012330) — the actual bootrom-mode trigger is server-side. Connection handler GUID {c9f38a56-449f-e694-1fd9-c3a6cd76461c}.

### 7.3 RimUsb.sys ioctl surface (decoded)

IRP dispatch @0x1fdaa; CTL codes (FILE_DEVICE_UNKNOWN 0x22, function 6..19, both methods):

| ioctl | function |
|---|---|
| 0x222018 | GET USB device descriptor (0x12 B: ctx+4..+0x14 = bcd/pid/vid fields) |
| 0x222020 | READ pipe (memcpy from ctx+0x18 buffer, clamped to its u16 length @+0x18+2) |
| 0x222034 | get string descriptor (langid-aware, wide) |
| 0x222038 | READ rx-buffer (ctx+0xb8 ptr / +0xbc len) |
| 0x22203c | get usb-version byte @+0x18+8 ×2 |
| 0x222040 | reset/abort (FUN_00012ae4) |
| 0x222044 | get symbolic-link/device path (from ctx+0xac) |
| 0x222048 | **PASSWORD / channel claim** — pool alloc tag `0x704d4952` ("RIMp"), password → wide chars @ctx+0xb0; frees old rx buffer; set-config (FUN_00012644); **branch on channel byte @+0x18+8 == '2'** → FUN_00012858 vs FUN_00013fc8 (two channel classes); finish FUN_00013480. Host side of the bootrom password handshake before any data phase. |
| 0x22204e | channel select guarded by magic **0x55aa1230** (ctx+8 must equal it — internal handle validation, else 0xC0000008-style deny); reads [+0x60]+4 |

Host stack complete: BbDevMgr → these ioctls → wire.

### 7.4 Loader.exe-2012 — RPC server + reset trigger anatomy

39,041 fns analyzed. Hosts the RPC SERVER (`LoaderRpcServer::ConnectDevice/DisconnectDevice/SecurityWipe`; CLI flags `/rpcservermode` `/resettofactory`); connection ladder BuiltIn → ARM → Intel → QNX-ARM bootrom connections (`LoaderRpcServer::…BuiltInConnection` @0x4d5c50, 20.6K-char orchestrator); reports "Bootrom Version: %s (%ssecure)".

**connectTimeoutProc @0x4a9fe0 (DownloadServer.cpp, COM thread proc):** CoInitializeEx → reads timeout/step fields (this+0x58/+0x5c) → logs "cfp: timeout=%d sec currentstep %d/%d" → decision branch fires "device reset" → **dispatches virtual call [connection_vtable+0x14]** (the session-27 vtchase target). The actual reset wire-command lives in the +0x14 method of each connection class (ARM-bootrom connection = the bootrom reset path).

loaderclient.dll ↔ Loader.exe = RPC client/server pair. Next hop when needed: decompile the ARM-bootrom connection class's +0x14 method for the reset command encoding.

### 7.5 deviceupdate.dll — IDevice layer

8,665 fns. The desktop device abstraction: `IDeviceImpl::initialize/add_transport` (hwid, PIN, VendorId via rdm/BbDevMgr), `bootrom_metrics` property reads (the metrics family from part 18), `IDeviceMonitorImpl::DeviceAttached` transport registration. Update endpoints: `https://cs.sl.blackberry.com/cse/ping/1.0.0/`, `blackberry.com/Desktop/Download/XML/MediaManager.xml`, MediaManager/Rhapsody/VZW legacy URLs. Crypto = CE.dll imports (SHA1/224/256/384/512_Update) — confirms CE.dll as the shared crypto layer.

### 7.6 DeviceManagerProperties.dll + RimSerial.sys

**DMP (7,312 fns):** property/registration layer — BootromMetrics, ModelNames, ImagePath, DebugLogEncoding property tables; diag logging with DbgHelp/StackWalk symbol resolution. The ModelNames lookup lives here (deviceupdate's IDevice consumes it).

**RimSerial.sys (147 fns):** kernel serial driver, device name "RIM Modem" — pure COM-port plumbing, no protocol layer; confirms the F-frame/SLIP world is the serial channel only (matches §4 closure).

---

## 8. Security architecture

### 8.1 Layered gates

1. **BootROM (mask ROM):** verifies the uploaded loader image (L3 question — scope unknown ❓); password gate = SHA-512 challenge, absent on retail ✅
2. **Load layer (BBCFPCOM):** address-range check only (device-supplied ranges, table stride 0x2c, +0x1c) 🔓. No signature.
3. **OSBL download mode:** FD = CRC-only; policy getter +0x1c zero-skip 🔓
4. **CMM install:** three-key RSA court + two policy bits 🔓 (pubkeys in-binary, §6.3)
5. **Secure flavor:** metrics word read post-connect (version ladder 0x20000/0x30002/0x30005/0x3000b/0x3000e); source hypothesis = BootROM-hello/fuse (part 11) ❓; host-side consumers skippable (Loader.exe caller-flag "Skipping OS Signature verification as requested be caller" 🔓)

### 8.2 COD signature-trailer layout

Trailer structure (min form, 132 B): **{u16 type=0x0003, u16 len=0x0084, KEYID u32, RSA-1024 signature 128 B}** — len self-describes; the 128-B block is exactly the court verifier's 0x80-byte input (FUN_10052ad0).

- KEYID values on real modules: `0x33` (LE `33 00 00 00`), `"RBA\0"`, `"CTPC"` — the three-key court
- Larger trailers (300/404/540 B) extend the sig region (single KEYID at +0)
- **Unfilled signature slots are 0xF5-padded** — sim9900 CODs (simulator set, never pass the device court) carry empty placeholders (e.g. RimGanInjector: 0x33 KEYID + 128×F5)

### 8.3 SFI security envelope (the 17.5 MB tail)

Tail = three signed sections, each closing with a **triple manifest**:

| marker | tag | block | algorithm |
|---|---|---|---|
| `RIMOS-ECC-SHA512\0` + pad | `OSEH` | u32 136 + 136 B sig | ECC over SHA-512 |
| `RIMOS-ECC-SHA256\0` + pad | `OSEL` | u32 136 + 136 B sig | ECC over SHA-256 |
| `RIMOSSA1` | — | 136 B | RSA over SHA-1 (legacy tier) |

Section boundaries at tail+8, tail+591,892, tail+17,544,588 — covering (1) sig/manifest section, (2) ELF cluster — real ELFs embedded: NFC_java.elf etc. with source paths (nfc_bridge/ClientOperation.c), (3) final cluster.

**Tier map:** BootROM verifies the loader (session 1); these manifests are the OS-image signature tier (verified at flash/boot by the OS image path — `b8000958` gate family). All three algorithms per region = redundant signing across device-era crypto tiers.

### 8.4 CE.dll — RIM crypto primitive library

Exports AES_CBC/ECB Encode/Decode, SHA1/224/256/384/512, TDES_CBC/ECB — the layer every signature/password/integrity check above calls. Self-integrity string: "Could not verify the BlackBerry Cryptographic DLL module's integrity" (event-log template, no code xref — not an enforcement site). Ghidra project `cedll` (1,188 fns).

---

## 9. Exploit investigation

### 9.1 E1 — Loader parser underflow (audited to the byte, part 36) 🔓

`ramloader_parse_stored_components` (0x40002af8), called via 0x31f0→0x2eb4 during **F4/F5 flash commands**: persistent-table type-0x24 entries; trailer length bounds reject >0x690 and truncate >0x230 but **never reject 0–3**; 0x40002d50 computes len−4 unconditionally → lengths 0–3 wrap to 0xFFFFFFFC..0xFFFFFFFF → CRC32 over ~4 GB from stack outward = unbounded over-read in the loader's RAM.

**Entry:** unauthenticated persistent write (E8/F-command, session 1) → type-0x24 entry len≤3 → any F4/F5. **Impact:** read/crash primitive inside the loader; signature-bypass linkage unproven. **Defensive fix:** reject len<4.

### 9.2 E2 — FD CRC-only path (session 1, static-proof) 🔓

Download-mode flash accepts CRC-valid unsigned images; combined with the policy-getter one-instruction zero-patch (also FD-writable) = permanent unsigned acceptance. Gated on reaching flash mode (= the recovery path itself).

### 9.3 E3 — JL COD parser (live-proven overflow class) ✅

Two-pass validation mapped (part 31); size-mutation (code_size shrunk, full payload appended) overflows the allocation — **fired live, corrupted the module store (the 507)**. Heap-grooming ladder designed (fuzzer v3 works). Signature covers code+data sections (0x6f on flips).

### 9.4 E4 — Undocumented surfaces (hunt status)

- Loader cmd tail EE/DC/E4/EB/DA/AF/B3/E0: mapped at builder level (§5.1) — payload semantics for the handoff cluster remain ❓
- BootROM 0x11/0x12: never probed ❓
- JL 0x8e/0x93 bare-ACK, 0x95 untested ✅(partial)
- RIM_MFGAUX.dll: MML package downloading from archive.org (see §10.2) — decode pending
- fledge9900.dll BootROM emulation — oracle CONFIRMED present (RIM_MSM8K_BOOTROM_BINDING, RIM_NO_RTAS, GetBootromMetricsPtr, 16,412 fns); Ghidra boundary-chained the handler region into one 521K-char body — extract handlers via byte-level xref search ❓

### 9.5 Exploit-surface audit — synthesis (PROVEN vs HYPOTHESIS)

**E-A. COD put-parser overflow — PROVEN (destructively).** Declared total (BE u32 @open 0x67) vs streamed chunk accumulation: guard replies (0,4) only AFTER the chunk lands; the ~64 KB overflow into a ~19 KB allocation corrupted the module store → Error 507. Control (redirection, not corruption) UNPROVEN — heap layout on the target build unknown. Precondition: a valid open (header checks pass) — exploitation rides the same channel as legitimate installs.

**E-B. Alloc-cap refusal — PROVEN (negative).** code_size > 0xFFFF → 0x6a create-failed (FUN_10079a10). Bounds the overflow staging: payload must declare ≤ 0xFFFF while streaming more — exactly the shape that fired E-A.

**E-C. Signature empty-slot confusion — CLOSED, NOT EXPLOITABLE.** Full accept chain (FUN_100574a0) decompiled: type==8 gate → FUN_10059ce0 precondition → policy bit → three wrapper verifiers (100545b0/100545d0/10054600) each requiring an explicit `== 0` (verified) for accept; any failure falls through to `return 0` (reject → 0x6f/3rd-party path). f5-empty trailers fail verification positively — no default-accept state. Positive-verification-only design.

**E-D. Trailer self-length confusion — HYPOTHESIS.** Trailer {u16 len} not provably clamped to file size on-device; length games = the E-A class applied to the sig parser instead of the data parser.

**E-E. SFI SHA-1 tier — RESOLVED: HOST-ENFORCED ONLY.** The SFI initial image (6.8 MB OSBL+kernel) contains ZERO OSEH/OSEL/RIMOSSA1 tags and no tag-parsing code — no device-side boot path consumes the manifest tiers. Combined with session-1's "OSBL verifies nothing" proof and Loader.exe's explicit caller flag ("Skipping OS Signature verification as requested by caller"), the SFI signature tiers are host-side checks only: a custom flash path that skips them meets no device-side signature gate in the OS tier (BootROM still verifies the loader itself). SHA-1/SHA-256/CRC32 implementation sites in the initial image mapped (0x38fe0, 0xfd1a8, 0x397330, 0x50836c clusters) for the record.

**E-F. RTAS RAM-image path — OPEN.** Upload primitives decoded; verification scope of the RTAS-loaded image unknown. If RTAS loads before signature verification (RAM images are factory-signed — MFI-40572 cmd 5 path), this is the cleanest code-exec door; live test parked behind USB.

**E-G. Bootrom wait-state commit — PROVEN (benign).** 0x0B→0x0C leaves the wait state with zero payload transferred — state machine reachable and manipulable; what OTHER mode transitions exist past READY is mapped only partially (0x07/0x0B seen).

**E-H. IT-policy third-party bit — KNOWN-BENIGN.** FUN_10058720 bit 1 gates unsigned installs; a device with the bit set accepts 3rd-party CODs — policy, not a bug, but it converts E-A from "requires signed module" to "any module" on policy-set devices.

**E-I. Loader underflow window — PROVEN STATIC (session 1).** 0x2c80–0x2d60 window family-wide (all 55 loaders); exploitability on the wire gated behind loader-tier entry (never reached live).

---

## 10. Gap register + hidden/service features

### 10.1 Open gaps (with decompile anchors)

| # | gap | anchor |
|---|---|---|
| 1 | BootROM verify scope (does it hash stage 1?) | session-1 L3; bootrom.bin inaccessible (mask ROM) |
| 2 | F-frame acceptance on raw USB post-rate-set | FUN_1001a7f0 sequence vs. ep-matrix negatives |
| 3 | RTAS upload command set on USB (beyond raw-stream?) | FUN_10030eb0 callers |
| 4 | ~~RimUsb ioctl semantics~~ **RESOLVED** (§7.3) | — |
| 5 | E8 persistent-write frame layout | OSBL 0x40005ef4 loop, E8 handler |
| 6 | Loader cmd-tail payload semantics | cfp_host builders + loop |
| 7 | MFGAUX surface | MML package downloading (§10.2) |
| 8 | secure-flavor source | metrics producer trace (part 11) |
| 9 | ~~SFI signature tier enforcement (E-E)~~ **RESOLVED: host-enforced only** (§9.5) | — |
| 11 | ~~Door-1 threshold N~~ **READ FROM FLASH: N = 0x400 = 1024** — forced-download-mode by boot interruption needs ~1024 failed boots: dead as a practical path. Hook table runtime-installed (flash placeholder 0x2 @0x46613758); thunk 0x4005bf38 code-confirmed (param==0 → [+0x3c] hook, else -1). Boot callbacks verified @0x46605200..21c (8 ptrs). | r46 data @0x46613748 |
| 10 | BbDevMgr manufacturing-op authorization | the MML-patch target (§10.2); cab BbDevMgr decoded next |

### 10.2 Hidden/service-feature register (living list)

- **MFGAUX.dll** — manufacturing aux protocol (part 17). **ACQUIRED + decoding** from archive.org item `mfi-multi-loader-2.0.1.3` (full 853 MB package: RIM_MFGAUX.dll, BBToolAuth.exe, GRSNVLibCOM.dll, DmProtocolDLL, MML.exe, RIM.Security/NETRadio/Data.Oracle, MFI/NVD/PRL/MEP libraries, Configuration.xml). Dead sources: service-gsm.net (paywall stub), software.informer (403), 2008 TPB torrent (zero seeds).
- **MML Configuration.xml (factory-station config, decoded)** — RIMSOUTH oracle factory DB · station-32 logging · timeout table (bootrom 40 s / nuke 500 s / idle 30 s) · **BSNBlockList.xml** RMA device-blocklist (BlockActive=true) · factory write sequence flags LoadPRL/LoadMEP/LoadNVD/LoadSVP · WipeOS/JavaWipe erase ops · BerryBits.mdb + FactoryOS.mdb factory databases · default MEP-04103-001.
- **GRSNVLib — the factory NV/carrier-provisioning API (typelib-mapped, complete):** ConnectToDevice / ConnectToUsbDevice · **GetMSL** (master subsidy lock = the CDMA unlock code) · **GetOTKSL** (one-time subsidy lock) · GetAKEY + GetAKEYCheckSum (CDMA A-key auth) · GetCurrentAnPwd (EVDO AN password) · GetSipPwd · GetPRLVersion(_nam) · **SetESN** · **WriteNV** (arbitrary NV writes) · WriteGpsAlmDb · SetServerProvider · SetDeviceType · SetRadioOff · SetProcessVariable · **UnlockDevice** · GetNVCmdVersion. Authorization rides **BBToolAuth** — single method **DecryptBlob** (encrypted auth-blob decryption; implementation decoding).
- **MML.exe — the factory orchestrator (.NET, operation set enumerated):** CFP Nuke · Full Erase · Java Wipe (Java password wipe) · **LoadMEP / Load VSM / LoadNVD / LoadPRL / LoadSVP** · **Clear MEP** · **Detecting MSL** · **Engineering Screen Unlock** (the alt-screen unlock) · "Cannot unlock device" / "Password cipher mismatch!" branches (wipe-failure → CFP nuke). Orchestrates BBCFPCOM (CFP_TYPE_* device classes) + GRSNVLib (MSL/NV/ESN) + BBToolAuth (server permission) + BerryBits/FactoryOS DBs. The manufacturing stack is fully enumerated end-to-end.
- **BBToolAuth — the factory permission system (decoded, 842 fns, native):** "BB Auth Manager" = client-server auth: "Requesting permission to run tool ..." over SOCKETS ("Socket error while waiting for decrypt/auth response"), "Negotiating authentication ...", denial codes `0x%08x (%s)`; SSPI via CompleteAuthToken import; registry `Software\Research In Motion\BBToolAuth` (AuthMethod, SavePassword); DecryptBlob = decrypting the server's authorization blob / saved-password blob. **The manufacturing gate was a server-permission check + local registry credentials — fully host-side** (third confirmation with the BbDevMgr version gate and the MML registry patch).
- **GRSNVLib native decode (1,339 fns) — the unlock mechanism resolved:** MSL/OTKSL/AnPwd are **ESN-DERIVED** ("Akey from device does not match ESN based Akey" / "Otksl … ESN based Otksl" / "AnPwd … ESN based AnPwd") — algebraic functions of the ESN, which is why SetESN exists: retarget the ESN → recompute the codes. Also: **PutMslLock**, RestoreNV/ValidateNV, CTFNVE class. **NV-file text format (spec embedded in-binary):** `# RIM BLACKBERRY <model> NV File` header, lines `[+/-][0x/$]nnnn[%B/W/D/Q]` = item address (hex/dec) + type suffix B/W/D/Q (byte/word/dword/qword), `NV Field[%d][%d]` indexed items; NvLogFile.txt trace. Per-device-family templates present (7250, 7130e, 8703e, Saturn, Jupiter, Europa). Sprint PCS provisioning strings (@blackberry.sprintpcs.com).
- **NVD format (validated against real files, full data dictionary):** `NvFileFormat=2` header + `BBModel = <model> <codename>`; then one line per NV item: **`{item#,NAME,T,index?,value(s)+type}`** — e.g. `000,ESN,T, 0x00000000%D`, `010,PREF_MODE,T, 0, 1%W` (index = NAM slot), `032,IMSI_S1 (MIN1),T, 0, 0x00B39D62%D, 0x00B39D62%D` (dual per-NAM values). T = factory-template flag. Type suffixes %B/%W/%D/%Q; strings `"…"​%nn` NUL-padded; T/F booleans; dotted IPs. The 8330 NVD (NVD-17520-001, recon/mml/nvd/) carries **348 named items** = the complete CDMA NV item dictionary (ESN, IMSI_S1/S2, PREF_MODE, Station Class Mark, Slot Cycle Index, ANALOG_*, NAM_CHKSUM…).
- **BbDevMgr auth ladder (state level, capped):** the 8 CHANNEL_AUTH_* states live in TWO descriptor structs in .data (@0x470868 and @0x47d408 — the two channel classes), ladder order CHALLENGE → RESPONSE → SUCCESS/FAILURE (+CHALLENGE2/RESPONSE2/FAILURE2 v2 tier, RESPONSE_NO_UI variant). No static code xrefs — descriptors are ATL-runtime-built; the challenge-response crypto body needs interactive disassembly (capped: the device demonstrably accepts the 2008 one-way client, so the ladder's strength is moot against any device that keeps legacy acceptance).
- **DmProtocol — radio-calibration protocol (typelib):** CAL_NETWORK_MODE_{GSM, CDMA_EVDO, CDMA_ONLY, EVDO_ONLY, GLOBAL, HYBRID_OFF, INVALID}; DMPRTCL_RADIODRIVER_* statuses incl. **BAD_SPCMODE** (SPC = service programming code, the CDMA provisioning gate) — the radio-cal/DM tier.
- **RIMRADIOCOM — radio diagnostics surface:** ADC channels (VBATT, THERM, PA_I/V_SENS, HEADSET_DET, MIC*), APP_METRICS, **A5_2_Enabled** (A5/2 crypto flag).
- **BBCFPCOM device classes (MML-era):** CFP_TYPE_{NORMAL, EDW, BRL, PATRIOT, STP, RMA} — EDW/BRL match the r49 ramimage classes (part 29); PATRIOT/STP/RMA = additional factory flavors.
- **BbDevMgr COM API (typelib):** BbClientManager — ConnectRDM / ConnectEmulator / CheckClientStatus / DeviceConnect / DeviceDisconnect.
- **BbDevMgr version gate (diff decoded)** — MML ships a 2008 BbDevMgr (372,736 B) vs the cab's modern pair (577,536 B). **2008 channel auth = one-way decrypt-and-go**: "Channel Callback: Got %d decrypted bytes from client … Got AUTH_SUCCESS" — client sends an encrypted token, server decrypts, channel opens. **Modern BbDevMgr hardened to a mutual challenge-response ladder**: CHANNEL_AUTH_{CHALLENGE, CHALLENGE2, RESPONSE, RESPONSE2, RESPONSE_NO_UI, FAILURE, FAILURE2} + IChannelAuthEvents, plus DiskManager/WPD callbacks (mass storage, PhysicalDrive access). MML's unlock = running the old accepting server. The auth evolution is fully mapped host-side.
- **MML hidden service menu** — Shift+Ctrl+Alt+F12 activates MML's service panels (factory ops: unlock, full erase, restore) — GSM-forum documented activation.
- **Host-side factory gate** — MML's unlock worked by REPLACING BbDevMgr with a patched/older build: the manufacturing-op authorization lived HOST-SIDE in BbDevMgr (+BBToolAuth.exe), not on-device. Patched BbDevMgr + register_MMLedit registry key = the distribution mechanism. The cab's legitimate BbDevMgr carries those checks (decode pending).
- **Loader command table** — session-1 dispatch table mapped partially; full byte-sweep of all arms pending.
- **JL dispatcher arms** — known set in §6.1; unhandled-arm sweep pending.
- **/rpcservermode, /resettofactory** — Loader.exe CLI switches: the service-mode entries on the host side.
- **0x55aa1230 magic** — RimUsb ioctl 0x22204e handle guard: an internal/service channel selector; the guarded path's full behavior undecoded.
- **fledge option flags** — RIM_NO_RTAS / BOOTROM_LINK_ADDRESS: simulator service knobs (§3.1).

### 10.3 Live-test plan when USB returns

(recovery + E2/E1 gates):

1. 0x0001 handshake → raw stream loader-9900-2012.bin → 0x0B → 0x0C
2. RTAS 0xD0 → metrics/MCT
3. E5 backup → FD flash rim0x07001204.sfi → battery in

Alt path: 0x8004 RIM Bypass F001. Then E8 → type24 → F4/F5.

---

## 11. Carrier branding & OS customization

### 11.1 ALX conditional packaging

Carriers never flash custom OS images — RIM compiles ONE OS with carrier-conditional package sets, and the desktop AppLoader installs by the device's factory-set **vendor ID** (46 ALX manifests in the desktop cab):

- `platform.alx`: `<os series="Dakota">UMTS/rim0x07001204.sfi</os>` binds the SFI to hardware; `_vendorID="~100|102"` = NOT-condition (~ prefix, pipe-list)
- **Theme CODs = the visible branding** (boot splash after the fixed boot-chain screen, wallpapers, icons): `net_rim_theme_tmobile_BlackBerry7_640x480_b.cod` gated on `_vendorID="123|134|169|170|171|202|250|271"` (T-Mobile family); att / telekom / china_unicom / china_openmark variants in the set
- **Carrier apps** = dedicated ALX+COD pairs (bbcequinttmo vs bbcequintverizon = T-Mobile/Verizon caller-ID), installed only on matching vendorID
- **Media packs**: net_rim_bb_medialoader backgrounds/ringtones `_t` variant sets, `<self-destruct>true</self-destruct>` (installer files self-remove after load)
- **Install path = the CMM/JL pipeline (§6)** — carrier content rides the same COD install court (RIM-signed themes/media; carrier apps plausibly CTPC/RBA-signed — matches the three-key court)

**The pre-OS splash (BB logo on black) is fixed in the boot chain** (BootROM/OSBL content — not carrier-mutable). Carrier branding starts one screen later, from theme/VSM content.

**Runtime carrier layer:** service books + IT policies provisioned over the network per SIM/carrier relationship (OTA channel).

**Vendor ID itself:** factory-set device property (NV storage) — the _vendorID conditionals read it from the unit, not the SIM.

### 11.2 VSM — the carrier-branding blob (format decoded, corpus acquired)

**Source:** archive.org item `mfi-multi-loader-2.0.1.3` → VSM.7z (2,236 carrier-variant blobs, recon/mml/VSM/) + VSMToolkit.html (2026 analyzer/editor by Ann Nguyễn — the working reference parser).

**Layout** (per toolkit's `analyzeVsmByPngAnchors`):

1. **Header TLV region** — TLVs {u16 tag, u16 len} (per-file LE/BE, auto-detected); **Vendor ID = tag 0x0001, len 2**; text splash TLVs 0x0010 ("Welcome / Bienvenue" carrier greeting), 0x0110 (long boot thank-you text), 0x0210 (carrier name) — confirmed in VSM-04790-001 (Rogers AT&T)
2. **PNG boot logos** — standalone PNGs (magic-scanned `89 50 4E 47 …` … IEND `AE 42 60 82`), each preceded by a 2–4 B length field. These are the carrier boot-screen images (the "Vodafone logo")
3. **Footer/signature region** after the last PNG

**Editing model:** `padPngToExactLength` + CRC32 — images swappable in-place if padded to the original slot length.

**Vendor-ID registry** (full table in VSMToolkit.html; highlights): 100 T-Mobile US · 101 Cingular · 102 AT&T · 103 Nextel · 104 Sprint · 105 Verizon · 107 Rogers · 109 Bell · 114 T-Mobile DE/AT · 118/120/124/130/132/133/137/138/139/143/148/152/153/161/166/167/168/176/188/194/195/197/198/199/222/238/247 = **the Vodafone family cluster** · 119 Orange FR · 123 T-Mobile UK · 125 O2 UK · 126 Telus · 129 Telefonica ES · 204 China Mobile. Cross-referenced against ALX `_vendorID` conditionals (§11.1).

**Distribution:** VSM written at factory/final-assembly (the MEP flash tier in MML: HHFiles/MEP + HHFiles/VSM path).

### 11.3 MEP — the SIM-lock file (format decoded)

Plaintext INI, 474 B (MEP-04103-001, the universal default). `[General]` MepFileID (16 bytes hex-space), then five lock categories — **[Network] [NetworkSubset] [ServiceProvider] [Corporate] [SIM]** — each `{Activated, Enabled, Entries, Retries, PasswordLength=16}`. All-zeros = fully unlocked; that is the "universal unlock MEP" MML flashed (via GRSNVLib, §10.2). Carrier locks = nonzero categories with entry counts/retry budgets; the unlock-code space is the MEP password per category.

## 12. Qualcomm DIAG / DM tier (the mask-ROM route)

**What it is:** the MSM8655's built-in diagnostics monitor (DM) — Qualcomm's
vendor protocol served by the baseband silicon itself. Publicly documented
across two decades of QCDM/QXDM/QPST tooling; RIM's own factory stack is
built on it (RIMRadioDriver.dll wraps **QLIB** — Qualcomm's diag library;
RIMRadioCOM/RIM.NETRadio/DmProtocol layer the calibration vocabulary on top).

**Framing (public spec + tonight's proof):** `0x7E`-SLIP frames, `0x7D ^0x20`
escapes, CRC-16 X.25-family (init FFFF, final-XOR; the SAME codec family as
the OSBL link decoded in §2 — one CRC implementation serves both worlds).
Payload = `{diag_code u8, params…}`; replies echo the code.

**Endpoint candidates:** the 0x0001 device exposes TWO bulk pairs
({0x01/0x81} + {0x02/0x82}, both vendor-class FF/01/FF) — the DM channel is
a prime candidate for the unused pair; at 0x8004 the composite's modem/
serial interface (RimSerial "RIM Modem") is the classic DM COM.

**What RIM's own tools did through it (corpus evidence, RIMRadioCOM strings):**
radio calibration (AFC, gain offsets, power ramp factors, RxCompensation,
IQ balancing, DVGA/LNA/IM2 offsets), NV-file read/write, GPS + BT firmware
version + BT MAC read/write, **flash test reads (FLASHTEST_SPANSION_*)**,
**"bootrom hw version table"** — RIM queried the BOOTROM HW VERSION via
radio commands: the DM path sees bootrom-adjacent data by design.
GRSNVLib rides it for NV ops (WriteNV, ESN, MSL/OTKSL retrieval);
DmProtocol adds network-mode cal and SPC-gated provisioning.

**What we can do with it on the 9900 (ranked):**
1. **Dump the mask ROM** — the DMSS memory-access commands (public QCDM
   set) read silicon memory; on the single-die MSM8655 the bootrom region
   is in the diag address space. Success = the bootrom binary as a file =
   the entire data-phase parser decompiled = the transfer solved at the
   source.
2. **NV read/write** — direct NV-item access bypassing GRSNV's algebra:
   read the lock items, the ESN, provisioning; the unlock/MEP story
   without the ESN derivation.
3. **Flash reads** (FLASHTEST family) — raw NOR reads = firmware backups
   without the JL channel.
4. **FTM/test-mode ops** — radio test states, GPIO, burst control.
5. **Event/log streams** — runtime introspection.

**Gates:** some NV/diag ops are SPC-gated (the service-programming code —
on BB7 typically the ESN-derived MSL family per GRSNV); memory ops may
require FTM/test-mode entry. Probe order: DIAG_VER (0x00) presence →
status → memory probe at a known VA (the OSBL descriptor 0x40000178 as
oracle) → bootrom region sweep.

**Status (first live round):** DIAG_VER probed on every bulk pair at 0x0001
(bare, post-handshake state unknown) and 0x0004 — TX dead or silent on all.
**Discovery at 0x0004:** the no-battery state exposes TWO interfaces — the
vendor pairs PLUS **interface 1 = USB Mass Storage (class 08/06/50, EP
0x03/0x83)**; macOS claims it but no media/LUN mounts in this state (empty
until further boot). The composite 0x8004 (battery in) remains the prime
DM/MSC candidate — QLIB's COM lived there — and carries the JL repair in
the same session.

### 12.1 Repair-channel verdict (live-proven, tonight)

The 507 recovery JVM's JL put tier, fully mapped end-to-end:
- Session: select(RIM_JavaLoader→sock) → open-socket → hello(0x65) →
  SET_UNKNOWN1(0x64) — every step proven; USB d.reset() frees the slot
  for a fresh select on the same boot (0x72 acks but does NOT reboot).
- Put open: TWO-WRITE form (jlcmd(0x67,unk,4) then jldata(BE-u32 total));
  unk=1 valid, unk=0 ignored, unk=2 valid ONLY without a prior record.
- Chunks: TWO-WRITE form (jlcmd(0x68,0,len) then jldata(data)) — the
  single-frame/concatenated forms stall or double-count.
- **Window: exactly 4×2040=8,160B accepted; 5th chunk guards (0,4);
  append-across-sessions REFUSED (unk=2 open dead with existing record);
  stalls still count bytes (re-send double-counts → guard).**
- A 1,420B single-chunk put completes to verdict 0x64 (install accepted).

**Consequence: net_rim_cldc (72,492B) cannot be installed via JL at 507 —
the recovery heap window is hard. The JL repair door is CLOSED with proof.**
Remaining repair paths: (a) Windows host running RIM's own flash stack
(Loader.exe/MML know the bootrom data-phase format); (b) any capture or
source of the bootrom data-phase frame format (avenue 5, trace authors);
(c) mask-ROM dump (needs its own route: DIAG at full-OS composite, OSBL
download-mode window 0x100E — never observed sustained).

### 12.2 SOFTWARE-ONLY BOOTROM ENTRY (live-proven tonight — battery era over)

The no-battery-pull bootrom recipe (user challenge: "the real firmware repair
won't ask you to pull battery" — correct):
1. At 0x8004: raw ctl SetMode(0x07, `"RIM-RAMLoader\0\0\0\1"` padded 16) on
   EP 0x02 (reply 09ff echo = noted), then raw ctl(0x03) reboot — ack `04`.
2. Catch the warm 0x0001 at ~2s (poll ≤0.05s). It SERVES control (the plain
   ctl(0x03) without the RAMLoader arming gives a transitional dead window —
   the arming is the missing ingredient RIM's own tools use).
3. Flow: SetMode("RIM-BootLoader"+01, mode=0xFF first frame) → ack 08;
   re-setmode when already in mode → 09 (harmless, proceed). Then 0x0A →
   `..0100`, wait 0x13 `00000c0013..`, startSend raw-16, read the 768B info.
   FRAME FORM: first frame mode=0xFF; battery-window sessions also accepted
   mode=1/seq=0 for every frame — when in doubt use 0xFF for the first
   setmode, then mode=01.
4. Transfer state reached EVERY time by software. Full info burst saved to
   scratch `info-full.bin` for decode (the bootrom's transfer parameters).
5. **Remaining wall (unchanged): first 2,048B raw write accepted; second
   write wedges the parser; no credit packet arrives on 0x82 (8s+ waits).
   The mask-ROM data-phase pacing is the last mile.** Back-to-back
   no-read writes and credit-wait pacing both fail the same way.
