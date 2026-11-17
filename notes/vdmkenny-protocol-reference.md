# BBOS7 Flash & USB Protocol Reference

**Device:** BlackBerry Bold 9900 (Qualcomm MSM8655, ARMv7-A, BBOS 7.0.0.585), PIN 0x842E1329, VID 0x0FCA.
**Sources:** RIM binaries (BBCFPCOM.dll, Loader.exe-2012, javaloader.exe, Jvm.dll, BbDevMgr, RimUsb.sys, GRSNVLibCOM.dll, RIMRadioDriver.dll, loader images), device OSBL (initial image, base 0x40000000), MML 2.0.1.3 package, OSS references (Sachesi, CODExtract, VSMToolkit).
**Status legend:** ✅ live-verified · 🔓 decompile-verified · 📖 OSS-verified · ❓ open

---

## 1. Device states and endpoints

| PID | State | Endpoints | Serves |
|---|---|---|---|
| 0x0001 | BootROM wait | 2 bulk pairs {0x01/0x81, 0x02/0x82}, class FF/01/FF, maxpacket 64 | raw control tier on 0x02/0x82 |
| 0x0004 | No-battery applet (bootrom firmware) | 2 bulk pairs + interface 1 MSC (08/06/50, EP 0x03/0x83) | persistent; control serving not observed |
| 0x100E | OSBL loader-wait | — | transient (~seconds); never observed sustained |
| 0x8004 | JVM / 507 recovery | 4 bulk pairs 0x01–0x04/0x81–0x84 (maxpacket 512) + interface 1 MSC | SB channel world; raw control frames also accepted on EP 0x02 |
| 0x8008/A/B | Flash modes | — | never entered |

### 1.1 State transitions

- **Software entry to a serving bootrom window** ✅: at 0x8004 write raw ctl SetMode(0x07, `"RIM-RAMLoader\0\0\0\1"` padded 16) to EP 0x02 (reply `09ff`+name echo), then raw ctl(0x03) (reply `04`). Warm 0x0001 appears ~2 s later and serves the control tier. ctl(0x03) without the SetMode arming yields a transitional 0x0001 (~9.5 s) that does not serve.
- ctl(0x03) at 0x8004 on EP 0x02 is the working reboot command (`04` reply). EP 0x01 rejects writes at 0x8004.
- Battery-boot: 0x0001 window at t+2.8–3.3 s serves control (poll ≤0.1 s).
- 0x72 CLOSE_AND_RESET over JL: ack `64000200`, no reboot. Not a cycle mechanism.
- **Wedged 0x0001** (after malformed data write): enumeration persists, all writes time out. No software recovery (USB reset, clear_halt, reconfigure, alternate endpoints all fail). USB replug re-enumerates but does not reboot the RAMLoader persona. Recovery: battery pull.

### 1.2 Frame formats (cross-verified host+device)

| Format | Layout | Tier |
|---|---|---|
| Control | `[u16 type=0][u16 size][u8 cmd][u8 mode][u16 pktid][data]` | BootROM control (📖 Sachesi ✅) |
| F-frame | `[crc u32][total u32][seq u16][cmd u16][fields]`, crc reflected-complement over total..end | serial sendrecv (BBCFPCOM FUN_1002c760/1002d4e0) 🔓 |
| RTAS | `[u16 total][u8 cmd][u8 seq][payload][u32 crc32]` | BootImage tier (FUN_10039090) = OSBL send path 0x40018fcc 🔓 |
| SB | `[u16 socket][u16 size=len+8][u8 cmd][u8 target][u8 unk][u8 seq][data]` | composite 0x8004 (BbDevMgr 0x411c9b) 🔓✅ |
| SLIP/X.25 | `7E …escaped payload… CRC 7E`; escapes 0x7D^0x20; CRC-16/X.25 (table @0x400f7d60, init FFFF, final-XOR, residue 0xF0B8) | OSBL download loop 🔓 |

**Drain rule (all tiers):** the device interleaves async packets (0x13 seq-sync, 0x0b socket-close) with replies; a full unread IN queue blocks OUT processing. Drain before every write.

---

## 2. BootROM control protocol (0x0001)

One control session per enumeration. First frame of a session carries mode=0xFF; after SetMode succeeds, frames carry mode=01 (stale-mode frames are silently discarded). Re-sending 0x0A after READY wedges the session.

| cmd | name | reply | notes |
|---|---|---|---|
| 0x01 | Ping | 0x02 | wedges some flows on 9900 |
| 0x03 | Reboot | 0x04 | 📖✅ |
| 0x05 | GetVariable | 0x06 | var 2 = device info (PIN, build, HW IDs) 📖 |
| 0x07 | SetMode | 0x08 / 0x09 | 16-B mode string + `\x01`. Modes: `RIM REINIT`, `RIM-BootLoader`, `RIM-RAMLoader`, `RIM UPL`, `RIM-BootNUKE`. 0x09 = failure or already-in-mode (proceed) ✅ |
| 0x0A | GetPasswordInfo | 0x10 (none set) / 0x0E challenge | 8-B reply `0000080010010200` = READY, no password ✅ |
| 0x0B | LoadTransferredData | 0x0C / 0x0D | commits+runs everything streamed since startSend; empty load → clean 0x0C + reboot ✅ |
| 0x0F | SendPassword | 0x10 | SHA-512 iterated challenge 📖 |
| 0x11 | (unknown) | `00000c000000010011010300` | params 01 03; modulates transfer window; does not open data phase ✅ |
| 0x13 | ReadyForDataTransfer (device→host) | — | must be read; flow signal ✅ |

### 2.1 Password flow (when a password is set) 📖✅

SendPass ×2, each must reply 0x10. 0x0A → 0x0E challenge: challenge @payload+4 (4 B), salt @payload+12 (8 B), iterations LE32 @payload+20. `state = password bytes`; loop count 0..iterations−1: `state = SHA512(LE32(count) + salt + state)`; at count == iterations−1 prepend the 4-B challenge, reset count = −1, run the loop once more. Final = `00 00 40 00` + state (68 B) → 0x0F.

### 2.2 Upload flow

1. SetMode(`RIM-BootLoader`)
2. password flow (skipped when 0x0A returns the 8-B no-password reply)
3. device sends 0x13 (`00000c0013 0100 00000000`)
4. `startSend` = 16 raw bytes `01 00 10 00 7b 09 2b 96 0c 00 00 00 00 00 01 f0`, RAW bulk write on EP 0x02, no frame header
5. device sends one 768-B info reply — read all of it
6. image bytes on EP 0x02
7. 0x0B → 0x0C → image runs

### 2.3 Info block (768 B, scratch info-full.bin)

- u16 LE header: `{1, 756, 5364, 62704, 752, 0, 0, 0xff01}` — semantics undetermined
- strings: `RIM BlackBerry Device`, `ec_agent`, `Jul  7 2011`, `14:26:50`
- region/entry table
- command/parameter registry at 0x0c8: header {cmd, size} pairs (01→0x13, 02→0xa6, 03→0x02, 04→0x06, 07→0x01, 0x0b→0x01, 0x3b→0x02, 0x41→0x01, 0x43→0x06, 0x49→0x05, 0x51→0x01); 12 parameter records id 0x0c1d–0x0c26; three 0x0c23 records with access masks 0x0fffffff / 0xffffff20 / 0xffffff40 over the 0x4000xxxx window; checksum 0x92be564a @0x0f4. No 0xFFFE0000 entry — the bootrom does not register its own image in the handshake.
- trailing 12 B = appended 0x13 control frame
- OS version field 0x07001204 = the hardware/OS-line field (NOT a build number; "7.0.0.1204" was a mislabel). ID 0xf4f014f4; protocol 6; flags 0x80000000
- The bootrom's agent persona uses the OSBL's ec_agent descriptor template (OSBL copy at VA 0x40000178: {version fields, u32 0x1cc, ptr 0x40000320, ptr 0x4000031c, checksum 0x49acf230, `ec_agent\0`, `Mar 10 2012`, `17:44:15`, `RIM BlackBerry Device`})

### 2.4 Data phase — SOLVED (stage-1 framing; source: BB10 capture analysis, seeschwein/bb10-autoloader-protocol, adapted) ✅

startSend (type-1, len-0x10) is the stage-1 setup frame; the 768-B info is its framed reply. The data phase = stage-1 frames:

```
01 00 | total u16 | crc32 u32 | body_len u32 | seq u16 | cmd u8 | dir u8 | payload
crc32    = zlib.crc32(frame[8:])
body_len = total - 4
dir      = 0xF0 host, 0xFF device
```

- Per block: 3-byte announcement `00 08 00`, then cmd-04 write-memory
  `build_s1(seq, 0x04, 0xF0, <II addr, len> + data)` — 2,048-B frames =
  24-B header + 2,024 B data; addr advances by 0x7E8 (2,024).
- Device reply per block: 24-B stage-1 response (cmd echo, dir FF,
  status field 0x15...) + 12-B type-13 counter
  `00000c0013 01 00 <counter u32>` (counter = seq+1).
- Full stream verified: 176,688 B / 88 blocks (87 full + one 564-B tail) in
  <1 s at BASE=0x40000000, every block acked. startSend = stage-1 cmd 01
  (hello/setup); the 756-B info = its cmd-01/dir-FF reply.
- Response payloads: every cmd-04 block ack and cmd-0A verify =
  `{u32 0x15, u32 0x80000007}`; cmd-05 execute (bare, {BASE},
  {BASE,BASE}) = `{u32 0x15, u32 0x80000008}`. Status family matches the
  RTAS pattern (§3.1). No jump on any 0x05 form; the session stays alive
  and counters keep advancing.
- Registry 0x0c23 records decode as write-range masks: [0x00000000..0x0FFFFFFF],
  [0x20xxxxxx], [0x40000000..0x4FFFFFFF] — BASE 0x40000000 and 0x01000000
  are both within registered ranges.
- BB10 capture order (seeschwein) sends setup commands before the data
  blocks: cmd 0x0B (setup) → cmd 0x09 {addr u32, size u32} → cmd 0x0D
  (block size, reply 0x7FC) → cmd-04 blocks. The BBOS7 runs skipped
  0x0B/0x09/0x0D entirely — the candidate reason execute returns status 8.
- Loader tail (loader-9900-2012.bin): RIMOSSA1 manifest with 128-B RSA
  blocks; shared CRC-family value 0xD7C82D1F (the MFI-21968-001 factory
  image header carries 0xD7A82D1F — same family, different data).
- BB10 open question (their docs): a stage-0 cmd-0x0F authorization
  (4-B prefix + 64-B blob, sourced from the autoloader package) precedes
  the loader; no BBOS7 equivalent identified yet.
- **Full observed BBOS7 sequence (verified live):** control flow →
  startSend → info → s1 cmd 0x0B → s1 cmd 0x09 {base,size} → s1 cmd 0x0D →
  88 cmd-04 blocks → s1 cmd 0x0A verify (**status 6**) → s1 cmd 0x05
  {entry u32} (**status 6, accepted**). Post-accept: bootrom control tier
  and stage-1 both dead; device drops off the bus on USB reset and boots
  the normal chain (0x8004/507). Loader vector table confirms linked base
  0x40000000 (entry = base+0; 0xD7D32D1F CRC-family value at vector 1).
- Post-execute enumeration state: bulk pipes dead (all TX timeout);
  vendor control requests ANSWER — 0xC0/0xA5 (wIndex 1) → 2 B `20 00`;
  0xC0/0xA8 → 5 B `0b 00 01 01 02`; 0x40/0xAC (wValue 0xBFBF) → accepted
  empty; 0xAB/0xAE stall. Same request family as the BB10 capture's
  profile-A bootrom queries. Loader entry disassembly (capstone): fully
  self-sufficient — sets svc mode, own stack (0x400304C0+0x2000), has a
  load-address self-check (passes at 0x40000000), runs 9 init calls then
  an idle loop. No register dependencies; a jump should run it.
- startSend payload `7b092b96…` behaves as a fixed magic, not a BB10-style
  session nonce: a random nonce yields a 36-B info (vs 768 B with the
  magic) yet the full flow still runs to accepted execute. Fresh-nonce
  runs change reply shape only.
- The info {cmd→size} registry = this tier's command set: cmd 01 (0x13),
  02 (0xa6 = 166 B — auth-shaped, never sent; payload source = factory
  package, not derivable), 03 (0x02), 04 (0x06), 07 (0x01), 0b (0x01),
  3b (0x02), 41 (0x01), 43 (0x06), 49 (0x05), 51 (0x01).
  Remaining variants: (a) RAMLoader persona does NOT serve ctl 0x0A
  (noreply; different command set — its entry sequence unknown; startSend
  direct untested on a live RAMLoader window); (b) BB10-style cmd-0x0F
  auth blob before execute; (c) alternate loader images from the 55-image
  family (the 2012 Loader.exe image may expect a host runtime context).

---

## 3. Loader-era tiers

### 3.1 RTAS / BootImage

Reply classification by tag byte (frame byte 2): 0x1F timeout (retry ≤3, sleep 300) · 0x0F CRC error · 0x2E security failure · 0x2D no RTAS · 0xB5 bugdisp log · 0xD0 Connected-to-BootImage · 0xC8 flash-ID · 0xC9 MemCfgTable · 0x15+04 not supported.

Commands (FUN_10039090 first arg): 0xB1 GET_FLASH_ID · 0xD9 GET_MEMCFGTABLE · 0xB2/0xD1/0xD2/0xD3/0xD8/0xE1 = SVN/OS/Kernel/Installer/DSP-OS/App metrics.

Handshake: rate config (FUN_10030eb0, +0x28 ladder, 1382400-bps class) → send/recv loop → tag 0xD0.

F-frame reply pattern: cmd = request+0xF000, status 6 / 0x80000000; retry status −0x7ffffff9.

### 3.2 F-frame commands (serial/COM world) 🔓

F001 RetrieveBootromMetrics (0x0c) · F002 · F006 PASSWORD · F008 NukeDevice · F009 setup{base,total} · F004 chunk{addr,len,data}, total 0x14+data, chunk 0x100 · F00A verify (0x0c) · F005 execute{base} (0x10). Retry ladder 10×; rate-mismatch string "RAM image load at 1,382,400 bps…".

Carrier on Windows: BBCFPCOM → COM (BbDevMgr usbser) → SB ChannelPackets. On raw USB at 0x0001: raw F-bytes are silently discarded; SLIP-wrapped and SB-wrapped F-frames wedge the pipe (✅).

### 3.3 OSBL download loop (device, 9900 .342, loop @0x40005ef4) 🔓

Command map: 0–4 sub-dispatch (1 = RAM write 24-bit @40006400) · 5 = auth+execute · 6–10 transport ops · 0x0B = password (8-byte compare; static table @0x400f7740 = all-FF) · 0x0E = reboot · 0x0F = RAM write 32-bit · 0x10 = region-registry dump (0x7E-framed; runtime registry via 400173e8/40017410/40017438) · 0x12 = memory read {addr u32 @pkt+1, len u16 @pkt+5; echoes + streams words; response 0x13} · 0x14 (40005b54) · 0x3A (40005988).

SLIP/X.25 link codec 🔓: builder FUN_40005ef4, receiver FUN_40006318, handler FUN_40005b68. Payload `{type, seq, pad, cmd, addr u32 BE, len u32 BE, data}`. cmd 0x02 = validated memory read (range-check FUN_40017278; reply 0x13-report `{0x13, addr BE, len BE, data}`). Handler gated on session-state byte `DAT_400064d0[3] == 2` (the OSBL download-mode persona — active after a bootrom handoff, not at the 0x0001 wait). The state byte is set by the transport layer itself (byte-reader FUN_400058a0: first successful transport read → state 2; state 0 calls a null hook installed at runtime).

Live (✅): at a plain 0x0001 window the codec-exact 16-B read frame `7e000100024000017800000020bea17e` is accepted without wedging but not answered. At a serving RAMLoader-armed window (SetMode+0x0A acked, BootLoader mode) any SLIP frame wedges the control pipe immediately (TX timeout on the first frame; all subsequent frames and 0x0B time out). The SLIP server exists only in the OSBL download-mode persona (post-bootrom-handoff); 0x0001 never serves it in any mode.

Memory-read gates: (1) session flag `*DAT_400064bc` set by 0x0B password success; (2) hardware bit `b8000958 & 1 == 0` (400178fc) — secure-boot fuse shadow; (3) [addr, addr+len) within a runtime-registered region table (0x34-byte entries; count 0x46605580 + entries 0x467557dc zero-filled at boot; whether 0xfffe0000 (bootrom) is ever registered: unknown).

Probe order: 0x0B(ff×8) → 0x10 → 0x12. FD path = CRC-only, no signature verification; OSBL policy getter (9930 `[0x45d32e20]+0x1c`) returning zero skips all download-mode signature checks — one-instruction patch, writable via the FD path itself.

Download re-entry: native download method 0x400061a8; boot trampoline 400e77fc.

### 3.4 OSBL flash commands (RTAS-framed) 🔓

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
| 0xE8 | set item2814 bit4 | arg `[0:4]=8`, handler @40001a84 |
| 0xEF | exit | finish flag → shutdown+spin (400167f8) |
| 0xEE·0xDC·0xE4·0xEB·0xDA·0xAF·0xB3·0xE0 | handoff tail | DA=159a4 op · AF=120d0 · B3=metadata 11ba4 · E0=12428(0) |

### 3.5 SFI container 🔓

- Header magic 0x59AB797D + ARM vectors = initial image (6,816,632 B, 9900)
- Records from 0x68038c: `{u32 dest, u32 len, u16 flags}` + payload + FF pad; 5,637 records; dest bases 46/49/4a/4c/4d/4e/4f/ff (2133/370/1014/28/1043/406/640/3); flags 0x20 data, 0x21 fill
- Tail 17,545,164 B = signed manifest clusters (§6.3)
- Round-trip rebuild verified exact (tools/vdmkenny_sfi_rebuild.py)

### 3.6 RAM-loader library

55 gzip-embedded loaders in Loader.exe-2012 (extraction: zlib wbits 31, trailing-tolerant). ARM vector-table images (`02 00 00 EA`), 55,744–201,264 B. 9900 loader @0x986ae8, 9930 @0x90d9e0 (both byte-identical to standalone copies); near-9930 variant @0x86a4e8 (789-B delta); family variants 0x9247a8/0x96fd38; other-chip 0x6d3918/0x6ea6b0. All carry the 0x2c80–0x2d60 underflow window (§8 E-I).

---

## 4. SB / composite world (0x8004)

SB packet: `[u16 socket][u16 size=len+8][u8 cmd][u8 target][u8 unk][u8 seq][data]`.

Mode arbiter: per-mode named sockets — RIM_JavaLoader 5, RIM_JVMDebug 6, RIM Desktop 7, RIM Bypass 8 (ChannelPacket mode, max 0x3FFC). Select reply 0x08 = granted (socket LE @reply+5); `09ff`+name echo = rejected/locked. At 507 recovery only RIM_JavaLoader exists (no modem/radio/diag channel). Arbitration is per-mode. One JL select per boot; USB d.reset() frees the slot on the same boot. JL select needs the mode table up: settle ≥30 s after enumeration, retry up to 5×.

### 4.1 JavaLoader dispatcher (Jvm.dll FUN_1011fef0) 🔓

0x66 baud · 0x67 install-open (unk, BE-u32 len) · 0x68 chunks/final-verdict · 0x69/0x7B delete-module · 0x6A delete-all · 0x6D handles · 0x7E/0x7D module info · 0x71 device-info · 0x72 CLOSE_AND_RESET · 0x78/0x79 metrics · 0x7C time · 0x82 groups · 0x87 screen-dump · 0x89 RECOVER_FLASH · 0x8A–0x8C OTASL · 0x8D close (0x64 clean / 0x78 reset-required) · 0x8E stack traces · 0x91 factory reset · 0x95 force-pending-updates.

Session: select → open-socket → hello (reply 0x65) → SET_UNKNOWN1 (0x70, two-write, reply 0x64).

### 4.2 Install (put) protocol ✅

- Open: two-write form — jlcmd(sock, 0x67, unk, 4) then jldata(sock, BE-u32 total). unk: 1 = valid; 0 = no reply; 2 = valid only with no prior record this boot.
- Chunks: two-write form — jlcmd(sock, 0x68, 0, len) then jldata(sock, data). Max chunk 0x7F8. Concatenated/single-frame forms stall or double-count.
- Verdicts: `0x64` accept (install + reset) · `0x6F` signature reject · `0x68` header reject · `0x6A` alloc-fail (code_size > 0xFFFF, FUN_10079a10) · `0004` overflow-guard (chunk size + accumulated > declared total).
- Limits (507 recovery JVM): 4×2040 = 8,160 B accepted per record; 5th chunk → 0004 guard. Append across sessions refused (unk=2 open dead with existing record). Stalled chunks are counted; re-sending double-counts. ~2–3 puts per boot; a completed put consumes the session.
- Single-chunk put (1,420 B) completes to verdict 0x64 ✅. net_rim_cldc (72,492 B) exceeds the recovery window — not installable via this channel.

### 4.3 CMM signature court (FUN_10054a40 verdicts, FUN_100574a0 accept chain) 🔓

- Module type must be 8. Policy read FUN_1005a500(h, 0x18, 0x74, &f) requires (f & 8).
- Three verifiers FUN_10052ad0(ctx, mod, KEYID, pubkey, 0x80):
  - KEYID 0x33 → pubkey @Jvm.dll 0x104b6c90 (sha256 80a66afd…)
  - KEYID "RBA" (0x414252) → 0x104b6eb0 (7e7bd0d4…)
  - KEYID "CTPC" (0x43505443) → 0x104b6da0 (ae6f68ae…)
- Third-party fallback FUN_10058720(h, 1, &f) bit 1 = allow-3rd-party-install (IT policy).
- Header sentinels: data_ptr/modinfo_ptr = 0xFFFFFFFF (computed layout); finite wild values rejected.
- Positive-verification-only: empty (0xF5-padded) signature slots fail; no default-accept state.
- Reject string: "no sig from 0x33 or RBA or CTPC and 3rd party app install not allowed".

### 4.4 JVMDebug

Malformed SB 0x00 kills USB for the boot (device keeps running) ✅. Commands need attach ❓.

### 4.5 COD format 📖🔓

COD header: flashid/section/vtable/timestamp/user_version/fieldref/maxtype+reserved/data_section=0xFFFF/module_info=0xFFFF/version/code_size/data_size/flags (RIM parser + live + CODExtract, triple-sourced). COD v5+ = ZIP-wrapped (0x04034B50). Sibling-COD resources {type_ptr, size, data_ptr} u16s into the data segment.

Signature trailer (min 132 B): {u16 type=0x0003, u16 len=0x0084, KEYID u32, RSA-1024 sig 128 B}; larger trailers (300/404/540 B) extend the sig region. Unfilled slots 0xF5-padded.

On-device install route: MIDlet installer accepts JADs with `RIM-COD-URL: file:///SDCard/...` or `file:///store/home/user/...` (local file, no desktop); JAD integrity = RIM-COD-SHA1 per module; gated by the third-party-downloads IT-policy bit.

---

## 5. Host stack

### 5.1 BbDevMgr

COM classes IVSP/IVSPMgr/IVSPConnection. Handshake: SB 0x01 echo (QPC timestamp) → 0x05 attr ladder → 0x1B (version-gated) → BbUsbDevice channel opens. Password: SB 0x0F + 0x44-B HCRYPTKEY blob. Writes via overlapped WriteFile to `\\.\{SetupAPI}\MAIN` + RimUsb ioctls.

Channel auth: 2008 build = one-way decrypt-and-go; modern build = mutual challenge-response ladder CHANNEL_AUTH_{CHALLENGE, CHALLENGE2, RESPONSE, RESPONSE2, RESPONSE_NO_UI, FAILURE, FAILURE2} + IChannelAuthEvents. Ladder states live in two .data descriptor structs (@0x470868, @0x47d408), ATL-runtime-built (no static xrefs).

### 5.2 loaderclient.dll

RPC client only. LoaderRpcConnectionSpec/Result + LoaderRpcVersionCheckOptions marshal a property bag over COM (GUID {c9f38a56-449f-e694-1fd9-c3a6cd76461c}) to the Loader RPC service: connect_device / disconnect_device / connection_type / max_attempts / tries_left / device_pin + version-check properties (upd_msg, imei, bundle_ver, os_ver…). `bootrom_secure` and `connection_no_bootrom` are property NAMES (consumers @100106b0/100108c0/10012330). Reset trigger is server-side.

### 5.3 RimUsb.sys ioctls 🔓

IRP dispatch @0x1fdaa; FILE_DEVICE_UNKNOWN 0x22, functions 6..19, both methods:

| ioctl | function |
|---|---|
| 0x222018 | get device descriptor (ctx+4..+0x14) |
| 0x222020 | read pipe (ctx+0x18 buffer, u16 len clamp) |
| 0x222034 | get string descriptor (wide, langid-aware) |
| 0x222038 | read rx-buffer (ctx+0xb8 ptr / +0xbc len) |
| 0x22203C | get usb-version byte @+0x18+8 ×2 |
| 0x222040 | reset/abort (FUN_00012ae4) |
| 0x222044 | get symbolic link (ctx+0xac) |
| 0x222048 | PASSWORD / channel claim — pool tag "RIMp", password → wide @ctx+0xb0, set-config FUN_00012644, branch on channel byte @+0x18+8 == '2' → FUN_00012858 vs FUN_00013fc8 |
| 0x22204E | channel select guarded by magic 0x55aa1230 @ctx+8; reads [+0x60]+4 |

### 5.4 Loader.exe-2012

39,041 fns. RPC server (LoaderRpcServer::ConnectDevice/DisconnectDevice/SecurityWipe; CLI `/rpcservermode` `/resettofactory`). Connection ladder BuiltIn → ARM → Intel → QNX-ARM (BuiltInConnection @0x4d5c50). connectTimeoutProc @0x4a9fe0: COM worker thread; timeout branch → "device reset" → vtable dispatch [connection+0x14] = the reset wire-command in each connection class. Reports "Bootrom Version: %s (%ssecure)". Caller-flag "Skipping OS Signature verification as requested by caller".

### 5.5 deviceupdate.dll / DeviceManagerProperties.dll / RimSerial.sys

deviceupdate (8,665 fns): IDeviceImpl::initialize/add_transport (hwid, PIN, VendorId via rdm/BbDevMgr), bootrom_metrics reads, IDeviceMonitorImpl::DeviceAttached; update endpoints cs.sl.blackberry.com/cse/ping, Desktop/Download/XML/MediaManager.xml; CE.dll crypto imports. DMP (7,312 fns): BootromMetrics/ModelNames/ImagePath/DebugLogEncoding property tables, diag logging with symbol resolution. RimSerial.sys (147 fns): "RIM Modem" COM-port plumbing, no protocol layer.

### 5.6 fledge simulator

fledge9900.dll: RIM_NO_RTAS / BOOTROM_LINK_ADDRESS / RIM_MSM8K_BOOTROM_BINDING are simulator option flags (cPlatform table); emulation config-gated. BootromVersion site @0x100187ca. Bootrom emulation covers metrics only — no startSend magic, no data phase. 16,412 fns.

---

## 6. Security architecture

### 6.1 Layered gates

1. BootROM (mask ROM): verifies the uploaded loader image; scope ❓. Password gate = SHA-512 challenge; absent on this retail unit ✅.
2. Load layer (BBCFPCOM): address-range check only (device-supplied ranges, table stride 0x2c, +0x1c). No signature.
3. OSBL download mode: FD = CRC-only; policy getter +0x1c zero-skip.
4. CMM install: three-key RSA court + two policy bits (§4.3).
5. Secure flavor: metrics word post-connect (ladder 0x20000/0x30002/0x30005/0x3000b/0x3000e); source ❓; host-side checks skippable.

### 6.2 SFI security envelope

Tail = three signed sections, each with a triple manifest:

| marker | tag | block | algorithm |
|---|---|---|---|
| `RIMOS-ECC-SHA512\0`+pad | OSEH | u32 136 + 136 B sig | ECC over SHA-512 |
| `RIMOS-ECC-SHA256\0`+pad | OSEL | u32 136 + 136 B sig | ECC over SHA-256 |
| `RIMOSSA1` | – | 136 B | RSA over SHA-1 (legacy) |

Section boundaries at tail+8, tail+591,892, tail+17,544,588 (sig section; ELF cluster with real ELFs, e.g. NFC_java.elf with source paths; final cluster). **Device-side enforcement: none** — the SFI initial image contains zero OSEH/OSEL/RIMOSSA1 tags and no tag-parsing code; OSBL verifies nothing; the tiers are host-enforced only. SHA-1/SHA-256/CRC32 sites in the initial image: 0x38fe0, 0xfd1a8, 0x397330, 0x50836c.

### 6.3 CE.dll

AES_CBC/ECB, SHA1/224/256/384/512, TDES_CBC/ECB exports — the layer used by the signature/password/integrity checks above.

---

## 7. Carrier branding & OS customization

### 7.1 ALX conditional packaging

One RIM OS per hardware; carrier content = conditional packages selected by the factory vendor ID (46 ALX manifests). `platform.alx`: `<os series="Dakota">UMTS/rim0x07001204.sfi</os>`; `_vendorID="~100|102"` NOT-condition (`~` prefix, pipe-list). Theme CODs = visible branding (`net_rim_theme_tmobile_BlackBerry7_640x480_b.cod` gated `"123|134|169|170|171|202|250|271"`; att/telekom/china variants). Carrier apps = dedicated ALX+COD pairs (bbcequinttmo vs bbcequintverizon). Media packs self-destruct after load. Install path = the §4.2 court. The pre-OS splash is fixed in the boot chain; carrier branding starts one screen later. Runtime carrier layer = service books + IT policies (OTA). Vendor ID is a factory device property, not SIM-read.

### 7.2 VSM format

2,236 carrier blobs (archive.org item mfi-multi-loader-2.0.1.3 → VSM.7z). Layout: TLV region {u16 tag, u16 len} — vendor ID = tag 0x0001 len 2; text TLVs 0x0010 (splash greeting), 0x0110 (boot thank-you), 0x0210 (carrier name); standalone PNG boot logos (magic-scanned, 2–4 B length prefix); footer/signature region. Images swappable in-place if padded to slot length (CRC32).

Vendor IDs: 100 T-Mobile US · 101 Cingular · 102 AT&T · 103 Nextel · 104 Sprint · 105 Verizon · 107 Rogers · 109 Bell · 114 T-Mobile DE/AT · Vodafone cluster 118/120/124/130/132/133/137/138/139/143/148/152/153/161/166/167/168/176/188/194/195/197/198/199/222/238/247 · 119 Orange FR · 123 T-Mobile UK · 125 O2 UK · 126 Telus · 129 Telefonica ES · 204 China Mobile.

### 7.3 MEP format

Plaintext INI, 474 B (MEP-04103-001 universal default). [General] MepFileID (16 B hex-space); five lock categories [Network] [NetworkSubset] [ServiceProvider] [Corporate] [SIM], each {Activated, Enabled, Entries, Retries, PasswordLength=16}. All-zeros = fully unlocked.

---

## 8. Factory / manufacturing surface

- **MML 2.0.1.3** (853 MB, archive.org): MML.exe (.NET orchestrator), RIM_MFGAUX.dll, BBToolAuth.exe, GRSNVLibCOM.dll, DmProtocolDLL, RIMRadioDriver/COM, MFI/NVD/PRL/MEP libraries, Configuration.xml. Hidden service menu: Shift+Ctrl+Alt+F12.
- **MML operations:** CFP Nuke · Full Erase · Java Wipe · LoadMEP/VSM/NVD/PRL/SVP · Clear MEP · MSL detection · Engineering Screen Unlock. Orchestrates BBCFPCOM + GRSNVLib + BBToolAuth + BerryBits/FactoryOS DBs.
- **Configuration.xml:** RIMSOUTH oracle factory DB · station-32 logging · timeouts (bootrom 40 s, nuke 500 s, idle 30 s) · BSNBlockList.xml RMA blocklist · factory write sequence flags · default MEP-04103-001.
- **BBToolAuth** (842 fns): client-server auth over sockets ("Requesting permission to run tool…"), denial codes, SSPI, registry `Software\Research In Motion\BBToolAuth` (AuthMethod, SavePassword), DecryptBlob. The manufacturing gate is host-side (server permission + registry credentials + BbDevMgr version gate). MML-era unlock = shipping a 2008 one-way BbDevMgr.
- **GRSNVLibCOM** (1,339 fns): ConnectToDevice/ConnectToUsbDevice · GetMSL · GetOTKSL · GetAKEY(+CheckSum) · GetCurrentAnPwd · GetSipPwd · GetPRLVersion · SetESN · WriteNV · WriteGpsAlmDb · SetServerProvider/SetDeviceType/SetRadioOff · PutMslLock · RestoreNV/ValidateNV · UnlockDevice. **MSL/OTKSL/AnPwd are ESN-derived** (algebraic functions of the ESN; SetESN retargets and recomputes).
- **NV-file text format:** `# RIM BLACKBERRY <model> NV File` header; lines `[+/-][0x/$]nnnn[%B/W/D/Q]` (item address + type B/W/D/Q); `NV Field[%d][%d]` indexed; templates for 7250/7130e/8703e/Saturn/Jupiter/Europa.
- **NVD format:** `NvFileFormat=2` + `BBModel = <model> <codename>`; per item `{item#,NAME,T,index?,value(s)+type}`; type suffixes %B/%W/%D/%Q; 8330 NVD (NVD-17520-001) carries 348 named items = the CDMA NV dictionary.
- **DmProtocol:** CAL_NETWORK_MODE_{GSM, CDMA_EVDO, CDMA_ONLY, EVDO_ONLY, GLOBAL, HYBRID_OFF, INVALID}; DMPRTCL_RADIODRIVER_* incl. BAD_SPCMODE (SPC = service programming gate).
- **RIMRadioCOM:** ADC channels (VBATT, THERM, PA_I/V_SENS, HEADSET_DET, MIC*), APP_METRICS, A5_2_Enabled. RIMRadioDriver.dll wraps QLIB (Qualcomm diag library).
- **BBCFPCOM device classes:** CFP_TYPE_{NORMAL, EDW, BRL, PATRIOT, STP, RMA}.

---

## 9. Qualcomm DIAG / DM tier

Protocol: MSM8655 built-in diagnostics monitor; publicly documented (QCDM/QXDM/QPST). Framing = SLIP 0x7E + escapes 0x7D^0x20 + CRC-16 X.25-family (init FFFF, final-XOR) — same codec family as the OSBL link (§3.3). Payload `{diag_code u8, params…}`; replies echo the code. DIAG_VER = 0x00.

Capabilities (RIM corpus + public QCDM set): memory read/write (mask-ROM dump candidate on the single-die MSM8655); NV read/write; flash test reads (FLASHTEST_SPANSION_*); FTM/test-mode ops; event/log streams; "bootrom hw version table" queries (RIMRadioCOM strings).

Gates: SPC on some NV ops (ESN-derived MSL family per GRSNVLib); FTM entry for some memory ops.

Live results ✅: DIAG_VER silent on every bulk pair at 0x0001 and 0x0004 (bare and post-handshake). At 507 recovery (0x8004) no modem/diag channel exists in the SB mode table — the DM channel requires a full OS boot. MSC interface at 0x0004/0x8004: no media populated.

---

## 10. Exploit surface

Consolidated catalogue of every lead (current and historical, including the
loader underflow window and the closed/negative results): **`notes/exploit-leads.md`**.
The entries below are the original working notes; the catalogue is the index.

- **E-A. COD put-parser overflow — proven (destructive).** Declared total (BE u32 @0x67) vs streamed accumulation: guard fires only after the chunk lands; a ~64-KB stream into a ~19-KB allocation corrupted the module store (Error 507). Control redirection unproven; heap layout unknown. Rides the same channel as legitimate installs.
- **E-B. Alloc-cap refusal — proven (negative).** code_size > 0xFFFF → 0x6A (FUN_10079a10). Overflow staging must declare ≤ 0xFFFF.
- **E-C. Signature empty-slot confusion — closed, not exploitable.** Positive-verification-only accept chain; 0xF5-empty trailers fail.
- **E-D. Trailer self-length confusion — hypothesis.** Trailer {u16 len} clamp to file size unproven.
- **E-E. SFI SHA-1 tier — resolved: host-enforced only (§6.2).**
- **E-F. RTAS RAM-image path — open.** Upload primitives decoded; verification scope of the RTAS-loaded image unknown. Cleanest code-exec door if RTAS loads pre-verification.
- **E-G. Bootrom wait-state commit — proven (benign).** 0x0B→0x0C with zero payload leaves the wait state cleanly.
- **E-H. IT-policy third-party bit — known-benign.** FUN_10058720 bit 1 gates unsigned installs (policy, not bug).
- **E-I. Loader underflow window — proven static.** ramloader_parse_stored_components (0x40002af8): persistent-table type-0x24 entries; trailer length bounds reject >0x690, truncate >0x230, never reject 0–3; 0x40002d50 computes len−4 unconditionally → 0–3 wraps to ~4 GB CRC32 over-read. Family-wide (all 55 loaders). Entry: unauthenticated persistent write (E8/F) → len≤3 entry → any F4/F5. Defensive fix: reject len<4.
- **JVMDebug crash primitive** ✅: malformed SB 0x00 kills USB for the boot; phone keeps running.

---

## 11. Gap register

| # | gap | anchor |
|---|---|---|
| 1 | BootROM data-phase pacing/format (one write accepted, second wedges) | mask ROM; no corpus source; fledge metrics-only |
| 2 | OSBL download-mode sustained entry (state byte 2; 0x100E window) | transport install path; 0x400061a8 re-entry |
| 3 | BootROM verify scope of the uploaded loader | mask ROM |
| 4 | DM/DIAG channel availability (needs full-OS boot) | §9 |
| 5 | E8 persistent-write frame layout | OSBL 0x40005ef4 loop |
| 6 | Loader cmd-tail payload semantics (EE/DC/E4/EB/DA/AF/B3/E0) | §3.4 |
| 7 | secure-flavor metrics producer | part-11 trace |
| 8 | BootROM 0x11/0x12 semantics | 0x11 answers `00000c000000010011010300` |
| 9 | JL unhandled dispatcher arms | §4.1 |
| 10 | MFGAUX decode | MML package |

Door-1 counter (resolved): threshold N = 0x400 = 1024 failed boots (flash @0x46613748); hook table runtime-installed (placeholder 0x2 @0x46613758); thunk 0x4005bf38 ([+0x3c] hook on param==0); boot callbacks @0x46605200..21c (8 ptrs). Forced-download-mode by boot interruption is impractical.

### 10.1 Stage-1 tier exploit surface (new, all live-observed)

- **Unauthenticated RAM write primitive**: 34,167 cmd-04 frames (69,152,480 B)
  written to 0x40000000+ in one session, no challenge, retail unit, no
  password set. Write ranges per the info's 0x0c23 masks: [0x00000000..0x0FFFFFFF],
  [0x20xxxxxx], [0x40000000..0x4FFFFFFF]. Bootrom's own image (0xFFFE0000)
  outside the writable masks.
- **Signature gate appears active at execute, not at write**: the RIM-signed
  176-KB loader verifies status 6; the 69-MB SFI verifies status 10
  (different code — format or hash mismatch). Execute refuses (8/5) in both
  cases → jump condition ≠ verify alone; an additional gate exists.
- **Candidate primitives — measured 2026-11-17 (safeprobe, brick-safe)**:
  - cmd-04 declared len 0x1000 w/ 0x400 data → reply `ff 15 .. 03` = the
    range validator rejection (FUN_0001da14 port); session SURVIVES. Write-
    length confusion CLOSED (validated).
  - cmd-04 edge-exact {0x4FFFF000, 0x1000} (ends on last legal byte
    0x4FFFFFFF, no crossing) → SILENT + hard session hang; phone enumerates
    fine. Edge writes kill the session (DoS-class, not a lever, not a brick).
  - seq replay: not reached (session died at edge probe) — still open.
- Post-exec enumeration vendor channel: 0xC0/0xA5 → `20 00`; 0xC0/0xA8(5) →
  `0b 00 01 01 02`; 0xA8(11) → `0b 00 01 01 02 00 01 02 01 02 02`;
  0x40/0xAC accepted. Semantics unknown; BB10 capture shows the same
  request family pre-configuration.

### 2.5 THE LOADER STATE (PID 0x8001) — solved execute, first contact

- **Execute → reattach = THE jump**: after exec ACK at 0x0001, host sends
  SET_CONFIGURATION(0); the RIM loader RENUMERATES as **0x8001** (own USB
  stack, bcdDevice 0x0232, iface FF/01/FF, two bulk pairs 01/81 + 02/82,
  maxpacket 512). The BB10 capture's deconfig-reattach step is the missing
  jump trigger on BBOS7 too.
- Loader persists only while USB stays attached; replug = full reboot.
- **Control tier serves at 0x8001**: setmode 0x07 answered with per-persona
  mode tables — RIM-BootLoader `{...01 02 00}`, RIM-JavaLoader `{...01 01 00}`,
  RIM-RAMLoader long form w/ capability suffix `{01→0x0000 0100, 0000 0001fc}`
  (**write unit 0x1fc = 508 B**, vs bootrom 0x7fc).
- Query cmds answered on fresh pipe: 0x01 → reply cmd 0x02 `0100`;
  0x03 → reply 0x04 `0100`; 0x0B → reply 0x0D (10 B, `ff01000100`).
  Reply cmd = request+1 pattern. First data-carrying cmd (0x04) wedges the
  pipe; vendor OUT 0xAC (wValue 0xBFBF) revives it ONE exchange per reset on
  the bootrom-era enumeration; at 0x8001 the revival is exhausted after ~1
  use — fresh enumeration resets the map.
- DIAG: silent at 0x8001 (pair2 accept-silent, pair1 dead) — closed.
- Loader cmd map (one probe per fresh 0x8001, automated queue):
  cmd 0x02 w/ 166-B zero payload → silent (accepted, no reply) — the
  bootrom-registry auth form does not engage at the loader. cmd 0x0B →
  `0d ff 01 00 01 00` (10 B, reproduced twice). cmd 0x13 → silent.
- Ops facts: the loader enumeration survives battery-out (USB powers the
  phone) but dies on USB detach; **host port reset (USB_PORT_RESET) kills
  the spent loader state and reboots the phone** — the software unwedge,
  no battery or cable pulls. Loader pipe budget: ~1 persona select +
  2 small queries per enumeration; then bulk wedges (claim errors are
  collateral from leaked handles — dispose_resources between cycles).
- ChannelPacket selects (RIM Bypass/JL/SLP/USB/Debug/Loader): all silent at
  0x8001 on EP 0x02 — the loader's channel world (if any) needs a different
  entry. SLIP ladder: silent both pairs at 0x8001 (SLIP is OSBL-era, post-
  handoff).

### 2.6 Loader internals (static decode of loader-9900-2012, commit-grade)

- Command dispatch table @0x4002a2f8: 29 entries (cmd 0x00-0x1C) → handler
  thunks @0x400190d0-0x40019180. ARM mode. **Nearly ALL handlers (incl. the
  default) call 0x4001d9b4("USB Port not set!", 0x2b)** — the generic error
  reply builder. cmd 0x13 → `mov r0,#0; bx lr` (silent no-op; matches live).
  Live `0x0B → 0d ff 01 00 01 00` = the "USB Port not set" error in protocol
  form; live 01→`02 ff 01 00` / 03→`04 ff 01 00` = same error, short form.
  **The entire loader command set is gated on USB-port init.**
- Prior Ghidra analysis named the flash tier: `ramloader_read_storage_block`
  @0x400126bc, `ramloader_cpu_maintenance` @0x40016ec8,
  `ramloader_sd_memory_callback` @0x400085a4 — storage read machinery
  present in the loader.
- **0xAB hunt CLOSED (static)**: full-image search, ARM+Thumb, every ref
  form (cmp imm, literal pools, pc-relative adds, movw/movt) — no bRequest
  0xAB comparison exists in executable code; the byte appears only in data
  tables. The BB10 profile-B AB/AC vendor requests are BB10-loader-only;
  this generation's loader has no such handler. The dispatch table rejects
  are UNCONDITIONAL (default thunk = permanent "USB Port not set!" reply)
  — that table serves a post-load channel tier, not the control frames.
- **The real door at 0x8001**: the loader serves its OWN stage-1 session —
  hello answered with full 756-B info, FRESH session CRC (`91ca2cca`), and
  its RAMLoader-mode reply declared write units of 0x1fc = 508 B. The
  loader is itself a RAM writer: bootrom loads loader → loader loads the
  real image. **Static correction before first live run**: the startSend
  magic `7b092b96` is ABSENT from the loader image (both endiannesses) —
  the loader inherited the block protocol WITHOUT the bootrom's session
  gate. Corrected 0x8001 second-stage sequence: hello → 0x0B → 0x09 setup
  → 0x0D → 508-B blocks → verify → exec — NO startSend step. Evidence:
  live hello answer with own info block; 0x1fc units in mode table; r49
  host-side ramimage classes.

### 2.7 Loader server = RTAS (full-decompile decode, 777 fns @ bb9900-ghidra)

- Main server loop FUN_00010bcc (rel 0x10bcc): waits for **cmd 0xB0** (hello)
  → replies **0xD0 + 4 B**, then emits `D:` + 8 hex digits from the constant
  DAT_000110c8 = 0x0001000F (a loader/device ID, not the PIN — corrected in
  §2.8). The factory RTAS handshake. Our stage-2 attempt used the bootrom
  hello (0x01) — wrong byte; hence silence.
- Command families dispatched (cmd byte at +2 of the request object):
  0xE4-0xEB/0xE1/0xE7 → FUN_00001ef4; 0xF1-0xF6/0xF8-0xFB → FUN_00003264;
  0xC0/0xDC/0xEE/0xF3/0xFD → FUN_000132c4; **0xF7 present in the switch**
  (BB10 flasher WRITE_CHUNK tag family); **0xEF = reply 0xC7 + session end
  → cleanup + reboot path**; 0x0B → 0xD4.
- "USB Port not set!" (0x400193ac) handlers at FUN_00019138/154 belong to a
  different, channel-style tier — NOT the RTAS server. The RTAS server is
  the real door; corpus host tool `tools/vdmkenny_rtas_host.py` already
  speaks the 0xB0/0xD0 entry.
- Range validator FUN_0001da14 loops region table DAT_1df24 (unit DAT_1df2c);
  rejects status 3 — matches the live length-lie probe reply (ff 15 .. 03).
- PageReadEx flash-read strings in-driver (0x129f8 region): flash dump
  verb exists behind the RTAS session.

### 2.8 RTAS frame formats (fully decompile-derived) + live status

**Two frame classes.** Confirmed by independent code reads, not inference.

**(a) COMMAND frames** — used by the RTAS command server:

    {total u16}{cmd u8}{seq u8}{payload}{crc32 u32}     total = len(payload) + 8

- Server loop FUN_00010bcc reads `cmd = *(byte*)(object + 2)` and
  `seq = *(byte*)(object + 3)` — i.e. the received buffer uses this layout.
- Reply builder FUN_00018fcc writes exactly those offsets and computes the
  CRC over the PAYLOAD ONLY (`FUN_00001148(ctx, buf+4, payload_len, 0)`).
- CRC = standard CRC-32: table at 0x40026fc0 (pointer stored at 0x1350),
  seed 0xffffffff (FUN_00001128), step FUN_00001130, final `~crc`
  (FUN_0000125c). Verified byte-exact against the image table and zlib.
- **Hello = `08 00 b0 01 00 00 00 00`** (cmd 0xB0, seq 1, empty payload →
  crc32(b"") = 0). The server loop blocks until a 0xB0 arrives, then replies
  0xD0 with a 4-byte payload from RAM 0x4003002c.
- The 8 hex digits in the hello reply come from DAT_000110c8 = 0x0001000F
  ("0001000F"), emitted as `D:` + 8 hex — a device/loader ID constant, not
  the PIN. (Corrects the §2.7 note.)
- 0x15 = alive (1-byte payload 0x11); 0xD4 = error; 0xEF = session end.

**(b) DATA frames** — the flash layout / image tier, validated by FUN_00000408:

    {u32 magic 0x92be564a}{u32 header word}{TLV {type u8, len u8, payload}}...
    {TLV {0x09, len, crc32}}        crc over all preceding bytes

- Walker FUN_00000528: TLVs start at byte 8, advance by the len byte, stop on
  type 0xFF or len 0. header word: high16 < 2 (port index; low half still open).
- Field vocabulary (from FUN_000004e8/FUN_00000528 call sites): 0x09 = CRC,
  0x18 = base range, 0x19/0x1a = single addr/len, 0x1b/0x1c/0x1f/0x20/0x21/
  0x22/0x24 = (addr,size) pair lists (parser FUN_0001db2c, 50-entry table
  DAT_0001df24), 0x26 = partition entries (sub-type 0/1), 0x29 = extra span,
  0x32 = alternate layout, 0x2b/0x2c/0x31, 0x36, 0x1e/0x25/0x28.
- The 512-byte frames FUN_00012428 reads (FUN_00006db0(channel 0x206c, buf,
  0x200)) and validates with FUN_00000408 are this class.

**Live status:** magic/TLV-framed 0xB0 frames are accepted silently on the
loader's pair 2 (pair 1 does not accept writes). Root cause identified: they
are the wrong frame class for commands, and the old compact attempt carried a
bogus CRC. The corrected hello is queued for the next fresh enumeration.

**Library:** tools/bb9900/ — `crc.py` (the single CRC-32), `usbdev.py`
(device find/log/claim/reset, `EP_OUT/EP_IN`, `Session` base, `log_ev`/
`start_buswatch`), `_s1_frames.py` (stage 0/1/2 framing, capture-derived),
`frames.py` (control frames + personas), `sessions.py` (bootrom/loader state
machines), `rtas.py` (`cmd_frame`/`parse_cmd_frame` commands,
`data_frame`/`parse_data_frame` data tier, `RTASSession`), `status.py` (status
decode over `parse_s1`), `regions.py` (info block + validator tables). CLI:
`bb9900-cli {status,load,loader,rtas}`. Host tools import these; no module
hand-rolls frames or CRC. (The scratch `usbtee.py` is a shim over `usbdev`.)

### 2.9 THE PORT-STATE GATE (why the RTAS server never answers) — decompile-derived

The RTAS server loop FUN_00010bcc polls with FUN_00018ecc and only treats a
packet as a message when the port object (DAT_00018f84) is in state 5:

    uVar5 = FUN_0001a8b4(2,1);                 // USB controller status
    if ((uVar5 & DAT_00018f9c) != 0) {         // a packet arrived
        uVar5 = FUN_0001a8b4(2);               // received length
        *(uint*)(port + 0xc) = uVar5;
        if (desc[2] == uVar5) {                // descriptor len check
            if (*desc == 0) FUN_00018c00();    // run the descriptor engine
            else if (*desc == 2 && *port == 5) return 1;   // -> EVENT 1 (message)
        }
        FUN_00018b60();
    }
    return 0;

State 5 is written in exactly ONE place in the whole image: FUN_00018c00
(the descriptor engine), which the poll calls for every arriving packet.
That engine switches on **byte 1 of the received packet**:

- case 7: compares bytes 2..17 of the packet with "RIM-BootLoader"
  (0x40018fa4) or "RIM-RAMLoader" (0x40018fb4); on a match, port state
  0 -> 1 and it copies 0x19 (25) bytes of the packet.
- case 10: if packet byte 5 == 2 and port state == 1 -> port state = 5,
  i.e. READY.

Consequences (all static, no device needed):
1. The RTAS server cannot receive ANYTHING until the host performs the
   persona handshake followed by the case-10 step. Every frame we have sent,
   in either format, was dropped for this reason alone.
2. The packet must carry the request code at byte 1 and the persona at
   byte 2. Our control-tier frame ({00 00}{len}{cmd}{mode}{00 00}{persona})
   has cmd at byte 4, so the engine reads byte 1 = 0 -> case 0 -> no-op.
   That is why the bulk arm answers (control tier) yet changes nothing.
3. **What is NOT settled statically (honest limits):**
   - The byte the engine switches on (buf1+1) is written by the controller/DMA:
     the only writer of buf1 (0x40101f34) is the hardware, and FUN_000183bc's
     index space (0..0xc register writes) matches the switch's case range.
     No code in the image writes it, so the packet framing cannot be derived
     from the loader alone. Two readings remain open: (a) byte1 = a
     controller/pipe index, (b) byte1 = a descriptor/command type with the
     payload at byte 2.
   - Case 10's payload (packet byte 5 == 2) is host-defined; the loader ships
     no descriptor template (no `19 07 RIM-` sequence anywhere in the image).
   - The host binary holding this logic is the AppLoader Loader.exe
     (13,467,896 B); only its string dump is in the corpus
     (recon/loader_exe_strings.txt lines 52184-52185). The BBOS host binaries
     we do have (Loader.exe 11,077,720 B, loaderclient.dll, RimUsb.sys,
     BbDevMgr.exe) contain no persona strings at all.
   - A control transfer with the bare persona (bRequest 7, data = persona)
     was sent to a spent enumeration and timed out; it was under-derived
     anyway, since the engine reads a type byte the bare persona does not
     supply. Do not repeat it as-is.
4. Static work is therefore EXHAUSTED for this step with the artifacts on
   disk. To close it, obtain one of: the AppLoader Loader.exe (13,467,896 B),
   or a USB capture of a real Loader.exe flash session.

Live status: one derived test of `set_persona_ctrl` (vendor control transfer,
bRequest 7, persona data) on an already-spent 0x8001 enumeration timed out
(EP0 unresponsive after heavy traffic on that pipe) — inconclusive, needs a
fresh enumeration. Library: tools/bb9900/rtas.py `set_persona_ctrl`.

### 2.10 Host-side RTAS/CFP implementation IS on disk (corpus) — search error corrected

The persona strings are stored **UTF-16** in RIM's host binaries. Every earlier
"no persona strings in any RIM host binary" result (incl. session10 note) was an
ASCII-only search and is WRONG. With UTF-16 included, the personas appear in
Loader.exe, BBCFPCOM.dll, 9900mfi.exe.

- **Loader.exe (11,077,720 B, host-download/, Data1.cab, apploader/):**
  - personas in .rdata: `RIM UPL` 0x940f7c, `RIM-BootNUKE` 0x940f9c,
    `RIM-RAMLoader` 0x940fb8, `RIM-BootLoader` 0x940fd4 (+ `patriot` 0x940f8c).
  - mode switch at 0x5b6610: switch on mode 0..4, each case pushes a persona into
    a SetMode virtual call. Logs: "Attempting to open Channel" (0x940ff4),
    "ramimage channel already open" (0x940eb0), "Checking if stuck in ramimage..."
    (0x940f34), "Device in ramimage, attempting to reset by closing channel..."
    (0x940ef4), "RTAS error: 0x%X" (0x940f68).
  - ramimage upload at 0x5d9b80: builds F009 frames
    {u32 ~crc}{u32 total=0x14}{u16 seq}{u16 tag=0xf009}{u32 a}{u32 b} via
    0x5d4160, sends via 0x5d8e30, validates the reply (tag 0xff09, len 6,
    status 0x80000000) — confirms the tier-2 F-frame format already implemented.
  - `COMRTASSupport` / `IRTASSupport` classes; COM server CLSID
    {0379C87F-28BC-4BDF-9744-DAF0C4285BE4}, IID {1C741F3A-5EED-4C67-9EB9-BAE0C5729524}.
  - "USB driver is too old to support RTAS. Upgrade to at least 4.0.1.1." →
    RTAS is implemented in the USB driver; RimUsb.sys we hold is 4.2.0.14 (KMDF
    bulk R/W, rimusbbulkrwr.c) so it qualifies.
- **BBCFPCOM.dll (5,128,192 B, recon/mml/MML-bin + recon/device-day):** implements
  that CLSID; contains the UTF-16 personas (0x1007f684 RAMLoader, 0x1007f6a0
  BootLoader), "RTAS error: 0x%X", "Requesting RTAS permission",
  "UploadRamImage ...", "STP/BRL/EDW ramimage", RamImageFileImage. This is the
  host RTAS/CFP stack.
- **BBToolAuth.exe (143,360 B):** the RTAS permission broker ("RTAS error. See
  BBToolAuth log for details.").

**Consequence:** the host-defined unknowns (the persona packet framing and case
10's payload) are answerable statically from BBCFPCOM.dll — no new artifact needs
to be found or downloaded. Next step: targeted Ghidra analysis of BBCFPCOM.dll
around the persona refs (0x10025c00+) and the RTAS request builder.

### 2.11 Host RTAS/CFP architecture (BBCFPCOM.dll decode, Ghidra 2737 fns)

`OpenChannel(mode)` = FUN_10025c20 in BBCFPCOM.dll:

    log(5, "Attempting to open Channel")
    switch (mode) { 0: L"RIM-BootLoader"; 1: L"RIM-RAMLoader";
                    2: L"RIM-BootNUKE";   3: L"patriot" }
    iVar1 = (*obj->vtbl[0x10])(obj, persona, this+8, &out)   // OpenChannel(persona)
    if (iVar1 < 0) log(1, "RTAS error: 0x%X", this+0x454)
    // failure map: -0x7ffbfffe "Already open"; -0x7ffbffff "Not supported"
    // (mode 0/2 also reset); -0x7ffbfffb "Unexpected transport channel."

Classes in BBCFPCOM.dll (RTTI): `CFP`, `Transport`, `USBDriver`, `USBDriverInternal`,
`SerialDriver`, `Patriot`, `PatriotTransport`, `PatriotSBEPInterface(_Condor/_Falcon/
_Orion)`, `PatriotTMPInterface`, `Bootrom`, `BootromInterface`, `BootImageInterface`,
`RAMBootImage`, `RamImageFileImage`, `OS`, `OSExt`, `App`, `HardwareSpecifics`,
`CIncompatibleRamImageLib`, plus COM `CCFPGRSCOM` (CLSID_CFPGCOM, IID__ICFPEvents).

The connect path CoCreates a COM object and calls **`BBDevMgr::Advise()`** (string
0x1007f828), so the chain is: BBCFPCOM (CFP) -> BbDevMgr (device manager COM) ->
RimUsb.sys (KMDF bulk transport) -> device. BBCFPCOM also carries Sentinel-dongle
(`\\.\SntnlUsb`, IOCTLs 0x170002/0x220000/0x22001c) and serial (`Serial: ReadFile`)
transports — those DeviceIoControl sites are NOT the BlackBerry path.

RTAS itself is a driver capability ("USB driver is too old to support RTAS.
Upgrade to at least 4.0.1.1."; "USB driver does not support RTAS"), i.e. the
persona/RTAS handshake is performed below BbDevMgr. Host-side class map done;
the remaining step is mapping BbDevMgr -> RimUsb.sys IOCTLs to the wire form
(BbDevMgr.exe and RimUsb.sys are both on disk, 372 KB and 64 KB).

### 2.12 RIM "Control Channel" protocol (host BbDevMgr.exe) + channel error codes

BbDevMgr.exe (372,736 B) implements the device-manager channel layer. Message
layout, from FUN_00410649 (ACK/NAK handler) and the receive dispatch
FUN_00411c16..FUN_00411d9f:

    +0x00 u8  status        0x09 = NAK, anything else = ACK
    +0x01 u8  channel       used downstream as the channel handle
    +0x02 u16 total length  (bounds-checked 8..0x4000)
    +0x04 u8  message type  (dispatch switch)
    +0x14 ...  payload      (length = total - 0x18 -> 0x14 header + 4-byte trailer)
    trailer 4 bytes         (candidate CRC-32; NOT yet read)

Message types (receive dispatch): 0 CODE_REJECT, 1 ECHO_REQUEST, 2 ECHO_REPLY,
4 RESET_REPLY, 5 INFO_REQUEST. Send path also uses 0xffff0003 (RESET_REPLY) and
0xffff0004. Lifecycle strings in the binary: OPEN_REQUEST, OPEN ACK, OPEN NAK,
INFO_REQUEST/INFO_REPLY, ECHO_REQUEST/ECHO_REPLY, RESET_REPLY, CODE_REJECT,
DEVICE_FAILURE, TERM_REQUEST, EVENT_CHANNEL_CONNECT, QUEUEDEAD.

**Channel error codes** — the 6-entry table at 0x443110 read out of the image is
`0x80040000 .. 0x80040005` (a NAK carries an index into it; index >= 6 ->
0x80044005 "Unexpected transport channel."). Two meanings are verified from
Loader.exe's ramimage-upload branch targets:

    0x80040001 -> "ramimage channel not supported!"   (0x5b690a, push 0x940e90)
    0x80040002 -> "ramimage channel already open"     (0x5b6903, push 0x940eb0)

These are the codes a channel open returns, i.e. the host's OpenChannel(persona)
result. Library: tools/bb9900/channel.py (build/parse/NAK_CODE_TABLE/err_text).

**Driver interface:** DeviceIoControl against RimUsb.sys uses 0x222044
(GET_DRIVER_KEY, out "USB\\"+key) and 0x222048 (SET_DRIVER_KEY, in = devnode/
parent string); registry key SYSTEM\CurrentControlSet\Services\RimUsb\Parameters.

**OPEN_REQUEST = message type 7** (verified: the open-request path tests
`byte [msg+4] == 7` and requires the u16 length at +2 to be >= 0x18, BbDevMgr
0x411a2d). The OPEN ACK/NAK path (0x411e30) requires length >= 0x1a, memcmp's a
16-byte block at +4 against the pending channel's stored name (chan+0x14), and
compares byte +3 with chan+0x28.

**Channel events** (dispatcher BbDevMgr 0x405f9e..0x406101):
0x20003 EVENT_NOTIFY_CHANNEL, 0x20004 EVENT_CHANNEL_CONNECT,
0x20005 EVENT_CHANNEL_CLOSE, 0x20006 EVENT_NOTIFY_QUEUEDEAD,
0x30000 EVENT_TRIGGER_READ (plus EVENT_DATA_IN/OUT, EVENT_CALLBACK_*).

**More error codes:** 0x80040006 = channel open timeout (set on "Got a timeout
on channel %ls"); 0x80004004 = "ControlChannel::OpenChannel failed, aborting
open"; the open path is also gated by a flag ("CtrlChan: OpenChannel failed:
allowOpenChannelReqs = FALSE").

Still open: the trailer contents, byte +1 semantics, and how the 16-byte channel
name at +4 relates to the type byte in the same slot.

### 2.13 (SUPERSEDED by 2.16) — SET_DESCRIPTOR reading was wrong

The reading below came from Ghidra's C, where the engine's buffer pointer is
typed `undefined4 *`, so `puVar3 + 2` is byte offset 8, not 2. The ARM shows the
engine parses OUR control frame (cmd at +4, data at +8) — see 2.16. Kept only to
record that the SET_DESCRIPTOR conclusion was wrong and why.

FUN_00019414 in the loader is the USB setup-packet dispatcher:
`switch (*(ushort *)(pkt + 2) >> 8)` = descriptor type, with wIndex at +4 and
wLength at +6 — the standard 8-byte setup packet. Its cases: 1 device, 2 config,
3 string, 6, and **7 = a vendor descriptor type**. wLength is clamped
(`if (wLength < len) len = wLength`) and zero-length responses are dropped.

That fixes the reading of the port engine (FUN_00018c00): its buffer is
`{bmRequestType, bRequest, data...}`, so the switch on buf1+1 is the **bRequest**
and the persona compare at buf1+2 is **data[0]**. bRequest 7 = SET_DESCRIPTOR.

Therefore the handshake that flips the loader's port to state 5 (the only state
in which the RTAS server polls) is a **standard USB SET_DESCRIPTOR (bRequest 7)
control transfer whose data stage begins with the 16-byte persona string**
("RIM-RAMLoader\0\0\0" / "RIM-BootLoader\0\0"). macOS never issues
SET_DESCRIPTOR, which is precisely why the port stays at state 0 and every RTAS
frame is dropped, whatever its format.

Our earlier `set_persona_ctrl` test (vendor control transfer, bRequest 7, data =
the persona) was therefore the right form and failed only because it ran on a
spent enumeration where EP0 no longer answers. Next live step: on a fresh
enumeration send SET_DESCRIPTOR(bRequest 7, data = persona) first, then the 0xB0
command frame.

### 2.14 Exploit-surface notes (survey, not exploits)

Device side:
- The persona gate is an unauthenticated 16-byte memcmp — knowing the string is
  the entire requirement to reach the loader's RTAS server. No signature, no
  challenge. This is the door, and it is knowledge-gated, not crypto-gated.
- The OPEN_REQUEST channel name is likewise memcmp'd (16 bytes at +4).
- The TLV walker (FUN_00000528) advances by the length byte and stops on type
  0xFF/len 0 with no end-of-buffer check; FUN_00000fe8 does bound it
  (`offset < 0x201`), so the walk is contained there.
- The image-descriptor parser (FUN_0001db2c) bounds its 50-entry table
  (`< 0x33`) and the layout parser rejects out-of-range spans — both checked.
- FUN_00019414 clamps every descriptor response to wLength — no over-read.

Host side (Windows):
- RimUsb.sys IOCTL surface (device type 0x22): 0x220408, 0x22040c, 0x220414,
  0x220420, 0x220424, 0x222018, 0x222040, 0x222044 — **all METHOD_BUFFERED**
  (no METHOD_NEITHER), so no obvious dispatch-method memory-safety bug; all
  FILE_ANY_ACCESS, i.e. any local user who can open the device handle can drive
  it.
- BBCFPCOM/BBToolAuth expose the CFP/RTAS COM objects (CLSID
  0379C87F-28BC-4BDF-9744-DAF0C4285BE4) to any local user; the "RTAS permission"
  step is a host-side authorization gate (BBToolAuth), not a device-side check.

### 2.15 RimUsb.sys IOCTL dispatch (full) + device->host trust surface

FUN_0001fdaa is the whole dispatch (param_5 = IOCTL). Complete surface, all
METHOD_BUFFERED / FILE_ANY_ACCESS:

    0x222018  device info out (>= 0x12), copies ctx+4..+0x14
    0x222020  copy stored buffer, len = min(user_len, ctx+0x18[2])
    0x222034  name/len query (FUN_000130e6)
    0x222038  copy stored buffer, user_len must be >= ctx+0xbc
    0x22203c  one byte*2 out (>= 4)
    0x222040  FUN_00012ae4
    0x222044  GET_DRIVER_KEY (RtlInitUnicodeString(ctx+0xac) + FUN_000124f4)
    0x222048  SET_DRIVER_KEY: pool 'RIMp' of in_len*2+2, ANSI->wide copy bounded
              by in_len with a NUL inside the allocation — no overflow
    0x22204e  requires magic **0x55aa1230** in a device-reported structure, then
              branches on a length read FROM THE DEVICE: < 8 -> err, >= 0x8001 ->
              err, > 0x3ff -> FUN_00014654, else returns 8 bytes (ctx+0xe8)
    0x222050  gated on ctx+0x8b, calls DAT_0001e2bc(ctx+0x8c)
    0x222054  returns byte(ctx+0x25)+1

**No control-transfer IOCTL exists** — RimUsb.sys is bulk transport plus key/info
storage. It never issues SET_DESCRIPTOR, so the persona handshake is not driven
from this driver (candidate: the Windows USB stack on the host's behalf, or a
path not yet located).

**Exploit direction (device -> host).** The driver trusts lengths and a magic
(0x55aa1230) taken from structures the DEVICE reports, then uses them for its
own buffer handling (0x22204e path: length drives a branch and a buffer
operation). Since this project controls the device firmware, a crafted
device-reported structure is a plausible device->host kernel surface — the
classic malicious-USB-device direction, and the one we are uniquely positioned
to drive. All other paths check lengths before copying and size allocations from
the same length, so the dispatch itself is otherwise clean.

### 2.16 THE GATE, DEFINITIVELY: two control frames (ARM-verified)

FUN_00018c00 disassembled (ARM, loader image):
`ldrb r0, [r6, #4]` -> switch on **byte 4** of the received buffer, jump table of
20 entries (`cmp r0, #0x14; addlo pc, pc, r0, lsl #2`). Our control frame is
`{00 00}{len u16}{cmd}{mode}{00 00}{data}` -> cmd at +4, mode at +5, data at +8.

- **cmd 7** (case 7 @0x18d2c): `add r0, r6, #8` + `mov r2, #0x10` +
  memcmp against `RIM-BootLoader` then `RIM-RAMLoader`. On match with port
  state 0: response `{len 0x31}{type 08}{byte5 02}{byte6 01}`, copies 0x19 bytes,
  and `strb r5, [r7]` -> **port state = 1**.
- **cmd 0x0A** (case 10 @0x18dcc): `ldrb r0, [r6, #5]; cmp r0, #2` (the mode
  byte) and port state == 1 -> `mov r0,#5; strb r0,[r7]` -> **port state = 5**,
  response len 8, type 0x10.

Port state 5 is the only state in which the RTAS server (FUN_00010bcc) polls, so
the handshake is exactly:

    control_frame(0x07, "RIM-RAMLoader\0\0\0")   -> state 1, reply 0x31/type08
    control_frame(0x0A, b"", mode=2)               -> state 5, reply 8/type 0x10
    then the RTAS command frame (0xB0 hello = 08 00 b0 01 00 00 00 00)

Cross-checks that confirm this: case 7 copies exactly 0x19 = 25 bytes = the
length of the cmd-7 frame; case 10 replies with exactly 8 bytes = the length of
the cmd-0x0A frame; the arm replies we captured live are literally these two
responses (`0000310008020100...` = case 7, and type 09 = case 7's
"already in state 1" error when a second arm was sent). Our earlier arms set
state 1 correctly — we simply never sent the cmd-0x0A mode-2 frame.

Library: `bb9900/sessions.py` `LoaderSession.open_rtas_port(persona, mode=2)`.

### 2.17 THE FRAME CLASS (why the gate worked and the hello was ignored)

The port poll FUN_00018ecc reads the received packet's byte 0 as a CLASS:

    if (*(u16 *)(buf + 2) == received_len) {          // length field must match
        if (buf[0] == 0) FUN_00018c00();               // CONTROL class -> engine
        else if (buf[0] == 2 && port_state == 5) return 1;   // MESSAGE class -> server
    }

- Class 0 (control): routed to the descriptor engine, which switches on byte 4.
  The gate frames (`{00 00}{len}{cmd}{mode}{00 00}{data}`) are this class — which
  is exactly why cmd 7 / cmd 0x0A worked live (both replies matched the ARM).
- Class 2 (message): routed to the RTAS server loop, which reads cmd at
  object+2 where object = buf+2 = `{total u16}{cmd}{seq}{payload}{crc}` — the same
  layout the reply builder FUN_00018fcc writes. Hence **an RTAS command must be
  sent as `{02 00}{total u16}{cmd}{seq}{payload}{crc32}`** with `total` = the
  whole packet length (the poll compares buf[2..3] against the received length).

Our hello carried byte 0 = 0x00, so every hello we ever sent was delivered to the
descriptor engine (which has no case for it) and silently discarded — the
long-standing "silence at the loader" is fully explained by this one byte.

Library: `bb9900/rtas.py` `message_frame(cmd, seq, payload)` (wire form) and
`cmd_frame` (inner/object form); `RTASSession.send(..., wire=True)` sends the wire
form by default. Hello on the wire = `02 00 0a 00 b0 01 00 00 00 00`.

### 2.18 The loader's own command surface (engine, class 0) + a disclosure primitive

Dispatch table decoded from the ARM (`ldrb r0,[r6,#4]; cmp r0,#0x14; addlo pc,pc,r0,lsl#2`
at 0x40018c0c, table at 0x40018c38, 20 entries):

| cmd | target | what it does |
|-----|--------|--------------|
| 0x01 | 0x18c88 | copy 0x4000 from RX to TX, reply type 0x0a, len = port[0xc] |
| 0x03 | 0x18ca4 | same copy, reply type 04, sends + calls 0x18b3c |
| 0x05 | 0x18ccc | copies 8 bytes of the frame, requires frame u16@+0x0a == 1, then memcpy 0x14 bytes from 0x19a70's return into TX+0xc (device id block) |
| 0x07 | 0x18d2c | persona compare -> port state 1 (the gate, step 1) |
| 0x0A | 0x18dcc | mode@+5 == 2 -> port state 5 (the gate, step 2) |
| 0x0B | 0x18e0c | closes the port (state -> 0xc); reply type 0x0c / 0x0d |
| 0x0E/0x10/0x11 | 0x18e78 | ECHO: fixed 0x3ff8 (16376) byte copy RX+4 -> TX+8, reply length = **host frame's u16@+2 + 4**, clamped only at 0x3ffc (16380) |
| others | 0x18ec4 | no-op (pop; bx lr) |

**Disclosure primitive (exploit-relevant):** cmd 0x0E/0x10/0x11 takes the response
length from the host frame while the copy source is the fixed RX buffer. The RX
buffer is ~0x200-0x210 bytes, so the host can request up to ~16 KB and receive
loader RAM adjacent to the RX buffer (0x40101f34 onward). The case body contains
**no port-state check**, so it is reachable at port state 0 — before the gate, with
no authentication of any kind. Frame: `{00 00}{len u16}{0E}{..}` with len up to
0x3ff8. Not yet exercised live.

Note also: no engine case takes a host-supplied *address*; the only host-influenced
length is the echo's reply length (clamped). The gate itself is a plain 16-byte
string compare with no signature or password.

### 2.19 Image-descriptor (data tier) trust surface

FUN_0001db2c parses host TLVs (0x1c, 0x22, 0x1b, 0x1f, 0x24, ...) into a 50-entry
(address,size) table (DAT_0001df24, count at DAT_0001df28). It first verifies the
frame CRC (TLV 0x09 via FUN_00001128/1148/125c) and the table is capped at 50
entries, so there is no blind corruption and no table overflow. The addresses and
sizes themselves are copied from host data **without validation**. The write path
consults them through FUN_0001da14 (rejects a range not covered by the host
descriptor -> error 0xCE) and FUN_0001daf8 (range check against a fixed region
DAT_0001df30 + *DAT_0001df34). Open question: whether that fixed region confines
programming to flash, i.e. whether a host descriptor naming RAM addresses would be
accepted by the program path.

### 2.20 The message frame is DERIVED, not guessed (proof chain)

The wire layout is fixed by the code, and the gate frames prove it live:

1. FUN_00018ecc (the poll) tests `*(u16 *)(buf + 2) == <received length>` where
   buf = _DAT_00018fa0 (0x40101f34). Our gate frame `0000 1900 07ff 0000 ...` has
   bytes 2..3 = 0x0019 = 25 = its own packet length, and the test passed (the engine
   ran). So bytes 2..3 of the *host* frame are that field.
2. The engine FUN_00018c00 then read the command at buf+4 and matched case 7 with
   the persona at buf+8 — i.e. the host frame's bytes 4 and 8.
3. Both can only be true if buf IS the raw received frame, byte for byte. Therefore
   buf[0] is the host's byte 0, and the poll's `buf[0] == 2` test means the host
   sets class 2 for a message and 0 for a control/engine frame.
4. The server FUN_00010bcc reads cmd at `*DAT_000110c0 + 2` and seq at +3. That
   slot (0x400302d8) is never written by any code in the image (the literal
   0x400302d8 occurs exactly once, in the data word itself), so the stack fills it
   at runtime with a pointer to the message object = frame + 2 = `{len u16}{cmd}{seq}`.
   Hence cmd sits at wire +4 and seq at wire +5.

So the message frame is `{02 00}{total u16}{cmd}{seq}{payload}{crc32}` with total =
the whole packet length — every byte of it derived from the poll and the server.

Server behaviour on receipt (FUN_00010bcc): waits for poll event 1 with cmd == 0xB0,
then immediately replies FUN_00018fcc(0xD0, <seq from frame+5>, 4, DAT_000110c4) where
DAT_000110c4 = 0x4003002c, and appends "D:" + 8 hex digits built from
DAT_000110c8 = 0x0001000F. **No CRC or length validation of the incoming message.**

Poll preconditions (also static): FUN_00019244(0x20) must be non-zero (else a fatal
path), then FUN_00019244(1) must be non-zero (bit 0 of the status word *DAT_000193d0),
else the poll returns 0 without ever looking at channel 2. That status word is read
only (line 21530) and written by no code in the image — it is stack/hardware fed,
like the RX buffer. FUN_00018b60 re-arms the RX buffer (channel 2, 0x4000) after each
packet.

Remaining unknown is therefore runtime state only — the port state at the instant a
message arrives — not the frame. That is what the armed run tests: gate, then wait
for the loader's own 0x13 ready frame, then the message-class hello.

### 2.21 The hello is a STAGE-2 frame (tag 0x00B0) — from PROTOCOL.md, not inferred

`bb10-autoloader-protocol/docs/PROTOCOL.md` (verified there against a full capture of a
successful flash) defines three framings distinguished by the first u16:

    stage 0  Bootrom    00 00 | len u16 | type u8 | flag u8 | b6 u8 | seq u8 | payload
    stage 1  RAM loader 01 00 | len u16 | crc32 u32 | body_len u32 | seq u16 | cmd u8 | dir u8 | payload
    stage 2  flasher    02 00 | len u16 | body_len u16 | tag u16 | payload | crc32 u32
                         crc32 = zlib.crc32(frame[4:-4]), body_len = len - 4

PROTOCOL.md lists the observed stage-2 host request tags: `0x00F7` (data write),
`0x00DF` (device ack), `0x00C8` (device read reply), and command tags
`b0, b4, b2, bd, bf, cb, d3, d8, d9, de, e1, e9, ee` — **`b0` is the hello**.
Tags are a single byte in the low half; direction is not encoded in a stage-2 tag.

That closes the loop with the loader's own code:
- the port poll (FUN_00018ecc) routes `buf[0] == 0` to the descriptor engine and
  `buf[0] == 2 && port_state == 5` to the RTAS server — i.e. stage-0 and stage-2 frames;
- the server (FUN_00010bcc) reads the command at object+2, which for a stage-2 frame is
  frame+6 = the tag's low byte, and immediately replies FUN_00018fcc(0xD0, ...) — the
  device's tag `0x00D0` for a `0x00B0` request.

So the hello on the wire is `02 00 0c 00 08 00 b0 00 <crc32>` (12 bytes).

Validation: `build_s2_chunk(0, data)` reproduces PROTOCOL.md's captured data-write frame
byte-for-byte (`02 00 00 40 fc 3f f7 00`, 16,384 bytes), which is the same builder used
for the hello. Library: `rtas.tag(cmd)` + `_s1_frames.build_s2`; `RTASSession.send`
now sends the stage-2 framing by default.

Note: the earlier class-2 attempt used a hand-invented layout
(`02 00 | 0a 00 | b0 01 | 0000 0000`) — wrong length, `body_len` where the tag belongs,
no CRC — so the stack dropped it and the server never saw it.

**This also answers open question 4 in PROTOCOL.md** ("Stage 2 command tags: disassemble
the loader and find its dispatch table"): the loader's stage-2 dispatch is the server loop
FUN_00010bcc (cmd 0xB0 -> 0xD0, then the "D:" + 8 hex identity string, no CRC or length
validation of the incoming message), and stage-0 frames are handled by the descriptor
engine FUN_00018c00 whose 20-case table is recorded in 2.18.

### 2.22 RTAS SESSION OPEN — the hello is answered (live, 2026-11-17 15:34:49)

First successful RTAS exchange. Wire trace (EP02 out / EP82 in):

    15:34:49.373 >> 25B  00 00 19 00 07 ff 00 00 "RIM-RAMLoader" 00 00 00 01   stage-0, cmd 7
    15:34:49.376 << 49B  00 00 31 00 08 02 01 00 <persona...>                  case 7 -> port state 1
    15:34:49.376 >>  8B  00 00 08 00 0a 02 00 00                               stage-0, cmd 0x0A mode 2
    15:34:49.377 <<  8B  00 00 08 00 10 02 01 00                               case 10 -> port state 5
    15:34:49.377 << 12B  00 00 0c 00 13 02 00 00 00 00 00 00                   device's 0x13 ready frame
    15:34:49.939 >> 12B  02 00 0c 00 08 00 b0 00 4b 59 35 00                   stage-2 hello, tag 0x00B0
    15:34:49.941 << 16B  02 00 10 00 0c 00 d0 00 ff ff ff ff ea f6 08 fe      stage-2 reply, tag 0x00D0

The reply is exactly what the disassembly predicted: the server (FUN_00010bcc) answers a
cmd 0xB0 message with FUN_00018fcc(0xD0, seq, 4, DAT_000110c4) where DAT_000110c4 =
0x4003002c, so the 4-byte payload is device RAM content (here `ff ff ff ff`) and the
device's tag is 0x00D0 for our 0x00B0.

Sequence that works, in order (all three writes in one enumeration):
1. stage-0 cmd 7 + `RIM-RAMLoader` persona  -> port state 1
2. stage-0 cmd 0x0A with mode byte 2        -> port state 5
3. wait for the device's own 0x13 frame     (it arrives right after step 2)
4. stage-2 frame, tag 0x00B0                -> reply tag 0x00D0

Library: `LoaderSession.open_rtas_port()` then `RTASSession.hello()`; replies are parsed
with `_s1_frames.parse_s2` (stage-2 framing), falling back to the inner layout.

Open now that the channel is live: the other stage-2 tags PROTOCOL.md lists as unmapped
(`b4, b2, bd, bf, cb, d3, d8, d9, de, e1, e9, ee`) plus the RTAS commands
(0xB1 flash id, 0x15 alive, 0xEF end). Each is one frame with a logged reply.

### 2.23 The loader's full command dispatch (from the decompile, no device needed)

FUN_00010bcc after the hello: the main loop reads the command at object+2 and dispatches.
This maps **every** tag PROTOCOL.md listed as unknown (`b4, b2, bd, bf, cb, d3, d8, d9,
de, e1, e9, ee`) and answers its open question 4.

| command | handler |
|---|---|
| 0xB0 | hello, handled before the loop: reply tag 0xD0 + 4 bytes from RAM 0x4003002c |
| 0xAF, 0xB3, 0xDA, 0xE0, 0xE8 | FUN_0000287c(cmd, obj, DAT_000110cc, &local_3c, len) |
| 0xB1, 0xB2, 0xB4, 0xB5, 0xB7, 0xBD, 0xBF, 0xD1, 0xD2, 0xD3, 0xD8, 0xD9, 0xDB, 0xE1, 0xE7, 0xEA, 0xEC, 0xED | FUN_000021e8(cmd, obj, len) |
| 0xC0, 0xDC, 0xEE, 0xF3, 0xFD | FUN_000132c4(cmd, obj, len, &local_28) |
| 0xE4, 0xE5, 0xE6, 0xEB | FUN_00001ef4(cmd, obj, DAT_000110cc, len) |
| 0xF1, 0xF2, 0xF4, 0xF5, 0xF6 | FUN_00003264(cmd, obj, len) |
| 0xEF | END: replies cmd 0xC7 with no payload and sets the shutdown flag local_3c = 1 |
| everything else | generic ack: reply cmd 0x15 with a 1-byte payload 4 |

Handler notes (first pass):
- FUN_00003264 case 0xF1 calls FUN_00000c7c then **FUN_0001db2c** — the image-descriptor
  (TLV) parser from 2.19. So 0xF1 is the descriptor/upload setup path.
- FUN_00001ef4 case 0xE4 writes a constant (DAT_000021cc) to the caller's buffer: a get.
- FUN_0000287c case 0xDA stores a byte and calls FUN_000159a4; case 0xAF calls
  FUN_000120d0 with a u32 from the message and replies cmd 0x29.
- FUN_000132c4 case 0xEE bounds-checks a length from the message against 0x24 before use.
- FUN_000021e8 is the large worker (0x1c8 bytes of stack); it backs the widest tag range.

Also in the loop: FUN_000130f8 non-zero sends cmd 0x15 (alive), and if it returns 0xB it
sends cmd 0xD4 (error) instead; the poll returning 3 also sends 0x15 with payload 0x11.

Everything above is read from the decompile — no device traffic required. Live probing is
now only needed to confirm a specific handler's behaviour, not to discover the mapping.

### 2.24 Handler semantics + the flash-write path (static)

FUN_000132c4 (tags 0xC0, 0xDC, 0xEE, 0xF3, 0xFD):
- **0xEE** begin/erase on a range: address at msg+2, length = `*(u32*)(msg+0x12) * *DAT_0001370c`
  when `*msg >= 0x24`; validated with FUN_0001dacc against the descriptor, then
  FUN_00012cd8 / FUN_00012d74; replies tag 0xDE with a 4-byte status (1).
- **0xDC** checksum a range: FUN_0001da14 validates (addr = msg+2, count = msg+4), then walks
  the range accumulating with **FUN_00001148 — the same CRC routine the frame validator uses**;
  replies tag 0xCC with the 4-byte CRC.
- **0xFD** stage data: `*DAT_000136fc = *(u32*)(msg+2)` records the target address; copies
  `*msg - 0x10` bytes from msg+6 into the staging buffer, guarded by
  `(offset + len) < 0x80001` (bounded, no overflow); range-checked with FUN_0001dacc; then
  calls **FUN_0001323c** (flush) and FUN_000131a8.
- **0xC0** reset/abort (reply tag 6, sets a flag, FUN_000030d8).
- **0xF3** get, replies tag 0xF4 with 4 bytes.

FUN_00003264 (tags 0xF1, 0xF2, 0xF4, 0xF5, 0xF6):
- **0xF1 / 0xF2 / 0xF6** all call **FUN_0001db2c — the TLV descriptor parser** (2.19), i.e. they
  install the host-supplied (address,size) table. Replies 0xF6 / 0xF5 / 0xF9 with 4 bytes.
- **0xF5** table read: index at msg+4 checked against the table size (`< *puVar6`), then a
  68-byte reply. Bounded.
- **0xF4** replies tag 0xF7 with 8 bytes. **0xF3** returns without replying.

FUN_00001ef4 (0xE4, 0xE5, 0xE6, 0xEB) calls FUN_0001da14 (range check) + FUN_00025f20 (memcpy):
the validated-range read path. FUN_000021e8 (the widest tag range) reads **only** the seq byte
(msg+3) and memsets locals — a status/info gatherer, not a write primitive.
FUN_0000287c (0xAF, 0xB3, 0xDA, 0xE0, 0xE8) calls FUN_00012428 (the channel read).

**The flash write**: FUN_0001323c at 0x4001323c flushes the staging buffer to the flash window:

    0x40013270  ldr r1, [pc, #0x48]   ; 0x41100000  flash window base
    0x40013274  ldr r0, [pc, #0x38]   ; 0x40071e00  staging buffer (DAT_00013708)
    0x40013278  ldr r2, [r6, #8]      ; length
    0x4001327c  bl  #0x40025da4       ; the write

Key addresses (loader data):
- DAT_00013708 (staging buffer) = **0x40071e00**
- DAT_000136fc (recorded target address slot) = 0x40030078
- DAT_00013710 = **0x41100000**, and DAT_0001df30 = 0x41100000 with
  `*DAT_0001df34 = 0x04000000` -> the fixed region FUN_0001daf8 validates is
  **0x41100000 .. 0x45100000 (64 MB)**.

Exploit notes from this pass:
- **The descriptor is host-supplied and its addresses are never validated** (2.19); every range
  check (FUN_0001da14 / FUN_0001dacc) validates the operation against *that* table. So the host
  chooses which ranges are legal for the erase/checksum/stage operations.
- The flush itself writes to the **fixed** window base 0x41100000, so the destination is
  bounded by the window rather than by the declared address — which is why the recorded target
  address (DAT_000136fc) matters: it is referenced only inside FUN_000132c4 (16584, 16654), so
  whatever consumes it does so through an alias or the flash controller. **Open.**
- Bounds that are enforced: 0xFD staging `(offset+len) < 0x80001`; 0xF5 index `< table size`;
  the 50-entry descriptor cap. No host-length overflow found in these handlers.
- The unauthenticated **0x0E echo** (2.18) remains the cheapest disclosure primitive and needs
  no gate.

### 2.25 JL store repair is NOT reachable at 507 (measured, 2026-11-17)

The 507 on our 9900 came from a codesize-0x1FB0 field mutation: the device allocated
`code_size+0x2C` (8,108 B) while the full 72,492 B was still appended, so ~64 KB landed on
top of module-store bookkeeping. There is no single byte to restore and no pre-corruption
copy of that region exists, so a byte-level write-back is impossible.

The device does carry its own repair path — JL `0x89` RECOVER_FLASH ->
`FUN_1007f5b0()` stack-range check, `FUN_1007f3c0()` corruption check, then
`FUN_1009a7a0 + FUN_100920a0(1)` on corruption. Measured at the 507 recovery state:

    0x71 DEVICE_INFO       -> ok, 40 B: HWID 0x07001204, PIN 0x842E1329 (our 9900)
    0x89 RECOVER_FLASH     -> timeout then resp 0x76   (no session context)
    0x6d GET_MODULE_HANDLES-> resp 0x76                (same)
    0x72 CLOSE_AND_RESET   -> ack 0x64, but no re-enumeration (bus stayed 0x8004)

`0x76` is the documented `param_1 == 0` (no session context) error. So the recovery JVM
serves the JL channel but exposes neither the repair nor the module operations: the repair
needs a booted OS, and the corrupt store is what prevents the boot.

Consequence: the store-repair idea is CLOSED as a repair route. Recovery is a flash-tier
reload (as the earlier notes concluded, now confirmed from the device side). The JL channel
itself works fine at 507 and is still useful for identity/state reads.

### 2.26 Version reality: NO identical firmware on disk (verified 2026-11-17)

The phone runs **7.0.0.585** (build Nov 30 2011). Every 9900 package on disk is newer:

| artifact | module version | evidence |
|---|---|---|
| the phone's own modules (`recon/device-day/net_rim_*.cod`, read off the device pre-507) | **7.0.0.585** | net_rim_cldc.cod 72,492 B, net_rim_os.cod 87,844 B, version string at 0xC6CA/0xCEAA |
| `work/firmware/9900/` (from 9900.msi -> Data1.cab) | **7.1.0.342** | net_rim_os.cod 979,014 B, 13 hits; net_rim_cldc.cod 3,012,188 B |
| `work/firmware/9900-1033/` | **7.1.0.1033** | net_rim_os.cod 980,162 B; net_rim_cldc.cod 3,039,018 B |

`7.0.0.585` occurs 0x in the image; `7.1.0.342` occurs 0x on the phone. Note the SFI itself
carries no module version at all (it does not embed the Java modules; they are siblings in
the installer CAB), so the version must be read from the CODs, not the SFI.

Consequence: flashing either on-disk image is an **upgrade**, not an identical-firmware
repair. Two routes to the stated goal: (a) source the 9900 **7.0.0.585** package and flash
that, or (b) dump the phone's own flash, repair host-side, write back (preserves the build
and the 1020 modules). `Mar 10 2012` inside the image is the 7.1.0.342 *code* build date;
the container/packaging date is 2012-05-08.

Also useful: the module we corrupted is the phone's own **net_rim_cldc.cod, 72,492 B** —
exactly the size appended in the 507 incident — and a pristine 7.0.0.585 copy of it is on
disk at `recon/device-day/net_rim_cldc.cod`.

### 2.27 The CFP sequence, and the host driver that implements it

RIM's CFP is ONE logical command set in TWO wire encodings:

    F-frame (COM/serial)  [u32 ~crc][u32 total][u16 seq][u16 cmd]   cmd = 0xF000|enum / 0xFF00|enum
    RTAS (USB, stage-2)   [u16 total][u8 cmd][u8 seq][payload][u32 ~crc]
                          the cmd byte IS the device loader tag

Recovered from `Loader-2012.exe fcn.005d9b00` (VA 0x5d9b00) and `BBCFPCOM.dll`; the enum
numbering is proven by the name-formatter `BBCFPCOM fcn.1002c1c0` switching on `cmd-0xFF00`
(case 0xFF00 PING .. 0xFF0A WRITE_RAM_VERIFY). Full evidence: `research/cfp-sequence.md`.

Ordered sequence: rate lead (F007, transport-only) -> setup (F009) -> program chunks (F004,
repeated, chunk <= 0x100) -> verify (F00A) -> execute/complete (F005), with reply statuses
0x80000000 ok / 0x80000007 block-done / 0x80000008 accepted / 0x8000000A CRC-or-RSA verify
FAILURE, and a 10x sender retry.

Command <-> device tag, with provenance:

| CFP | device tag | status |
|---|---|---|
| CMD_PING F000 | 0xB0 -> 0xD0 | proven both sides |
| CMD_EXIT F002 | 0xEF -> 0xC7 | proven both sides |
| CMD_WRITE_RAM_VERIFY F00A | 0xDC -> 0xCC + CRC | proven both sides |
| CMD_READ_METRICS F001 | 0xB1/B2/B4/D1/D2/D3/D8/D9/E1 (FUN_000021e8) | proven (numbers) |
| flash dump | 0xE4/0xE5/0xE6/0xEB (validated-range read) | proven (E4/E5/E6) |
| HIS / LAL | 0xDA / 0xB3 | proven |
| CMD_WRITE_RAM F004 | 0xFD (stage -> 0x40071e00 -> flush 0x41100000) | device tag proven, host byte inferred |
| CMD_WRITE_RAM_SETUP F009 | 0xF1/F2/F6 -> FUN_0001db2c (TLV descriptor) | device tag proven, host byte inferred |
| CMD_DEVICE_NUKE F008 | 0xEE (begin/erase -> 0xDE) or a nuke tag | inferred |
| CMD_EXECUTE_RAM F005 | 0xC0 flags 0x40 = COMPLETE/flush | host-verified (device decompile reads 0xC0 as reset/abort; host reading is primary) |
| CMD_CHANGE_BPS F007 | none (transport rate-set) | proven |
| CMD_PASSWORD F006, CMD_FRESHNESS_SEAL F003 | not located | open |

**Implementation:** `tools/bb9900/flash.py` — speaks the RTAS encoding (the live-proven tier):

- `descriptor_frame(ranges)` — data-tier frame `{magic 0x92be564a}{header}{TLV(type,{addr,size})...}{TLV 0x09 = crc32}`,
  the host table that decides which addresses the erase/verify/program steps may touch.
- `erase_payload` / `program_payload` / `verify_payload` / `complete_payload(0x40)`.
- `FlashPlan(ranges, region).steps(image)` — the ordered command list; `frames()` returns the
  wire frames; `run(session, plan, image, dry_run=True)` drives it over an `RTASSession`.
- `dry_run=True` is the default; each step carries its own provenance note so a caller can see
  which steps are host-verified and which are inferred pairings.

Verified: the descriptor frame carries magic 0x92be564a and its TLVs; a 0x4000-byte region
plans as setup -> erase -> 4x program -> complete -> verify -> exit, and the first frame parses
as a stage-2 frame with tag 0xF1.

### 2.28 SFI verification before flashing (implemented)

`tools/bb9900/sfi.py` verifies an image before a single byte is sent. It does NOT reimplement
the record parser: it imports the proven `tools/vdmkenny_sfi_rebuild.py` (byte-identical
round-trip) and adds the container decode + the checks.

Checks, in order:
1. **Structural integrity** — parse + rebuild must be byte-identical. A file that cannot be
   rebuilt exactly is inconsistent, whatever else it says.
2. **Identity** — header magic 0x59ab797d; the model/version field in the first 0x400 bytes
   decoded against a known table (`0x07001204` = 9900 Dakota UMTS, `0x05001204` = 9930 Dakota
   CDMA); the build date; the "RIM BlackBerry Device" string. `verify(path, expect_hwid=...)`
   turns a mismatch into a hard ERROR, so a 9930 image cannot be flashed onto a 9900 by accident.
3. **What it would write** — the record stream coalesced into disjoint (address,size) spans.
   This IS the descriptor the flasher must declare.
4. **Payloads** — component-directory entries (magic 0x5770a1a9): name, size, ELF check, and a
   per-component payload sha256; plus the code/load blocks (0xd7a82d1f) with load address and
   entry point. A component payload that runs past EOF is an ERROR.
5. **Signatures** — the 18 signature records (tags 0xb5a60bfd / 0xc6b71c0e / 0xd7c82d1f) and
   the signer manifests (RIMOS-ECC-SHA512/SHA256, RIMOSSA1, RIMUMP-*) with blob fingerprints.
   Presence and fingerprint only: RIM's SFI keys are not in our corpus, so no signature VERDICT
   is claimed.

Verdict is `ok` / `warn` / `fail`. `flash.FlashPlan.from_sfi(path, expect_hwid=...)` runs the
verification first and refuses to build a plan from a `fail` image (the image's own ranges
become the descriptor). CLI: `bb9900-cli sfi <image> [--expect-hwid 0x07001204] [--json out.json]`,
exit 1 on a failed verification.

Verified output: the 9900 image -> OK, 5,637 records, byte-identical, 15 spans
0x46605190..0xfffe6b88, "9900 (Dakota, UMTS) / build Mar 10 2012", 4 ELF components with
hashes, 2 code/load blocks, 18 signature records + 19 manifests. The 9930 image -> OK,
"9930 (Dakota, CDMA) / build Aug 24 2011", 15 spans from 0x45d04d90. Passing the 9930's field
as `expect_hwid` for the 9900 image is refused.

### 2.29 The exact firmware IS available (A7.0.0.585) - verified live 2026-11-17

The phone runs **A7.0.0.585** (build date Nov 30 2011). Nothing on disk matches (2.26), but the
exact package is downloadable:

    https://archive.lunar-project.org/BlackBerry%20OS/Firmwares/Generic%20Firmwares/
      BlackBerry%C2%AE%20Bold%E2%84%A2%209900%20Smartphone/
      BlackBerry%20Handheld%20Software%20v7.0.0.2406%20(Multilanguage)/
      9900M_PBr7.0.0_rel2406_PL5.0.0.734_A7.0.0.585_Wind.exe

- **A7.0.0.585** = the apps version = the phone's. PL5.0.0.734, bundle rel2406, WIND Mobile
  variant (WIND was one of the carriers that shipped 7.0.0.585).
- Verified live: HTTP 200, 230,432,752 bytes (219.8 MB), `accept-ranges: bytes` (resumable).
- The archive (Lunar Project, miniserve) holds five 9900 releases: v7.0.0.1465 (=A7.0.0.296),
  v7.0.0.2406 (=A7.0.0.585), v7.1.0.1149 (=A7.1.0.342, our on-disk image), v7.1.0.2061
  (=A7.1.0.714), v7.1.0.2807 (=A7.1.0.1033, our other on-disk image). The directory name is the
  PACKAGE/bundle version, not the apps version - check the filename inside, do not infer.

Naming convention: `9900<variant>_PBr<bundle>_PL<platform>_A<apps>_<carrier>.exe`. The apps
version (A...) is the OS version users quote; the bundle (rel...) is what directory listings use.

Caveat: this is a WIND Mobile variant, not necessarily the phone's original carrier variant.
The OS *version* is identical, and carrier differences are service books (not the image), so it
is the identical firmware for our purpose.

Consequence: the "identical firmware" route no longer depends on the dump. Both remain open:
(a) flash this package, (b) dump-and-repair the phone's own flash (preserves the 1020 modules
too). Check the downgrade question (delegated) before flashing anything newer.

### 2.30 ARM-verified wire layouts (corrects the decompile twice)

Ghidra's `undefined4 *` typing shifts field offsets, and it misled us twice (the SET_DESCRIPTOR
mis-reading in 2.13, and the "flags 0x40" reading of 0xC0). Everything below was re-read in ARM
from the loader image (base 0x40000000, file offset = VA - 0x40000000).

**The message object is frame + 4** (the body_len field). Object layout:

| object | size | field |
|--------|------|-------|
| +0  | u16 | body_len (= len - 4) |
| +2  | u16 | tag; the LOW byte is the command |
| +3  | u8  | direction: 0xF0 host request, 0xFF device response |
| +4  | u32 | ADDRESS |
| +8  | u32 | COUNT / length |
| +0xC| u32 | a third word, read by 0xDC |
| +0x24| u32 | alternate length (0xEE, taken when body_len >= 0x24) |

So on the wire the range commands are `{02 00}{len u16}{body_len u16}{tag u16}{addr u32}{count u32}`
- **address at frame offset 8, count at 12**. 0xDC (checksum) and 0xE5 (read) take the IDENTICAL
payload, which is what makes the checksum/read cross-check unambiguous.

Evidence (all from the loader image):
- 0xDC checksum, case at 0x40013308: `ldmib r4,{r0,r5}` -> addr = *(r4+4), count = *(r4+8);
  `bl FUN_0001da14` validates, then the range is walked with FUN_00001148 (the frame CRC).
- 0xE5 read, case at 0x40001fe8: `ldrb r2,[r4,#3]`; `ldmib r4,{r0,ip}`; `bl FUN_0001da14`;
  `ldr r8,[r4,#8]` with the count bounded against 0x4000.
- 0xEE erase, case at 0x400134e0: `ldrh r0,[r4]` (body_len), `cmp r0,#0x24`, then
  `ldrhs r0,[r4,#0x24]` (long-form length) or `ldrlo ip,[r4,#8]`; `ldr r0,[r4,#4]` = addr;
  `bl FUN_0001dacc` validates.
- 0xFD stage, case at 0x4001335c: `ldrh r0,[r4]` then `sub r5,r0,#0x10` (payload length =
  body_len - 0x10); `ldr r0,[r4,#4]` = addr.
- 0xC0, case at 0x4001366c: `ldrb r0,[r4,#3]` then `tst r0,#0x40` - so the "flags 0x40" in the
  decompile is really the DIRECTION byte (0xF0 & 0x40), i.e. it tests "is this a host request".
  Then `bl FUN_000131a8`, and if that returns zero, `bl FUN_0001323c` - the staging flush.

### 2.31 The module store, and why the surgical write is dead

Full evidence trail: `research/store-format.md` (delegated, static only).

**The store is NOT in the OS image.** Both 9900 SFI images contain **0 hits** of the store magic
`0xDA7ABA5E` and **0** of the descriptor magics `0xFFFFDA7A`/`0xFFFFDA7B`. The image's 5,637
records are a **sparse RAM image**: their destinations are RAM load addresses (0x40000000 OSBL,
0x49AD0000 second component, 0xFFFE6100 BootROM), with flags 0x20 copy (x3,956) and 0x21
zero-fill (x1,680) interleaved.

Consequence: **"flash only the damaged range from the pristine image" cannot work.** The correct
bytes do not exist in any file we hold. The store is device-specific runtime state, so the repair
route is a full OS flash (which re-creates the store) - and we hold the exact build (2.29).

**The store format is decoded** - a sector-based JVM flash filesystem (RTTI `VMNandFileSystem` /
`VMBlockFileSystem` / `VMBackingFileSystem`):

- sector header, 0xC bytes: `+0x00 u32 magic 0xDA7ABA5E`, `+0x04 u8 version 2`
- record header, 8 bytes: `u16 size`, `u16 handle`, `u8 f0` (0xFF = end of sector), `u8 f1`,
  `u8 f2`, `u8 f3` (0xFF = uncommitted, 0x00 = committed), then `u32 id` + payload
- module descriptors: id `0xFFFFDA7A` creating / `0xFFFFDA7B` installed, 0x58-byte record
- bookkeeping: per-sector count/used/size/free/base arrays, clean-vs-dirty sectors, a
  clean-reserve sector, and a 0xC-byte handle/dictionary table
- NAND semantics: erased state is 0xFF, commits use a "secure" protocol

**The device's own recovery** (FS `init1`) validates magic and version, marks bad sectors, rebuilds
the record chains and the handle table, and rebuilds the free list and clean reserve. It is
**lossy by design**, which is why a bad enough corruption still ends at 507.

**Correction to an earlier note:** the JL `0x89` chain is NOT the store repair.
`FUN_1007f5b0 -> FUN_1007f3c0 -> FUN_1009a7a0 -> FUN_100920a0` operate on the live JVM's in-RAM
free-region/heap accounting (`VM:LFRAs=%x`), do no flash I/O, and cannot fix a flash store.

**In code:** `tools/bb9900/store.py` - the constants, `scan()`, `iter_records()`, `describe()`
and a self-test (`python3 bb9900/store.py`). It has NOT been run against real flash (no dump
exists), so treat its output as a hypothesis to confirm, not as fact.

### 2.32 Downgrade / anti-rollback: NOT ENFORCED (and a boot-auth finding)

Full evidence: `research/downgrade-check.md` (delegated, static only). Verdict: the BBOS 7
boot/verify chain has **no version floor**. Flashing a newer OS does not close the door on
later flashing 7.0.0.585. Confidence HIGH for everything readable on the device; the only
unreadable element (mask-ROM BootROM) cannot implement a BB10-style dynamic floor anyway,
since there is no counter in flash for it to read.

- **No device-side version comparison exists.** The OSBL's only verifier
  (`boot_authenticate_image` @0x40004414) tests `policy = *(*0x46634248 + 0x1c)`: if 0 it
  returns 1 = ACCEPT WITH NO CRYPTO; otherwise it runs a signature check (RSA-1024/ECC).
  Never a version compare.
- **The verifier has no boot-time caller.** Whole-file ARM `BL` scan:
  `boot_authenticate_image_get_entry` (0x40004140) is called from exactly ONE site,
  0x40006094 = OSBL download **command 5**. The digest/RSA verifier is called from one site
  (inside the auth fn). **A normal boot authenticates nothing.**
- **The RAM loader is CRC-only.** Tag 0xDC = CRC32 over a descriptor-validated range; 0xC0 =
  flush + readback byte-equality. The loader image has **0** occurrences of "version".
- **No counter/floor storage in the SFI.** The tail is signature manifests (format version
  0x10001) only. Host floor strings ("requires OS Version", "will downgrade", "Back-level")
  are absent from the image (0 hits).
- **The host tool is permissive.** `Loader-2012.exe` offers a selectable "Downgrade device
  system applications" / "Back-level" / "Leave system applications unchanged" flow. The only
  hard refusal is "Cannot downgrade bootrom." `allowOSDowngrades=false` exists only in the
  OTA update-server XML, NOT as a device rule. "MCT downgrade" = memory/partition layout, not
  OS version.
- "downgrade"/"rollback" string hits in the binaries are unrelated: RoHC/WPA protocol terms,
  EGL surface rollback, SQLite, an EFS `.efs_private/.rollback/` backup dir, and a symmetric
  flash-FS layout reconcile (`FS: init1(older/newer ...)`).

Could not inspect: the mask-ROM BootROM (0xfffe0000.., undumped) and the Java/OS runtime layer
(the SFI does not embed the CODs).

### 2.32a EXPLOIT LEAD - the boot chain does not authenticate a normal boot

From the same research, and more significant than the downgrade question itself:

1. **No boot-time authentication.** The image verifier has no caller on the normal boot path
   (only OSBL download command 5). Whatever we write to the OS regions is not authenticated at
   boot by the OSBL.
2. **The policy word is the gate.** `policy = *(*0x46634248 + 0x1c)`; policy == 0 -> the
   verifier returns ACCEPT, no crypto. So the question is what sets 0x46634248 and when the
   policy word is 0, which is checkable statically.
3. Together these mean the boot chain is NOT the barrier we assumed for custom OS content.
   Leads to pursue: (a) find the writer(s) of 0x46634248 and the policy word; (b) determine
   whether the download-path authentication can be reached with policy 0; (c) confirm on the
   runtime Java/OS layer, which the SFI does not embed.

### 2.33 The identical firmware is extracted and verified (A7.0.0.585)

Full write-up: `research/585-extraction.md`. Extracted tree:
`work/firmware/9900-585/extracted/` (274 MB, 1762 entries, `SHA256SUMS.txt` all verify).

**This is the phone's own build, confirmed three ways:**

1. The SFI verifies via our own tool as identity **9900 (Dakota, UMTS)** with build date
   **"Nov 30 2011"** - the exact build date the phone reported for its OS (2.26). Not merely
   the same apps version: the same build.
2. **`net_rim_cldc.cod` is BYTE-IDENTICAL to the phone's own module** (72,492 B, sha256
   `ae8aa211...`) - the copy in the installer equals the copy read off the device.
3. `net_rim_os.cod` carries the same version 7.0.0.585 and shares the header and the first
   22,440 bytes, but is 89,884 B against the phone's 87,844 B - a different intra-version
   refresh. Flagged, not resolved; it does not affect the image.

**Extracted:** `UMTS/rim0x07001204.sfi` (67,409,168 B, sha256
`21c600d7670fd6ddc3668ed00cb953da718b32ff3d1584bb95241bb9e8021c9c`), 1,718 Java `.cod`
modules (which the SFI does NOT contain - they travel beside it, confirming 2.26), and 43
`.alx` manifests including `Platform.alx` (which names `UMTS/rim0x07001204.sfi`).

**Verification output:** verdict OK, round-trip byte-identical, 5092 records, 18 signature
records / 19 manifests.

**CORRECTION to 2.28 and to the briefs:** span counts differ per image. 7.1.0.342 -> 15 spans,
7.1.0.1033 -> 16, and **this A7.0.0.585 -> 16**. The "15 spans 0x46605190.." figure quoted in
2.28 belongs to the OTHER 9900 image in `firmware/9900/`. Our 585 image is correct and
unmodified.

**Extraction method (simpler than the previous session's):** the `[0]` InstallShield stream is
proprietary, but the bootstrapper's only job is to decompress it into a normal MSI and hand off
to `msiexec`. Running the .exe under a dedicated Wine prefix with `/s /v"/qn"` drops
`BlackBerry 9900.msi` (231,270,080 B) into Wine's Temp - the full OS, decompressed. Wine's
msiexec then stalls in RIM's InstallScript custom actions (so it never writes Loader Files
itself), but `msiextract` on that MSI yields the whole tree.

### 2.34 The loader tier sustains a full sequence (LIVE, 2026-11-17)

**The "about 3 writes per enumeration" constraint is DEAD - it was a host-side artifact.** One
enumeration carried the gate (2 frames), the hello, the descriptor install AND two range
commands, all answered. Recorded run:

    gate:  25B stage-0 cmd 7 + "RIM-RAMLoader" -> 49B reply (persona echoed)
           8B stage-0 cmd 0x0A mode 2          -> 8B reply (port state 5)
                                                12B device 0x13 ready frame
    hello: stage-2 tag 0x00B0 -> (0xD0, 0, ff ff ff ff)
    desc:  0xF1, 34 B, 2 ranges -> tag 0xF6, payload 01 00 00 00   (status 1 = ACCEPTED)
    range: 0xDC {addr 0x41100000, count 0x1000} -> tag 0xCE, payload 1 byte 0x03
    read:  0xE5 {addr 0x41100000, count 0x1000} -> 1 byte

Readings:

- The 0xF1 reply tag (0xF6) matches this reference exactly, so the descriptor upload path is
  real and our frame reached it.
- **Both range commands returning a ONE-BYTE reply is an error path**: tag 0xCE (not the 0xCC
  this reference predicted) with payload 0x03. The likely cause is the range validator
  rejecting 0x41100000 because our TLV did not register in its table - i.e. the descriptor's
  TLV type/pairing is wrong, NOT the frame. Being settled statically
  (`research/descriptor-format.md`); do not re-probe before reading it.
- The pipe round-trips: 6+ writes in one enumeration with a reply to each.

**The exec step matters.** Plain `exec()` leaves the bootrom unenumerated; `exec_and_reattach()`
(exec + deconfig) is what makes the loader enumerate as 0x8001. Use the reattach - a plain exec
left the device in the 0x0001 state.

### 2.34a Correction to the 0x0001 table (section 1)

The "wedged 0x0001" entry says "USB replug re-enumerates but does not reboot the RAMLoader
persona. Recovery: battery pull." That is TOO STRONG. Observed 2026-11-17: a plain exec() left
the device at 0x0001 with the persona frame unanswered (8 attempts) and a port reset changing
nothing - matching the wedged description - but a USB replug brought the phone back to the
0x8004/507 screen, from which the bootrom cycle then worked normally. A replug was sufficient;
no battery pull was needed. Keep "battery pull" as the fallback, not the requirement.

### 2.35 The message catalogue (deliverable) and what it corrected

`research/message-catalogue.md` (885 lines) + `research/message-catalogue.json`: **55 messages**,
each with name, tier, direction, exact command/tag, field-by-field payload layout, observed hex
with real counts and timestamps, the reply, an evidence level (LIVE / ARM / DECOMPILE / DOC /
INFERRED) and a source citation. Built by parsing traffic.log (145,370 lines, streamed) and every
rtas*.log; every LIVE count is asserted against the parse. The ARM claims were independently
re-verified with capstone and match the skill reference.

Corrections it produced:

- **Stage-1 cmd 0x0D's reply is `{0x15, 0x80000001}`**, live-observed - NOT the `0x7FC` that
  PROTOCOL.md guessed.
- The stage-2 hello reply is 16 bytes (the request is 12).
- The `cmd 0x02` probe frame is a zero-filled 166-byte payload.
- The RAMLoader mode-table reply carries `0x1fc3f` write units, matching the loader's 508-byte
  unit - a useful consistency check.

It also carries the two sections that matter most: everything NEVER SEEN LIVE, and the
only-inferred values with what would confirm each.

**Staleness corrected:** the catalogue snapshotted its logs at 16:21, before that day's successful
run, so its "never seen live" list wrongly includes 0xF1/0xF6, 0xDC/0xCE and 0xE5, all of which
were observed live afterwards (2.34). A correction section was appended to the catalogue itself.

### 2.34b The 1-byte 0x03 reply explained, and a correction

**The 0x03 payload IS the range validator's rejection status.** `tools/bb9900/regions.py`
already documents it: "Loader validator: FUN_0001da14 over region table DAT_0001df24, unit
DAT_0001df2c; rejection status 3." So the 0xDC/0xE5 failures were the VALIDATOR rejecting the
range, not a malformed frame. The same file carries a port of the validator math - entries are
`{u32 base, s32 count}` with bounds `base .. base + (count+1)*unit` - and a BOOTROM_WRITABLE list
of (0x00000000,0x0FFFFFFF), (0x20000000,0x2FFFFFFF), (0x40000000,0x4FFFFFFF). Note 0x41100000 IS
inside that last bootrom window, so the bootrom windows are NOT what the loader validator uses.

**Correction to 2.34.** That section says the descriptor's TLV contents are "the likely cause"
and that the frame is fine. Half right: the VALIDATOR is the cause (status 3), but I then
over-claimed that "the descriptor's TLV was never the issue" - that is NOT established and is
probably wrong.

**Why: the validator's table is RUNTIME, not static.** At VA 0x4001df24 the loader holds the
literal **0x4010ad8c**, and at 0x4001df2c the literal **0x40030054** - both RAM addresses beyond
the 176,688-byte loader image (0x40000000..0x4002b230). The bytes 0x4001df00..0x4001df4c are a
literal pool (0xe12fff1e = bx lr, then 0x4010ad8c, 0x40030460, 0x40030054, 0x41100000, 0x4002802c,
0x40030070, 0x000001cd, 0x07001204, 0x40030464, 0x4003005c, 0x4003046c) and 0x4001df50 onward is
code. Reading those literals as a table produces nonsense (which is what happened here first).

So the region map CANNOT be read statically from the image, and the open question is exactly
**what populates that table** - the host descriptor install (FUN_0001db2c via 0xF1/0xF2/0xF6) or
something else (a device query, a flash probe at init). If the descriptor populates it, the TLV
types/values are the bug and the 0xF1 reply's status 1 only meant "the frame parsed". Being
settled statically (research/descriptor-format.md).

### 2.36 Second full-sequence run, and the flash-ID read is not a flash ID

The sequence ran again end to end (cycle -> exec_and_reattach -> gate -> hello -> descriptor ->
read-only commands), confirming 2.34 is repeatable.

**Negative result:** `rtas.RTASSession.get_flash_id()` (CMD_FLASH_ID, 0xF3) does NOT return a
4-byte flash ID. It returns tag **0xC8** - which the message catalogue classifies as a READ REPLY
- with a large, mostly-zero structure beginning `ff ff ff ff  00 00 01 00  8f b9 01 00` (last word
= 0x0001b98f = 112,527). So either 0xF3 is not a flash-ID getter or its reply is a different
shape than the library assumes. Do not use it as a chip-ID source without settling this.

**Unchanged:** 0xDC and 0xE5 still return the 1-byte 0x03 (the validator's rejection status), as
expected while the descriptor's TLV contents are unfixed.

### 2.37 Write-path semantics settled (ARM), and two corrections to 2.24

Full evidence: `research/write-path-semantics.md` (573 lines). **Two of our earlier readings were
WRONG and are corrected here:**

1. **FUN_00025da4 is `memcmp`** (Thumb, behind `add ip,pc,#1; bx ip` at 0x40025da4), NOT the write.
   Four of its five call sites are ordinary compares. So the "flush" FUN_0001323c is
   `FUN_000126bc(target, 0x41100000)` (read flash -> window) + `memcmp(staging 0x40071e00,
   window 0x41100000, len)` = **a READ-BACK VERIFY**, not a write.
2. **The real program is FUN_000131a8** (0x400131a8) -> FUN_000130f8 -> FUN_00012a64 ->
   FUN_00012574 -> FUN_00014a18; called immediately BEFORE the verify in both the 0xFD and 0xC0
   paths.

Per-question results:

- **0xFD**: data source = obj+0xC (= frame+0x10); data length = `obj+0 - 0x10`; the trailing 4
  bytes are a CRC32 and are NOT programmed. `obj+0` is the total object length. The staging
  `offset` is a RUNNING offset in `*0x40030080` (staging base 0x40071e00, 512 KiB) and is NOT
  derived from the address. Bound is `cmp r1,#0x80000` (512 KiB - corrects 2.24's 0x80001).
  **COUNT (obj+8) = the number of 0xFF pad bytes appended after the data.**
- **Flush trigger**: exactly TWO callers - 0x4001340c (0xFD, only when the pending flag
  0x40030090 is set, after the program) and 0x40013690 (0xC0). Not every 0xFD.
- **Address**: the flash address is the recorded target **0x40030078**, passed into the driver -
  so the declared address IS honoured (this closes the open question in 2.24). The memcmp touches
  only the fixed 0x41100000 window and the fixed 0x40071e00 staging. Flash latch poked:
  `0xb800010c = 1`. No chip-erase exists anywhere in the image.
- **0xEE**: the length multiplier is `*0x40030054` (a RAM global set at runtime, NOT in the
  image - so its numeric value is not statically recoverable). Short form (obj+0 < 0x24): length =
  COUNT (obj+8) -> **use the short form for a plain range erase**. Long form: obj+0x24 x UNIT.
  Erase is a unit/sector erase through the partition-table translator. `obj+0x10 == 3` suppresses
  the erase.
- **0xC0**: gate = `tst dir,#0x40` (the only such test in the image; true for 0xF0 and 0xFF) AND
  caller status == -1. Success = program -> verify -> clear write context -> reply **0x06** ->
  `0x40030024 = 1` -> FUN_000030d8 (reset). **This IS the durability commit.**
- **Ordering**: NO erase-before-program enforcement. The hard precondition is descriptor /
  partition-table coverage (FUN_0001da14, table `0x4010ad8c`, count `0x40030460`) - otherwise
  reply `0xCE` with 1 byte `0x03`, which is exactly what we observe. No per-sector written state;
  only one global pending-staging flag (set by a successful 0xEE).
- **0xEF**: dispatcher case -> reply **0xC7**, sets local_3c=1 so the service loop tears down and
  returns (exit). Send it LAST; required to end cleanly.
- **Tags**: 0xFD -> **0xDF** (overflow 0x11; commit-fail 0x15/0xD4); 0xEE -> **0xDE** payload
  `01 00 00 00`; 0xC0 -> **0x06**; 0xEF -> **0xC7**; range-invalid -> **0xCE** / 1 byte `03`.
  The reference's 0xEE->0xDE and 0xEF->0xC7 are CONFIRMED.

Caveat: the bottom driver core (FUN_0000919c / FUN_0001489c) sits behind a device-ops table and was
not fully reversed; it does not affect the protocol, ordering or tag verdicts.

Reusable artifact: `research/armdis.py` (annotated ARM/Thumb disassembler + desync-immune BL-site
scanner).

### 2.38 Address mapping: no translation exists (independent confirmation)

Full evidence: `research/flash-address-mapping.md` (372 lines, ARM + host decompile).

- **`FUN_00025da4` is `memcmp` - INDEPENDENTLY CONFIRMED.** A second analysis reached the same
  conclusion by a different route (it switches to Thumb via `add ip,pc,#1; bx ip`). The "flush"
  FUN_0001323c reads flash block `*(0x40030078)` into 0x41100000 via FUN_000126bc ("BlockReadEx")
  and memcmps it against staging 0x40071e00. It is a READ-BACK VERIFY. 2.37 stands.
- **There is NO RAM->flash translation in the loader.** The program chain
  FUN_000130f8 -> FUN_00012a64 -> FUN_00012574 -> FUN_00014a18 -> ... programs staging
  0x40071e00+cursor to flash at `*(0x40030078)` = the host's 0xFD address (frame offset 8). So
  **the declared address IS the flash address**. RIM's own host agrees: its flash commands pass
  `RIM_CFP::MemoryRegion.base` straight to FlashProgram (FUN_100313c0) and ERASE_SECTOR
  (FUN_1002ea60). The open question in 2.24 is CLOSED.
- **0x41100000 is a RAM scratch buffer, not an MMIO window.** It is the DESTINATION of flash
  reads, inside the bootrom's writable mask 0x40000000-0x4FFFFFFF; 0x41100000..0x45100000 is the
  read buffer whose pointers FUN_0001daf8 range-checks.
- **F009/F004/F005 = BBCFPCOM's "UploadRamImage"** and carry RAM addresses (base 0x40000000,
  guard "non-DWORD aligned base address"). Those are the RAM-upload path. The FLASH commands are
  the RTAS tags 0xEE/0xFD/0xDC.
- **NEW LEAD on our 0xCE/0x03:** the loader also has a fixed, device-resident **4-entry region
  table at 0x40101e00, built by the flash probe FUN_00013dc0**. That is a DIFFERENT structure from
  the 0x4010ad8c table in 2.37's descriptor work. If the probe has not run, those regions are
  empty and every range is rejected. Under investigation (research/descriptor-followup.md).
- **The partition names -> addresses are NOT statically recoverable.** The loader has zero name
  hits, the corpus copy of PROTOCOL.md is names-only, and RIM's host reads the MCT FROM THE
  DEVICE. So the MCT needs a non-destructive device read. The OS image's own 16 coalesced spans
  (0x467071f1..0xFFFE6100) are concrete and are what the host programs.

**UNRESOLVED TENSION, recorded rather than papered over:** the store research (2.31) found the
image's record destinations are RAM load addresses; this report says the same spans are what the
host programs to flash. Both may be right if a record carries BOTH a load address and a flash
address in different fields. Not settled.

### 2.39 The tooling is complete: 17-verb CLI + library integration

`tools/bb9900-cli.py` rewritten and the library integrated with every settled finding
(1,058 insertions across 5 files: the CLI, flash.py, regions.py, rtas.py, sessions.py).

**Verbs.** Offline (no device): `status`, `sfi`, `store`, `regions`, `plan`. Device read-only:
`probe`, `read`, `checksum`, `descriptor`. WRITE: `erase`, `program`, `complete`, `end`, `flash`.
Plus the existing `load`, `loader`, `rtas`. Exit codes: 0 ok, 1 fail, **3 verification failure**.

**Safety model.** Every write verb defaults to DRY RUN: it prints the exact frame bytes and the
warning "This writes the device's flash", and sends nothing. Actually sending requires BOTH
`--commit` AND `--confirm ADDR:SIZE` matching exactly - verified: `erase 41100000:1000 --commit`
refuses with exit 1 and "Nothing was sent"; a wrong `--confirm` also refuses. Device verbs were
never run and no USB device was opened during this work.

**Independently verified by the parent** (not just self-reported): `--help` exits 0; `sfi` on the
585 image returns verdict OK, round-trip byte-identical, 16 spans, sha256
21c600d7...; `descriptor_frame` still byte-exact against the recipe.

**Library changes:** `regions.loader_region_ok()` rewritten to the ARM bound
`unit*addr + (length-1) <= (limit+1)*unit` with NO base term (base is only a floor) and a unit<=0
guard - the old port was wrong; the two region structures are now documented separately
(descriptor table 0x4010AD8C/0x40030460/0x40030054 writer FUN_0001db2c, vs the fixed 4-entry table
at 0x40101E00 built by FUN_00013dc0); named reply constants + `reply_name()`; `read_reply_data()`
strips 0xE5's `{u32 cap}` header; a shared `open_loader_rtas()` opener in sessions.py.

**Consistency check worth noting:** `--dir 0` reproduces the CAPTURED RIM host frames exactly
(hello `02000c000800b0004b593500`), whereas our own live frames used direction 0xF0 and also
worked. The direction byte is only actually tested by the 0xC0 case (`tst dir,#0x40`), so 0x00
would fail THAT gate. Both remain knobs; neither is confirmed as "the" value.

**Flagged, not fixed:** `regions.parse_info_block` reports a checksum of 0x92be564a for
info-full.bin - that is the descriptor magic, so the parser likely has a stale offset. Out of
scope for this pass; needs its own look.

### 2.40 Why the byte-correct descriptor is still rejected: the command GATE

Full evidence: `research/descriptor-followup.md` + `research/desc_recipe_sim.py` (a simulation of
FUN_00000804 / c7c / e7c / db2c / da14 that reproduces our failure and both fixes).

**The descriptor frame is right; it never reaches the parser.** FUN_0001db2c is reachable ONLY via
FUN_00003264, and every command there is gated on a frame SHAPE. The gate is:

    FUN_00000804() == magic present + header >= 0x10011 + 0x1b AND 0x24 AND 0x1c ALL present

and the three install commands branch on it differently:

| tag | reply | condition to actually install |
|-----|-------|-------------------------------|
| 0xF1 | 0xF6 | FUN_00000804()==0 AND its synth FUN_00000c7c returns 1 -> requires **0x19 + 0x1a** |
| 0xF2 | 0xF5 | FUN_00000804()!=0 plus payload {selector@+4, u32@+8} |
| 0xF6 | 0xF9 | FUN_00000804()!=0 AND **0x1b + 0x1c** present |

FUN_0001db2c takes NO arguments - it re-reads the shared buffer at RAM **0x400304C0**.

**Why our 0xF1 returned 0xF6 with status 1:** the SKIP branch. Status 1 is neither an error nor a
success and proves nothing; gate on the 0xDC reply instead. Note the caveat in the doc: a
0x1C-only frame should have produced status 0, so the descriptor DELIVERY path (the magic landing
at 0x400304C0) is itself suspect - hence test step 5 below.

**The unit hypothesis is RULED OUT.** The unit is written only by FUN_00013dc0 (the boot geometry
probe, default **0x80000**) and FUN_00015528 (measured block size in [0x4000,0x80000]). It is never
touched by the host path, so it is not zero, and field2=base+size is unit-independent for unit>=1.

**Companions:** 0x18 = optional count-derived words at 0x4003046C/70; 0x19/0x1A = the 0xF1 synth
input plus a one-entry parser path. Range-only + CRC is sufficient for the PARSER itself - the
blocker is purely the command gate.

**No host-side prerequisite exists.** The table is written only by the parser and emptied at boot;
the device-side geometry probe must simply have succeeded.

#### Decisive ordered RAM-only test (full bytes in the doc)

Gate on the 0xDC reply after each step, NEVER on the 0xFx status.

1. **0xF6** with
   `4a56be921a0001001b0c00000000104100001041240c000000001041000010411c0c0000000010410010104109080000814a9b78`
   then 0xDC {0x41100000, 0x1000} -> expect **0xCC** (this installs exactly
   {0x41100000, 0x41101000}).
2. Still 0xCE? **0xF1** with `...19080000000010411a08000000101041...` (0x19{base} + 0x1a{end}).
3. Still 0xCE? **0xF2** with the FULL frame plus payload {selector=2, pad, u32}.
4. Control: **0xF1** with the FULL frame -> status 1 + skip.
5. All failed? Send the frame RAW (magic first at 0x400304C0), then trigger.
6. A correctly-flavoured install still failing -> suspect unit==0; check with 0xF5/0xF4.

### 2.41 A `send` verb, so the 2.40 test is runnable as CLI calls

`bb9900-cli.py send <TAG_HEX> [PAYLOAD_HEX] [--file FILE] [--dir D] [--commit --confirm TOKEN]` -
one arbitrary stage-2 frame, built through the library's own `rtas.request_frame` (no hand-rolled
framing/CRC). Dry run by default; `--commit` + `--confirm` uses the SAME `_commit_gate` convention
as erase/program (token = the full tag hex, identical REFUSED message, exit 1, nothing sent).
Strict hex validation on tag and payload; `--file` auto-detects hex text vs raw binary. The
`--help` epilog carries the six-step RAM-only test with the frames verbatim.

Verified (parent, real output): `send b0 --dir 0` -> `02000c000800b0004b593500`, identical to the
known-good hello; `send dc 0000104100100000 --dir 0` -> `020014001000dc00000010410010000046948348`,
identical to the captured 0xDC frame; `--commit` without `--confirm` refuses with exit 1.

**Two errors in the brief that the implementer caught (recorded because they were ours):**

1. "`send b0 4b593500` should equal the hello" is impossible - `4b593500` is the hello's CRC32, not
   its payload. The hello's payload is EMPTY; the reproducing call is `send b0 --dir 0`.
2. The 0xDC payload was written with a stray leading byte; the real 8-byte payload is
   `0000104100100000` (= `flash.range_payload(0x41100000, 0x1000)`).

Note also that the captured 0xDC frame's tag is `dc00` - direction 0x00 - consistent with the
`--dir 0` finding in 2.39. Our live frames used 0xF0 and also worked; only 0xC0 tests that bit.

**Limit:** step 5 of the 2.40 test (RAW EP_OUT, no stage-2 wrapper) cannot be done by `send`, which
always wraps. Step 3's 0xF2 payload form remains UNCONFIRMED - the source doc is ambiguous.

### 2.42 LIVE TEST RESULT: a correctly-shaped descriptor still does NOT install

Full evidence: `research/descriptor-live-test.md` + `.json` + `desc-test.log` (RAM-only run).

| step | sent | reply | then 0xDC {0x41100000,0x1000} |
|------|------|-------|------------------------------|
| - | 0xB0 hello | 0xD0 | - |
| 1 | 0xF6 + full frame (0x1b/0x24/0x1c) | 0xF9 status 1 | 0xCE + 03 |
| 2 | 0xF1 + 0x19/0x1a frame | 0xF6 status 1 | 0xCE + 03 |
| 3 | 0xF2 + selector payload | 0xF5 status 0 | 0xCE + 03 |
| 4 | 0xF1 + full frame (control) | 0xF6 status 1 | skip, as predicted |
| 5 | raw EP_OUT write of the frame | USBTimeoutError | STOPPED (safety rule) |

**Root cause (strongly supported): the parser reads the descriptor from RAM 0x400304C0, and that
buffer holds a DEVICE-RESIDENT descriptor - the bootrom's own info block - not our payload.** It
carries 0x19 (`0x181`) + 0x1a (`0x200f`) and NO 0x1b/0x24/0x1c, which reproduces every observed
status exactly: 0xF1 always takes the synth path (installing the bogus {0x181, 0x200f} entry), so
0xF6/0xF2 always skip, and 0xDC rejects every real flash address.

**Conclusion: the blocker is descriptor DELIVERY, not encoding.** The frame in 2.37 is correct; it
never reaches 0x400304C0.

**Caveat (the implementer's own, kept):** the resident-buffer identity is an INFERENCE from the
matching descriptor shape/values plus the command behaviour. 0x400304C0 was not read directly, and
the 0xF4/0xF5 table read-back (which would confirm the entry {0x181, 0x200f}) was not run because
the step-5 raw-write timeout triggered the mandatory STOP.

**Next question:** HOW does the host get the descriptor into 0x400304C0? Note that the address
mapping research found F009/F004/F005 = BBCFPCOM's "UploadRamImage" carrying RAM addresses with base
0x40000000 - i.e. the descriptor is plausibly uploaded as a RAM image through the data/stage-1
tier (the same tier that uploads the loader), and 0xF1/0xF2/0xF6 only PARSE what is already there.

Safety: only 0xB0/0xF1/0xF2/0xF6/0xDC were sent; never 0xEE/0xFD/0xC0/0xEF; no flash write. The
device was left healthy at 0x8001.

### 2.43 The descriptor lives in FLASH - and 0xF1/F2/F6 are FLASH-WRITING commands

Full evidence: `research/descriptor-delivery.md`. This overturns 2.42's MECHANISM (though not its
conclusion) and contains a safety correction about our own testing.

**The buffer is flash-backed, and the host payload is never read.**

- **0x400304C0 is NOT the RX buffer.** The RTAS RX buffer is **0x40101f34** (`_DAT_00018fa0`) - which
  is exactly what the 0x0E echo disclosure reads, so that is consistent. Replies live at 0x40102f34;
  the port state object is at 0x400302c4.
- **0x400304C0 has exactly two writers** (whole-image grep): FUN_00000354 -> FUN_00000318(mode 1,
  0x400304C0, 0x1000) = a lazy one-shot FLASH BLOCK READ (behind flag 0x4002ff48); and
  FUN_000007f4/FUN_000007fc = memset+memcpy a re-encoded descriptor into it then FUN_00000318(mode 2)
  = PROGRAM 0x1000 B BACK TO THE FLASH DESCRIPTOR BLOCK.
- **Every descriptor-path reader calls FUN_00000354()** - the gate FUN_00000804, the walker
  FUN_000004e8, the header gate FUN_000117fc, the parser FUN_0001db2c, and the synths
  FUN_00000c7c/FUN_00000e7c/FUN_00000870. **The host stage-2 payload is NEVER consulted by
  0xF1/F2/F6.** Our descriptor frames were always irrelevant; 2.42's inference is confirmed
  statically, and more strongly: the delivery is via FLASH, and no RAM-only delivery path exists.
- None of the three candidate delivery mechanisms works: the RX buffer is a different address; the
  F009/F004/F005 RAM-upload path cannot write RAM at a host-chosen address (the loader has no such
  tag); and 0xFD stages to 0x40071E00 at a RUNNING offset, not address-derived.

**SAFETY CORRECTION - our own error.** `0xF1`/`0xF2`/`0xF6` are **flash-writing**, not RAM-only. An
accepted 0xFx makes FUN_000007f4 program 0x1000 B to the flash descriptor block. The 2.42 run was
briefed as RAM-only and was NOT: its `0xF1 -> 0xF6 status 1` reply implies that write ran. The
content was a re-encoded copy of the already-resident entry, and the phone has cycled normally
since, so the practical harm appears minimal - but the claim "nothing was written" in 2.42 was
wrong and must not be repeated. Treat 0xF1/F2/F6 as mutating from now on.

**Correction to a task premise:** 0xF5 does NOT read the descriptor region table. Case 0xf5 indexes
a 0x2b8-stride record table at 0x4003e5c0 + id*0x2b8 and returns 52+12 B, so it will never show
{0x181, 0x200f}.

**What this means for the plan.** The resident entry is {0x181, 0x200f}, and the validator bound is
(limit+1)*unit with unit 0x80000 - so only addresses up to ~0x200f are currently accepted. The ONLY
way to register our ranges is to write the descriptor FLASH BLOCK, i.e. the delivery IS the flash
write path (erase -> 0xFD -> 0xC0 order) applied to the descriptor block, BEFORE any 0xF1. That is
flash-mutating and boot-critical (the descriptor is read at boot), so it is deliberately out of
scope until the write path has been proven on a scratch range.

**Decisive next live test (genuinely read-only):** fresh cycle -> gate -> hello, then gate on 0xDC
only: `checksum 181:1000` must return 0xCC (inside the resident pair) while
`checksum 41100000:1000` must return 0xCE 03. That asymmetry proves the table is device-resident
and that host frames never fed it. 0xF4/0xF5 are diagnostics only.

### 2.44 The CLI's device path failed on its FIRST real use (tool defect)

Every device verb in the CLI had only ever been verified in DRY RUN. The first real invocation:

    $ python3 tools/bb9900-cli.py checksum 181:1000 41100000:1000
    opening RTAS session (cycle -> gate -> hello, direction 0xf0)...
      0xDC 0x181+0x1000: no reply
      ... then read_range -> usb.core.USBTimeoutError: [Errno 60]

The phone was at 0x8004 beforehand. The CLI reported a session open, yet the loader answered
NOTHING (silence, not even the 0xCE/03 error reply), and the next write timed out because the pipe
was already spent. Only 0xDC/0xE5 were sent, so nothing was written to flash.

**Diagnosis: `sessions.open_loader_rtas()` is NOT equivalent to the proven sequence.** The runs that
work use, explicitly:

    reboot_to_bootrom(dev, settle=10.0) -> BootromSession handshake/load/verify ->
    **exec_and_reattach()** (plain exec() leaves the loader unenumerated) ->
    re-find 0x8001 -> LoaderSession.open_rtas_port(wait_ready=True) -> RTASSession.hello()

**Lesson, and it is the important part: dry-run agreement is NOT evidence that a session opens.**
Frame-building correctness and session-establishment correctness are independent, and we had only
ever tested the first. Any new device verb must be exercised against the device before it is
trusted, or its opener must be proven by construction (emitting the known-good gate frames in
order) - which is now a requirement on the tool.

The fix is in flight (steered into the CLI task, together with the descriptor/probe
reclassification). The phone is in a spent loader state and needs a replug before the read-only
asymmetry test (2.43) can run.

### 2.45 INCIDENT: the phone is nuked, and the bootrom path is OPEN

**What happened.** After the 0xF1 descriptor writes (which 2.43 established are FLASH-WRITING and
which the 2.42 run was wrongly briefed as RAM-only), the phone degraded and then showed a red LED
(double blink, no screen) - a boot failure. Evidence from the last exchange before it dropped off
the bus:

    17:20:18.416 >> 0000190007ff000052494d2d52414d4c6f6164657200000001   cmd 7 + persona
    17:20:18.417 << 00001a000800000000000000000000000000000000000000000000  type 08, payload ALL ZEROS

versus a healthy run, which echoes the persona with full fields:

    << 00001a0009ff000052494d2d52414d4c6f616465720000000100

So the boot state was already degraded before it dropped. **Cause: our 0xF1 writes to the
boot-critical flash descriptor block. Our error, recorded as such.**

**The bootrom path is OPEN.** With the battery out (USB-powered), the phone enumerates at
**0x0001** and the bootrom handshake SUCCEEDS, returning the full 768-byte info block with the
device's hardware ID intact (`04 12 00 07` LE = 0x07001204 = 9900). The bootrom is masked ROM and
independent of the flash contents - which is why this is recoverable at all.

    handshake -> 768 bytes: 0100f402f414f0f4f0020000000001ff060000000000008019000600dc0200001300170504120007...

**Consequences for the plan:**

- The flash is no longer merely the goal - it IS the repair. The standard BBOS recovery for a
  nuked device is the RIM loader plus a stock flash, i.e. our toolchain.
- The "preserve the current flash" concern is now moot: the goal is to replace it with the stock
  image, which we hold and have verified (2.33).
- The write path is therefore the critical path, and it is still UNPROVEN on hardware. The 507
  work had the luxury of caution; a nuked device does not.
- The descriptor bootstrap (2.43) still applies: the descriptor block must be written before any
  range is accepted, and it is boot-critical.

**Immediate next steps:** upload the loader via the bootrom (RAM-only, proven) to reach 0x8001,
then attack the write path with the stock image.

### 2.46 Correction to 2.44: the opener was NOT the problem

The traffic log from the failed run settles it:

    07.467 << 00000c001302000000000000          gate2 reply / 0x13 ready
    07.980 >> 02000c000800b0f057ab88bd          hello (dir 0xF0)
    07.985 << 020010000c00d0f0ffffffffb7a63cb6  hello reply 0xD0   <- the loader ANSWERED
    07.993 >> 020014001000dcf081010000001000004eaad681   0xDC {0x181,0x1000}
               [ 8 s silence ]  then a second write -> wedge

So **2.44's diagnosis is WRONG**: `open_loader_rtas` DID use `exec_and_reattach` and DID wait for
the 0x13 ready frame, and its gate/hello frames are byte-identical to the working 2.42 run. The
session genuinely opened and hello returned 0xD0.

The REAL defects (both now fixed): the opener never VALIDATED the hello, so a dead session looked
healthy; and the read path did not ABORT on silence, so it sent a second frame into a silent pipe
and wedged it. The second one is what turned "no reply" into a timeout.

**Still unexplained:** the loader's SILENCE on `0xDC {0x181,0x1000}` (not 0xCE, not a reply). Note
the timeline - this was the 17:20 run, when the device's boot state was ALREADY degraded (2.45),
so the degraded state is the likely context for the silence rather than the CLI. Do not blame the
tool without the log.

### 2.47 Tooling safety fixes landed; three things still wrong

Landed: `descriptor` is now a WRITE verb (dry-run + `--commit` + exact-match `--confirm`, warning
that an accepted 0xF1/F2/F6 programs 0x1000 B to the flash descriptor block and that the host
payload is IGNORED). `probe` is genuinely non-mutating (0xF1 and 0xB1 steps removed; only 0xDC/0xE5).
The read-only group is now honest: status, probe, read, checksum. `sessions.open_loader_rtas()`
rewritten to the proven sequence with the hello checked. `flash.py` gained a BOOTSTRAP note and
`FlashPlan` no longer implies a 0xF1 install. `regions.py` documents the flash-backed descriptor.
The skill's CORRECTIONS section extended. Verified: all 18 `--help`, dry-run output, both refusal
paths, the opener proven by construction against the known-good frames, and read-only proof (only
0xDC/0xE5 sent).

**The three flagged items, resolved:**

1. **FIXED.** `tools/bb9900/rtas.py`'s `RTASSession.descriptor()` docstring said "RAM only, no flash"
   - the exact claim that misled us into writing the descriptor block. It now states plainly that
   an accepted 0xF1 programs 0x1000 B to the flash descriptor block, that the host payload is
   IGNORED, and that the old claim was wrong. `py_compile` clean.
2. **ALREADY CORRECT - the flag was stale.** The skill's `SKILL.md` already lists `descriptor` as
   MUTATING and carries the general rule ("classify every command as read-only or FLASH-MUTATING
   from the code before running it... a name is not a classification"), which is the right lesson
   and was written from this incident.
3. **UNFOUNDED.** There is only ONE skill copy:
   `~/.hermes/skills/research/blackberry-device-re/`. The delegated task edited that same file;
   `skill_manage` resolves there too. No divergence, nothing to reconcile. The brief's path
   (`~/.hermes/profiles/default/skills/...`) was simply wrong - check the real path before
   asserting a divergence.

**Commit hygiene lesson:** 68fdd88 and e60147c were made with `git add -A` while a delegated task
had the tree dirty, so those commits swept in unreviewed work. Scope commits to the intended files
(a lesson for every future session on this repo).

### 2.48 Serving vs transitional bootrom replies, one session per enumeration, and the precise 0xF1 attribution

**Two bootrom reply signatures, captured live 2026-11-17, that are NOT equivalent:**

    SERVING      << 00001a0009ff00 52494d2d426f6f744c6f61646572 00010200   type 09 + persona ECHOED
    TRANSITIONAL << 00001a0008000000000000000000000000000000000000000000   type 08 + ALL ZEROS

`BootromSession.handshake()` used to accept either (`r[4] in (0x08, 0x09)`), so a spent window
passed validation and only failed later as "pwd-info silent" - an error that names the wrong thing.
Now it requires type 0x09 AND the persona echoed at offset 8, and raises a message that says the
window is spent and to re-enumerate. Verified by construction (stub transport): 08+zeros raises the
new error, 09+echo passes the check.

**One control session per USB enumeration.** Consequence, and it bit us: an interrupted upload
CONSUMES the window, so a retry inside the same enumeration cannot work. Observed: after an
interrupted upload, a re-run got "pwd-info silent" while the device still enumerated at 0x0001.
The remedy is a fresh enumeration (unplug/replug), never a retry loop. The pwd-info error message
now says this too.

**The precise 0xF1 attribution - correcting a blanket claim.** It is NOT true that "any accepted
0xF1 writes flash". 0xF1 reaches the install path only when `FUN_00000804() == 0` AND its synth
`FUN_00000c7c` returns 1, which requires **0x19 + 0x1a in the frame**. Therefore:

| sent | branch | wrote flash? |
|------|--------|--------------|
| rtas16.py probes (0x1C-only frames) | synth cannot fire | **no** |
| live test step 1 (0xF6, full frame) | FUN_00000804()!=0 -> skip | **no** |
| live test step 4 (0xF1, full frame, control) | skip | **no** |
| live test **step 2 (0xF1 + 0x19/0x1a frame)** | **synth fires -> INSTALL** | **YES** |
| live test **step 3 (0xF2 + full frame)** | gate satisfied | **likely YES** |

So the descriptor-block damage came from the two variants built specifically to satisfy the gate,
not from the ordinary probes. 0xF1 is dangerous IN A PARTICULAR SHAPE - that is the rule a future
session needs, and it is sharper than "0xF1 is dangerous".

**Never treat a command's name as its classification** - read the handler.

### 2.49 STANDING RULE: static before live, always (learned the hard way)

Both of this project's destructive incidents were LIVE experiments with frames whose shape had not
been verified:

1. **The 507** - a module-size mutation ladder run against the device's module store.
2. **The nuke** (red LED, OS will not boot) - `0xF1` descriptor frames briefed as "RAM-only" that in
   fact re-encode and PROGRAM 0x1000 B to the boot-critical flash descriptor block.

The STATIC work, by contrast, has been consistently correct: the ARM-verified wire layouts, the
write-path corrections (memcmp-not-write), the descriptor format, the store findings, the boot-auth
result. Frames fully settled from the code first behaved as predicted; frames sent on a
reconstruction or an assumption caused damage.

**The rule:**

- Settle a frame's shape from the ARM, RIM's own host tool, or a capture BEFORE it touches the
  device. **Prefer RIM's own bytes over our reconstruction, every time.**
- Classify every command as read-only or FLASH-MUTATING from its handler first. A name is not a
  classification: `0xF1` reads like a descriptor *parser* and is a flash write.
- When a live result disagrees with the static reading, the static reading wins until re-derived.
  A device reply that looks fine (status 1) may mean nothing.
- A boot-critical structure - the descriptor block, the boot chain, the bootrom region - is never a
  test target. Prove a repair path on something disposable first.

**Current state of the phone (honest):** the OS will not boot (the descriptor block is damaged and
unreadable - range commands return SILENCE, not the 0xCE/0x03 rejection). The recovery layer is
intact and proven: bootrom handshake (768-B info block, HWID 0x07001204), loader upload/verify/exec
(status 6 accepted), RTAS gate + hello (0xD0), and 0xFD accepted (tag 0xDF). It is a boot brick,
not a hard brick.

**Next work is STATIC ONLY:** extract RIM's exact descriptor frame from Loader-2012.exe and
BBCFPCOM.dll (in flight), settle the required TLV set and the descriptor block's flash address, and
derive the repair from those - not from a reconstruction sent at the device.

### 2.49a USER DIRECTIVE: NO MORE LIVE EXPERIMENTS

Explicit instruction from the project owner, recorded verbatim so no future session mistakes it:
**"NO MORE LIVE EXPERIMENTS"**. No device access of any kind - no frames, no sessions, no cycles,
no "harmless" reads - until the static picture is complete and a repair is derived from RIM's own
bytes rather than from a reconstruction. This supersedes any earlier note implying that RAM-only or
read-only device operations are acceptable to run while analysis is incomplete.

### 2.50 The MCT is the source of the descriptor, the regions, and the unit

Extracted from RIM's OWN host tool (`Loader-2012.exe`) by reading its format strings - the thing the
owner repeatedly pointed at. Verbatim evidence:

    MCT:          block %d
    External MCT/HWV:  %sabled
    Flash ID: no MCT!        Number of chips: no MCT!
    OS Address: no MCT!      Total Size: no MCT!
    Block Size: %u           Sector Size: %d
    MCT: Error in MCT:
    %i,%i,%i (Version, Requested Region, Actual Region)
    %-14s     error retrieving partition info

**The MCT (Memory Configuration Table) is a FLASH BLOCK, and it is the source of the flash ID, the
chip count, the OS address, the total size, and the BLOCK and SECTOR SIZES.** The host reads it off
the device - or supplies it from outside ("External MCT/HWV").

This closes three open questions at once:

1. **Where the descriptor comes from.** The loader's range validator checks a region table that
   comes from the MCT block (read lazily into RAM 0x400304C0). Not invented host-side, and not the
   SFI's ranges.
2. **What the "unit" is.** The multiplier at RAM 0x40030054 - previously unattributable from the
   loader image alone - is the MCT's block/sector size.
3. **Why the phone is nuked and how it is repaired.** The MCT block is what our 0xF1 frames
   rewrote; the loader can no longer read it (hence SILENCE, not 0xCE/0x03) and the OS will not
   boot. **RIM's own repair route is `External MCT/HWV`** - the MCT can be supplied from outside the
   device. That is also why the factory config carries `nuke="500"`: this flow expects to rebuild a
   device from outside.

The host's full region vocabulary (its own words): MBR, MCT, Bootrom, Bootrom 2nd, Bootrom RSRV,
Flash Chip, OS Fixed/Dynamic/Installer/NV, FS Fixed/Dynamic/Fix Min/Nand FAT/Native, AppStore,
Apps EFS, Cal Working/Backup, MFG Data, Modem EFS, BSNRegion, Branding, BugDisp, Radio Fixed,
QualComm NV, NAND Test, MMC Enhanced, GP0-3 MMC, Boot0/1 MMC, QNX Partition. Region entries carry
virt/phys addresses, sectors, blocks, totals and flags.

**In code:** `tools/bb9900/mct.py` carries the model, the region names, the field attribution and
the repair route. Its `parse()` deliberately RAISES: the MCT's byte layout is not established yet,
and inventing one for a boot-critical structure is precisely what damaged this device twice (2.49).
