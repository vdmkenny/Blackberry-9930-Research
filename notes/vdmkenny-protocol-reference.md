# BBOS7 Flash & USB Protocol Reference

Hardware and protocol reference for the BlackBerry Bold **9900** (and its near-identical **9930**
sibling): the USB tiers the device exposes, the framings, the flash path, the OS image, the host
tooling, and what is not yet established. Topics run general to specific, device to operation.

**Status legend** - live-verified · decompile-verified · OSS-verified · open

## Contents
1. The device
2. Talking to it
3. Bootrom tier (PID 0x0001)
4. Loader tier (PID 0x8001)
5. RTAS protocol
6. SB / JavaLoader world (PID 0x8004)
7. Flash path
8. The image (SFI)
9. The module store
10. The host tool
11. Tooling
12. Exploit surface
13. Unknowns

---

## 1. The device

**Model.** BlackBerry Bold 9900: Qualcomm MSM8655, ARMv7-A, BBOS **7.0.0.585** (build Nov 30 2011),
PIN 0x842E1329, VID 0x0FCA. The 9930 is near-identical hardware; its firmware differs mainly in the
radio/band portions, so 9930-derived material is relevant and mostly transferable.

**Hardware / OS-line field.** `0x07001204` = 9900 (Dakota, UMTS); `0x05001204` = 9930 (Dakota,
CDMA). It is the hardware/OS-line field, **not** a build number. The bootrom info block carries it
as `04 12 00 07` (LE); host tools report it as "HWID 0x07001204".

**Flash geometry.** 9900 flash window 0x41100000..0x45100000 (64 MB) as the loader validates it; the
MCT carries the real chip/block/sector geometry (see §7.1).

**Sources.** RIM binaries (BBCFPCOM.dll, Loader.exe-2012, javaloader.exe, Jvm.dll, BbDevMgr,
RimUsb.sys, GRSNVLibCOM.dll, RIMRadioDriver.dll, loader images); device OSBL (initial image, base
0x40000000); MML 2.0.1.3 package; OSS references (Sachesi, CODExtract, VSMToolkit).

### 1.1 Enumeration states and endpoints

| PID | State | Endpoints | Serves |
|---|---|---|---|
| 0x0001 | BootROM wait | 2 bulk pairs {0x01/0x81, 0x02/0x82}, class FF/01/FF, maxpacket 64 | raw control tier on 0x02/0x82 |
| 0x0004 | No-battery applet (bootrom firmware) | 2 bulk pairs + interface 1 MSC (08/06/50, EP 0x03/0x83) | persistent; control-tier serving not observed |
| 0x100E | OSBL loader-wait | - | transient (~seconds); never observed sustained |
| 0x8004 | JVM / 507 recovery | 4 bulk pairs 0x01-0x04/0x81-0x84 (maxpacket 512) + interface 1 MSC | SB channel world; raw control frames also accepted on EP 0x02 |
| 0x8008/A/B | Flash modes | - | never entered |

### 1.2 State transitions and windows

- **Software entry to a serving bootrom window** (live-verified): at 0x8004 write raw ctl SetMode(0x07,
  `"RIM-RAMLoader\0\0\0\1"` padded 16) to EP 0x02 (reply `09ff`+name echo), then raw ctl(0x03)
  (reply `04`). Warm 0x0001 appears ~2 s later and serves the control tier. ctl(0x03) **without** the
  SetMode arming yields a transitional 0x0001 (~9.5 s) that does not serve.
- ctl(0x03) at 0x8004 on EP 0x02 is the working reboot command (`04` reply). EP 0x01 rejects writes
  at 0x8004.
- Battery-boot: 0x0001 window at t+2.8-3.3 s serves control (poll ≤0.1 s).
- 0x72 CLOSE_AND_RESET over JL: ack `64000200`, no reboot. Not a cycle mechanism.
- **At a fresh bootrom window SetMode(mode=0xFF) precedes every other frame.** A probe sent first with
  a stale mode byte is silently discarded, so a live window reads as dead.
- **Wedged 0x0001** (after a malformed data write): enumeration persists, all writes time out. No
  software recovery (USB reset, clear_halt, reconfigure, alternate endpoints all fail). USB replug
  re-enumerates and returns the device to 0x8004, from which the normal boot chain runs; battery pull
  is the fallback.
- 0x8004 enumeration: the SB channel world (§6) is live here, and the raw control gate is also
  accepted on EP 0x02 (so the bootrom cycle can be armed straight from 0x8004).
- With the battery out (USB-powered) the phone enumerates at 0x0001 and the bootrom handshake
  succeeds, returning the full 768-byte info block with the hardware ID intact. The bootrom is masked
  ROM, independent of the flash contents.

### 1.3 Serving vs transitional bootrom reply

Two reply signatures to the setmode/persona frame, both observed live:

```
SERVING       << 00001a0009ff00 52494d2d426f6f744c6f61646572 00010200   persona ECHOED at offset 8
TRANSITIONAL  << 00001a0008000000000000000000000000000000000000000000   type 08 + payload ALL ZEROS
```

- A serving window is identified by the **persona echoed at offset 8** - that is the test.
- The type byte varies with state (01, 08 and 09 all observed) and is **not** the test.
- A spent window can still answer the persona frame correctly and then go silent on the next step; a
  correct echo does not by itself mean the window can serve the rest.
- **One control session per USB enumeration.** An interrupted upload consumes the window; a retry
  inside the same enumeration cannot work. Remedy is a fresh enumeration (unplug/replug), never a
  retry loop. The error text for a spent window names the window, not a password.

---

## 2. Talking to it

Raw access is USB bulk + vendor control via macOS/pyusb; pyghidra for static work. No Windows host.

### 2.1 Wire frame formats (all tiers)

| Format | Layout | Tier |
|---|---|---|
| Control | `[u16 type=0][u16 size][u8 cmd][u8 mode][u16 pktid][data]` | BootROM control (OSS Sachesi, live) |
| F-frame | `[crc u32][total u32][seq u16][cmd u16][fields]`, crc reflected-complement over total..end | serial sendrecv (BBCFPCOM FUN_1002c760/1002d4e0) |
| RTAS | `[u16 total][u8 cmd][u8 seq][payload][u32 crc32]` | BootImage tier (FUN_10039090) = OSBL send path 0x40018fcc |
| SB | `[u16 socket][u16 size=len+8][u8 cmd][u8 target][u8 unk][u8 seq][data]` | composite 0x8004 (BbDevMgr 0x411c9b) |
| SLIP/X.25 | `7E …escaped payload… CRC 7E`; escapes 0x7D^0x20; CRC-16/X.25 (table @0x400f7d60, init FFFF, final-XOR, residue 0xF0B8) | OSBL download loop |

The three loader-side framings (stage field) are in §5.1; the CRC is standard CRC-32 (image table
@0x40026fc0, seed 0xffffffff, final ~crc).

### 2.2 Drain and pacing

- **Drain rule (all tiers):** the device interleaves async packets (0x13 seq-sync, 0x0b socket-close)
  with replies; a full unread IN queue blocks OUT processing. Drain before every write.
- Between frames in one sequence use sub-second gaps (~0.5 s) and a few-seconds read timeout. Wait for
  the device's own signal (e.g. its 0x13 ready frame) rather than lengthening a sleep.
- A bulk-OUT write timeout usually means the device parser wedged on an unexpected frame; USB
  `d.reset()` clears the host side, fresh enumeration clears the device side.

### 2.3 Session and write constraints

- One control session per USB enumeration (§1.3); one JL session per boot (§6). A failed or too-early
  select still burns the JL session; USB `d.reset()` frees the slot on the same boot.
- One device-touching script at a time - two scripts competing for the JL channel starve each other
  and burn the boot's single session.
- The loader's bulk pipe accepts a full sequence (gate, hello, descriptor, several range commands) in
  one enumeration, each answered (§4.6); it wedges only after heavy traffic. A timeout on a spent pipe
  is not a negative protocol result.
- After a silent reply, stop: a second write to a silent loader wedges the pipe.
- Log all traffic. Full replies carry undeclared parameters - the SetMode-ack capability suffix
  (per-write units) is in the tail bytes, so never log truncated heads (e.g. `[:24]`).

### 2.4 Qualcomm DIAG tier

The MSM8655 built-in diagnostics monitor; publicly documented (QCDM/QXDM/QPST). Framing = SLIP 0x7E +
escapes 0x7D^0x20 + CRC-16 X.25-family (init FFFF, final-XOR) - same codec family as the OSBL link
(§3.7). Payload `{diag_code u8, params…}`; replies echo the code. DIAG_VER = 0x00.

- Capabilities (RIM corpus + public QCDM set): memory read/write (mask-ROM dump candidate on the
  single-die MSM8655); NV read/write; flash test reads (FLASHTEST_SPANSION_*); FTM/test-mode ops;
  event/log streams; "bootrom hw version table" queries (RIMRadioCOM strings).
- Gates: SPC on some NV ops (ESN-derived MSL family per GRSNVLib, §10.5); FTM entry for some memory
  ops.
- Live: DIAG_VER silent on every bulk pair at 0x0001 and 0x0004 (bare and post-handshake). At 507
  recovery (0x8004) no modem/diag channel exists in the SB mode table - the DM channel requires a full
  OS boot. MSC interface at 0x0004/0x8004: no media populated.

---

## 3. Bootrom tier (PID 0x0001)

One control session per enumeration. The first frame of a session carries mode=0xFF; after SetMode
succeeds, frames carry mode=01 (stale-mode frames are silently discarded). Re-sending 0x0A after READY
wedges the session.

### 3.1 Control command set

| cmd | name | reply | notes |
|---|---|---|---|
| 0x01 | Ping | 0x02 | wedges some flows on 9900 |
| 0x03 | Reboot | 0x04 | OSS-verified, live |
| 0x05 | GetVariable | 0x06 | var 2 = device info (PIN, build, HW IDs) |
| 0x07 | SetMode | 0x08 / 0x09 | 16-B mode string + `\x01`. Modes: `RIM REINIT`, `RIM-BootLoader`, `RIM-RAMLoader`, `RIM UPL`, `RIM-BootNUKE`. 0x09 = failure or already-in-mode (proceed) |
| 0x0A | GetPasswordInfo | 0x10 (none set) / 0x0E challenge | 8-B reply `0000080010010200` = READY, no password set |
| 0x0B | LoadTransferredData | 0x0C / 0x0D | commits+runs everything streamed since startSend; empty load → clean 0x0C + reboot |
| 0x0F | SendPassword | 0x10 | SHA-512 iterated challenge |
| 0x11 | (unknown) | `00000c000000010011010300` | params 01 03; modulates transfer window; does not open data phase |
| 0x13 | ReadyForDataTransfer (device→host) | - | must be read; flow signal |

### 3.2 Password flow (when a password is set)

SendPass ×2, each must reply 0x10. 0x0A → 0x0E challenge: challenge @payload+4 (4 B), salt @payload+12
(8 B), iterations LE32 @payload+20. `state = password bytes`; loop count 0..iterations−1:
`state = SHA512(LE32(count) + salt + state)`; at count == iterations−1 prepend the 4-B challenge, reset
count = −1, run the loop once more. Final = `00 00 40 00` + state (68 B) → 0x0F.

### 3.3 Upload flow

1. SetMode(`RIM-BootLoader`)
2. password flow (skipped when 0x0A returns the 8-B no-password reply)
3. device sends 0x13 (`00000c0013 0100 00000000`)
4. `startSend` = 16 raw bytes `01 00 10 00 7b 09 2b 96 0c 00 00 00 00 00 01 f0`, RAW bulk write on EP
   0x02, no frame header
5. device sends one 768-B info reply - read all of it
6. image bytes on EP 0x02
7. 0x0B → 0x0C → image runs

### 3.4 The 768-byte info block

- u16 LE header: `{1, 756, 5364, 62704, 752, 0, 0, 0xff01}` - semantics undetermined
- strings: `RIM BlackBerry Device`, `ec_agent`, `Jul  7 2011`, `14:26:50`
- region/entry table
- command/parameter registry at 0x0c8: header {cmd, size} pairs (01→0x13, 02→0xa6, 03→0x02, 04→0x06,
  07→0x01, 0x0b→0x01, 0x3b→0x02, 0x41→0x01, 0x43→0x06, 0x49→0x05, 0x51→0x01); 12 parameter records
  id 0x0c1d-0x0c26; three 0x0c23 records with access masks 0x0fffffff / 0xffffff20 / 0xffffff40 over
  the 0x4000xxxx window; checksum 0x92be564a @0x0f4. No 0xFFFE0000 entry - the bootrom does not
  register its own image in the handshake.
- trailing 12 B = appended 0x13 control frame
- OS version field 0x07001204 = the hardware/OS-line field; ID 0xf4f014f4; protocol 6; flags 0x80000000
- The bootrom's agent persona uses the OSBL's ec_agent descriptor template (OSBL copy at VA
  0x40000178: {version fields, u32 0x1cc, ptr 0x40000320, ptr 0x4000031c, checksum 0x49acf230,
  `ec_agent\0`, `Mar 10 2012`, `17:44:15`, `RIM BlackBerry Device`})

Bootrom writable windows (the 0x0c23 access masks, from the info block):

| window | |
|---|---|
| 0x00000000 .. 0x0FFFFFFF | |
| 0x20000000 .. 0x2FFFFFFF | |
| 0x40000000 .. 0x4FFFFFFF | |

mask ROM at 0xFFFE0000 sits outside every window; a write ending at 0x50000000 hangs the session.
These are the **bootrom's own** windows and are **not** what the loader's range validator uses (§7.3).

### 3.5 Stage-1 data phase

startSend (type-1, len-0x10) is the stage-1 setup frame; the 768-B info is its framed reply. The data
phase = stage-1 frames (framing in §5.1):

- Per block: 3-byte announcement `00 08 00`, then cmd-04 write-memory
  `build_s1(seq, 0x04, 0xF0, <II addr, len> + data)` - 2,048-B frames = 24-B header + 2,024 B data;
  addr advances by 0x7E8 (2,024).
- Device reply per block: 24-B stage-1 response (cmd echo, dir FF, status field 0x15…) + 12-B type-13
  counter `00000c0013 01 00 <counter u32>` (counter = seq+1).
- Full stream verified: 176,688 B / 88 blocks (87 full + one 564-B tail) in <1 s at BASE=0x40000000,
  every block acked. startSend = stage-1 cmd 01 (hello/setup); the 756-B info = its cmd-01/dir-FF reply.
- Response payloads: every cmd-04 block ack and cmd-0A verify = `{u32 0x15, u32 0x80000007}`; cmd-05
  execute (bare, {BASE}, {BASE,BASE}) = `{u32 0x15, u32 0x80000008}`. Status family matches the RTAS
  pattern (§5.8). No jump on any 0x05 form; the session stays alive and counters keep advancing.
- Stage-1 cmd **0x0D** reply is `{0x15, 0x80000001}` (live-observed; not the 0x7FC of the BB10 docs).
- Registry 0x0c23 records decode as write-range masks: [0x00000000..0x0FFFFFFF], [0x20xxxxxx],
  [0x40000000..0x4FFFFFFF] - BASE 0x40000000 and 0x01000000 are both within registered ranges.
- BB10 capture order (seeschwein/bb10-autoloader-protocol, adapted) sends setup commands before the
  data blocks: cmd 0x0B (setup) → cmd 0x09 {addr u32, size u32} → cmd 0x0D (block size, reply 0x7FC) →
  cmd-04 blocks. The BBOS7 runs skipped 0x0B/0x09/0x0D entirely - the candidate reason execute returns
  status 8.
- Loader tail (loader-9900-2012.bin): RIMOSSA1 manifest with 128-B RSA blocks; shared CRC-family value
  0xD7C82D1F (the MFI-21968-001 factory image header carries 0xD7A82D1F - same family, different data).
- BB10 open question (their docs): a stage-0 cmd-0x0F authorization (4-B prefix + 64-B blob, sourced
  from the autoloader package) precedes the loader; no BBOS7 equivalent identified.
- **Full observed BBOS7 sequence (verified live):** control flow → startSend → info → s1 cmd 0x0B →
  s1 cmd 0x09 {base,size} → s1 cmd 0x0D → 88 cmd-04 blocks → s1 cmd 0x0A verify (**status 6**) → s1
  cmd 0x05 {entry u32} (**status 6, accepted**). Post-accept: bootrom control tier and stage-1 both
  dead; device drops off the bus on USB reset and boots the normal chain (0x8004/507). Loader vector
  table confirms linked base 0x40000000 (entry = base+0; 0xD7D32D1F CRC-family value at vector 1).
- Post-execute enumeration state: bulk pipes dead (all TX timeout); vendor control requests ANSWER -
  0xC0/0xA5 (wIndex 1) → 2 B `20 00`; 0xC0/0xA8 → 5 B `0b 00 01 01 02`; 0x40/0xAC (wValue 0xBFBF) →
  accepted empty; 0xAB/0xAE stall. Same request family as the BB10 capture's profile-A bootrom
  queries. Loader entry disassembly (capstone): fully self-sufficient - sets svc mode, own stack
  (0x400304C0+0x2000), has a load-address self-check (passes at 0x40000000), runs 9 init calls then an
  idle loop. No register dependencies; a jump should run it.
- startSend payload `7b092b96…` behaves as a fixed magic, not a BB10-style session nonce: a random
  nonce yields a 36-B info (vs 768 B with the magic) yet the full flow still runs to accepted execute.
  Fresh-nonce runs change reply shape only.
- The info {cmd→size} registry = this tier's command set: cmd 01 (0x13), 02 (0xa6 = 166 B -
  auth-shaped, never sent; payload source = factory package, not derivable), 03 (0x02), 04 (0x06), 07
  (0x01), 0b (0x01), 3b (0x02), 41 (0x01), 43 (0x06), 49 (0x05), 51 (0x01). The `cmd 0x02` probe frame
  is a zero-filled 166-byte payload. Remaining variants: (a) the RAMLoader persona does NOT serve ctl
  0x0A (noreply; different command set - its entry sequence unknown; startSend direct untested on a
  live RAMLoader window); (b) a BB10-style cmd-0x0F auth blob before execute; (c) alternate loader
  images from the 55-image family (§4.7) - the 2012 Loader.exe image may expect a host runtime context.

### 3.6 Wedged window and recovery

See §1.2 (wedged 0x0001) and §1.3 (one session per enumeration). A plain `exec()` leaves the device at
0x0001 with the persona frame unanswered and a port reset does not change it; a USB replug returns it
to 0x8004, from which a fresh cycle works.

### 3.7 OSBL download mode (post-bootrom handoff)

The OSBL download loop (device, 9900 .342, loop @0x40005ef4, from the initial image).

Command map: 0-4 sub-dispatch (1 = RAM write 24-bit @40006400) · 5 = auth+execute · 6-10 transport ops
· 0x0B = password (8-byte compare; static table @0x400f7740 = all-FF) · 0x0E = reboot · 0x0F = RAM
write 32-bit · 0x10 = region-registry dump (0x7E-framed; runtime registry via
400173e8/40017410/40017438) · 0x12 = memory read {addr u32 @pkt+1, len u16 @pkt+5; echoes + streams
words; response 0x13} · 0x14 (40005b54) · 0x3A (40005988).

SLIP/X.25 link codec: builder FUN_40005ef4, receiver FUN_40006318, handler FUN_40005b68. Payload
`{type, seq, pad, cmd, addr u32 BE, len u32 BE, data}`. cmd 0x02 = validated memory read (range-check
FUN_40017278; reply 0x13-report `{0x13, addr BE, len BE, data}`). Handler gated on session-state byte
`DAT_400064d0[3] == 2` (the OSBL download-mode persona - active after a bootrom handoff, not at the
0x0001 wait). The state byte is set by the transport layer itself (byte-reader FUN_400058a0: first
successful transport read → state 2; state 0 calls a null hook installed at runtime).

Live: at a plain 0x0001 window the codec-exact 16-B read frame `7e000100024000017800000020bea17e` is
accepted without wedging but not answered. At a serving RAMLoader-armed window (SetMode+0x0A acked,
BootLoader mode) any SLIP frame wedges the control pipe immediately (TX timeout on the first frame;
all subsequent frames and 0x0B time out). The SLIP server exists only in the OSBL download-mode persona
(post-bootrom-handoff); 0x0001 never serves it in any mode.

Memory-read gates: (1) session flag `*DAT_400064bc` set by 0x0B password success; (2) hardware bit
`b8000958 & 1 == 0` (400178fc) - secure-boot fuse shadow; (3) [addr, addr+len) within a
runtime-registered region table (0x34-byte entries; count 0x46605580 + entries 0x467557dc zero-filled
at boot; whether 0xfffe0000 (bootrom) is ever registered: unknown).

Probe order: 0x0B(ff×8) → 0x10 → 0x12. FD path = CRC-only, no signature verification; the OSBL policy
getter (9930 `[0x45d32e20]+0x1c`) returning zero skips all download-mode signature checks - a
one-instruction patch, writable via the FD path itself.

Download re-entry: native download method 0x400061a8; boot trampoline 400e77fc.

OSBL flash commands (RTAS-framed) - the OSBL's own flash tier:

| cmd | name | layout |
|---|---|---|
| 0xFD | program block | {block, offset, data, reserved} |
| 0xC0 | complete | flush/verify flags |
| 0xE5 | read | {block, length} |
| 0xF1 | table→intervals | - |
| 0xF2 | reshape | {type_sel, new_span} |
| 0xF6 | table→19a1 | - |
| 0xF3 | table query | - |
| 0xF4 | component count | - |
| 0xF5 | component get | - |
| 0xE8 | set item2814 bit4 | arg `[0:4]=8`, handler @40001a84 |
| 0xEF | exit | finish flag → shutdown+spin (400167f8) |
| 0xEE·0xDC·0xE4·0xEB·0xDA·0xAF·0xB3·0xE0 | handoff tail | DA=159a4 op · AF=120d0 · B3=metadata 11ba4 · E0=12428(0) |
---

## 4. Loader tier (PID 0x8001)

The RIM RAM loader: its own USB stack, its own control tier, and the RTAS command server that speaks
the flash tier.

### 4.1 Reaching the loader: exec + reattach

- After exec ACK at 0x0001 the host sends SET_CONFIGURATION(0); the RIM loader RENUMERATES as **0x8001**
  (own USB stack, bcdDevice 0x0232, iface FF/01/FF, two bulk pairs 01/81 + 02/82, maxpacket 512). The
  deconfig-reattach step is the jump trigger.
- The loader persists only while USB stays attached; replug = full reboot.
- `exec_and_reattach()` (exec + SET_CONFIGURATION(0) + re-find 0x8001) is what makes the loader
  enumerate; a plain `exec()` leaves the bootrom unenumerated.
- A loader already on the bus is **spent**: its port state is consumed, so the gate times out on the
  first write. Take a fresh cycle rather than reusing one that looks ready.

### 4.2 Loader control tier

Control tier serves at 0x8001: setmode 0x07 is answered with per-persona mode tables, and small
queries answer with reply cmd = request + 1.

Mode tables (setmode 0x07 replies):

| persona | reply |
|---|---|
| `RIM-BootLoader` | `00001a0009ff010052494d2d426f6f744c6f6164657200010200` |
| `RIM-JavaLoader` | `00001a0009ff010052494d2d4a6176614c6f6164657200010100` |
| `RIM-RAMLoader` | `000031000802010052494d2d52414d4c6f6164657200000100` + `00000001fc` |

The RAMLoader long form carries a capability suffix declaring write units of **0x1fc = 508 B** (vs the
bootrom's 0x7fc); the reply advertises `0x1fc3f`.

Query commands answered on a fresh pipe: 0x01 → reply cmd 0x02 `0100`; 0x03 → reply 0x04 `0100`;
0x0B → reply 0x0D (10 B, `ff01000100`).

- The first data-carrying cmd (0x04) wedges the pipe. Vendor OUT 0xAC (wValue 0xBFBF) revives it ONE
  exchange per reset on the bootrom-era enumeration; at 0x8001 the revival is exhausted after ~1 use -
  a fresh enumeration resets the map.
- DIAG is silent at 0x8001 (pair2 accept-silent, pair1 dead).
- Loader cmd map (one probe per fresh 0x8001): cmd 0x02 w/ 166-B zero payload → silent (accepted, no
  reply); cmd 0x0B → `0d ff 01 00 01 00` (10 B); cmd 0x13 → silent.
- Ops: the loader enumeration survives battery-out (USB powers the phone) but dies on USB detach. Host
  port reset (USB_PORT_RESET) kills the spent loader state and reboots the phone - the software
  unwedge. Pipe budget ~1 persona select + 2 small queries per enumeration, then bulk wedges (claim
  errors are collateral from leaked handles - dispose handles between cycles).
- ChannelPacket selects (RIM Bypass/JL/SLP/USB/Debug/Loader): all silent at 0x8001 on EP 0x02. SLIP
  ladder: silent on both pairs at 0x8001 (SLIP is OSBL-era, post-handoff, §3.7).

### 4.3 Loader internals (static decode of loader-9900-2012)

- Command dispatch table @0x4002a2f8: 29 entries (cmd 0x00-0x1C) → handler thunks @0x400190d0-0x40019180.
  ARM mode. Nearly ALL handlers (incl. the default) call 0x4001d9b4("USB Port not set!", 0x2b) - the
  generic error reply builder. cmd 0x13 → `mov r0,#0; bx lr` (silent no-op; matches live). Live
  `0x0B → 0d ff 01 00 01 00` = the "USB Port not set" error in protocol form; live 01→`02 ff 01 00` /
  03→`04 ff 01 00` = the same error, short form. **The entire loader command set is gated on USB-port
  init.**
- The flash tier (Ghidra names): `ramloader_read_storage_block` @0x400126bc, `ramloader_cpu_maintenance`
  @0x40016ec8, `ramloader_sd_memory_callback` @0x400085a4 - storage-read machinery is present in the
  loader.
- **0xAB hunt closed (static)**: full-image search, ARM+Thumb, every ref form (cmp imm, literal pools,
  pc-relative adds, movw/movt) - no bRequest 0xAB comparison exists in executable code; the byte
  appears only in data tables. The BB10 profile-B AB/AC vendor requests are BB10-loader-only. The
  dispatch-table rejects are UNCONDITIONAL (default thunk = permanent "USB Port not set!" reply) - that
  table serves a post-load channel tier, not the control frames.
- **The real door at 0x8001:** the loader serves its OWN stage-1 session - hello answered with the full
  756-B info, a FRESH session CRC (`91ca2cca`), and its RAMLoader-mode reply declared write units of
  0x1fc = 508 B. The loader is itself a RAM writer: bootrom loads loader → loader loads the real image.
  The startSend magic `7b092b96` is ABSENT from the loader image (both endiannesses) - the loader
  inherited the block protocol WITHOUT the bootrom's session gate. The 0x8001 second-stage sequence is:
  hello → 0x0B → 0x09 setup → 0x0D → 508-B blocks → verify → exec - NO startSend step. Evidence: live
  hello answer with its own info block; 0x1fc units in the mode table; r49 host-side ramimage classes.

### 4.4 The RTAS server

- Main server loop FUN_00010bcc (rel 0x10bcc): waits for cmd **0xB0** (hello) → replies **0xD0 + 4 B**,
  then emits `D:` + 8 hex digits from the constant DAT_000110c8 = 0x0001000F (a loader/device ID, not
  the PIN). This is the factory RTAS handshake.
- Command families dispatched (cmd byte at +2 of the request object): 0xE4-0xEB/0xE1/0xE7 →
  FUN_00001ef4; 0xF1-0xF6/0xF8-0xFB → FUN_00003264; 0xC0/0xDC/0xEE/0xF3/0xFD → FUN_000132c4; **0xF7**
  present in the switch (BB10 flasher WRITE_CHUNK tag family); **0xEF = reply 0xC7 + session end →
  cleanup + reboot path**; 0x0B → 0xD4.
- The "USB Port not set!" (0x400193ac) handlers at FUN_00019138/154 belong to a different,
  channel-style tier - NOT the RTAS server. Corpus host tool `tools/vdmkenny_rtas_host.py` already
  speaks the 0xB0/0xD0 entry.
- Range validator FUN_0001da14 loops region table DAT_1df24 (unit DAT_1df2c); rejects status 3.
  PageReadEx flash-read strings are in-driver (0x129f8 region): a flash dump verb exists behind the RTAS
  session.
- `get_flash_id()` (CMD_FLASH_ID, 0xF3) does NOT return a 4-byte flash ID: it returns tag **0xC8** with
  a large, mostly-zero structure beginning `ff ff ff ff 00 00 01 00 8f b9 01 00` (last word = 0x0001b98f
  = 112,527). Do not use it as a chip-ID source.

### 4.5 The port-state gate and personas

The RTAS server loop FUN_00010bcc polls with FUN_00018ecc and treats a packet as a message only when
the port object (DAT_00018f84) is in state **5**. The port poll reads the received packet's byte 0 as a
CLASS:

```
if (*(u16 *)(buf + 2) == <received length>) {   // length field must match
    if (buf[0] == 0) FUN_00018c00();            // CONTROL class -> descriptor engine
    else if (buf[0] == 2 && port_state == 5) return 1;   // MESSAGE class -> RTAS server
}
```

- Class 0 (control) → the descriptor engine FUN_00018c00, which switches on byte 4.
- Class 2 (message) → the RTAS server loop, which reads cmd at object+2 = `{total u16}{cmd}{seq}{payload}{crc}`.
- `buf[2..3]` must equal the received length.
- buf IS the raw received frame, proven not assumed: the length test passes when bytes 2..3 are the
  host's own length field, and the engine then reads the host's cmd at buf+4 / persona at buf+8.

Poll preconditions (static): `FUN_00019244(0x20)` must be non-zero (else a fatal path), then
`FUN_00019244(1)` must be non-zero - bit 0 of the status word `*DAT_000193d0`, else the poll returns 0
without looking at channel 2. That status word is read only and written by no code in the image, like
the RX buffer (stack/hardware fed). FUN_00018b60 re-arms the RX buffer (channel 2, 0x4000) after each
packet.

FUN_00018c00 disassembled (ARM, loader image): `ldrb r0, [r6, #4]` → switch on **byte 4** of the
received buffer, jump table of 20 entries (`cmp r0, #0x14; addlo pc, pc, r0, lsl #2` at 0x40018c0c,
table at 0x40018c38). The control frame is `{00 00}{len u16}{cmd}{mode}{00 00}{data}` → cmd at +4,
mode at +5, data at +8.

- **cmd 7** (case 7 @0x18d2c): `add r0, r6, #8` + `mov r2, #0x10` + memcmp against `RIM-BootLoader`
  (0x40018fa4) then `RIM-RAMLoader` (0x40018fb4). On match with port state 0: response
  `{len 0x31}{type 08}{byte5 02}{byte6 01}`, copies 0x19 bytes, port state → **1**.
- **cmd 0x0A** (case 10 @0x18dcc): `ldrb r0, [r6, #5]; cmp r0, #2` (the mode byte) and port state == 1
  → `mov r0,#5; strb r0,[r7]` → port state **5**, response len 8, type 0x10.
- **cmd 0x0B** (0x18e0c): closes the port (state → 0xc); reply type 0x0c / 0x0d.

Full engine dispatch (FUN_00018c00, class 0, switch on byte 4; table at 0x40018c38, 20 entries):

| cmd | target | behaviour |
|---|---|---|
| 0x01 | 0x18c88 | copy 0x4000 RX → TX, reply type 0x0a, len = port[0xc] |
| 0x03 | 0x18ca4 | same copy, reply type 04, sends and calls 0x18b3c |
| 0x05 | 0x18ccc | copies 8 frame bytes, requires frame u16@+0x0a == 1, memcpy 0x14 bytes from 0x19a70 into TX+0xc (device id block) |
| 0x07 | 0x18d2c | persona memcmp at +8 → port state 0 → 1 (reply len 0x31, type 08) |
| 0x0A | 0x18dcc | byte+5 (mode) == 2 and state == 1 → port state 5 (reply len 8, type 0x10) |
| 0x0B | 0x18e0c | closes the port (state → 0xc); reply type 0x0c / 0x0d |
| 0x0E/0x10/0x11 | 0x18e78 | echo: fixed 0x3ff8 byte copy RX+4 → TX+8, reply length = host u16@+2 + 4, clamped at 0x3ffc |
| others | 0x18ec4 | no-op (`pop; bx lr`) |

No engine case takes a host-supplied *address*; the only host-influenced length is the echo's reply
length, and it is clamped. The gate itself is a plain 16-byte string compare with no signature or
password.

Port state 5 is the only state in which the RTAS server polls, so the handshake is exactly:

```
control_frame(0x07, "RIM-RAMLoader\0\0\0")   -> state 1, reply 0x31/type08
control_frame(0x0A, b"", mode=2)             -> state 5, reply 8/type 0x10
then the RTAS command frame
```

Cross-checks that confirm it: case 7 copies exactly 0x19 = 25 bytes = the length of the cmd-7 frame;
case 10 replies with exactly 8 bytes = the length of the cmd-0x0A frame; the live arm replies are these
two responses (`0000310008020100...` = case 7; type 09 = case 7's "already in state 1" when a second
arm is sent).

- The gate is NOT a USB control transfer: no host-side SET_DESCRIPTOR is involved - the gate rides the
  same bulk endpoint as every other frame.
- FUN_00019414 (in the loader) is the USB setup-packet dispatcher: `switch (*(ushort *)(pkt + 2) >> 8)`
  = descriptor type, wIndex at +4, wLength at +6 (standard 8-byte setup packet). Its cases: 1 device, 2
  config, 3 string, 6, and 7 = a vendor descriptor type. wLength is clamped (`if (wLength < len) len =
  wLength`) and zero-length responses are dropped. This dispatcher is separate from the bulk control
  engine above.
- Library: `LoaderSession.open_rtas_port(persona, mode=2)`.

### 4.6 RTAS session open (live sequence)

Wire trace (EP02 out / EP82 in):

```
15:34:49.373 >> 25B  00 00 19 00 07 ff 00 00 "RIM-RAMLoader" 00 00 00 01   stage-0, cmd 7
15:34:49.376 << 49B  00 00 31 00 08 02 01 00 <persona...>                  case 7 -> port state 1
15:34:49.376 >>  8B  00 00 08 00 0a 02 00 00                               stage-0, cmd 0x0A mode 2
15:34:49.377 <<  8B  00 00 08 00 10 02 01 00                               case 10 -> port state 5
15:34:49.377 << 12B  00 00 0c 00 13 02 00 00 00 00 00 00                   device's 0x13 ready frame
15:34:49.939 >> 12B  02 00 0c 00 08 00 b0 00 4b 59 35 00                   stage-2 hello, tag 0x00B0
15:34:49.941 << 16B  02 00 10 00 0c 00 d0 00 ff ff ff ff ea f6 08 fe      stage-2 reply, tag 0x00D0
```

- The reply is exactly what the disassembly predicts: the server answers a cmd 0xB0 message with
  FUN_00018fcc(0xD0, seq, 4, DAT_000110c4) where DAT_000110c4 = 0x4003002c, so the 4-byte payload is
  device RAM content (here `ff ff ff ff`) and the device's tag is 0x00D0 for the 0x00B0 request.
- The sequence that works, in order (all writes in one enumeration):
  1. stage-0 cmd 7 + `RIM-RAMLoader` persona → port state 1
  2. stage-0 cmd 0x0A with mode byte 2 → port state 5
  3. wait for the device's own 0x13 frame (arrives right after step 2, ~1 s)
  4. stage-2 frame, tag 0x00B0 → reply tag 0x00D0
- The gate + hello + descriptor install + two range commands all complete in one enumeration, each
  answered - the loader pipe is not limited to ~3 writes per enumeration (that figure was a host-side
  artifact). The proven opener sequence is: `reboot_to_bootrom -> BootromSession.handshake/load/verify
  -> exec_and_reattach -> re-find 0x8001 -> LoaderSession.open_rtas_port(wait_ready=True) ->
  RTASSession.hello()`; the opener CHECKS the hello reply (0xD0) so a silent loader raises instead of
  being handed back as a healthy session.
- Library: `LoaderSession.open_rtas_port()` then `RTASSession.hello()`; replies parse with
  `_s1_frames.parse_s2` (stage-2), falling back to the inner layout.

### 4.7 The RAM-loader library

- 55 gzip-embedded loaders in Loader.exe-2012 (extraction: zlib wbits 31, trailing-tolerant). ARM
  vector-table images (`02 00 00 EA`), 55,744-201,264 B. 9900 loader @0x986ae8, 9930 @0x90d9e0 (both
  byte-identical to standalone copies); near-9930 variant @0x86a4e8 (789-B delta); family variants
  0x9247a8/0x96fd38; other-chip 0x6d3918/0x6ea6b0. All carry the 0x2c80-0x2d60 underflow window (§12).
- The 9900 loader image links at base 0x40000000 (vector table; entry = base+0).

---

### 4.8 The loader function map

The loader blob is 176,688 B, loads at 0x40000000, and carries 777 functions with no symbols and no
string literals, so the map is built from structure. Two things make it tractable:

1. The decompiler renders a loader RAM global as `DAT_<offset>`, where the offset is from the load
   base, so `DAT_000132a4` is RAM `0x400132a4`.
2. Those globals are mostly POINTERS, and their values are in the blob's initialised data at the same
   offset. Reading the u32 at that file offset resolves them:

| global | value | is |
|---|---|---|
| DAT_000132c0 | 0x41100000 | the flash window |
| DAT_000132b4 | 0x40071e00 | the staging buffer |
| DAT_000132a4 | 0x40030078 | the program record |
| DAT_000136fc | 0x40030078 | the program target (same record) |
| DAT_00012f4c | 0x40030058 | the address shift |
| DAT_000129c4 | 0x40030050 | the chunk limit |
| DAT_00012008 | 0x40030070 | the MCT block index |
| DAT_000132bc | 0x40030034 | - |
| DAT_000110a8 | 0x40030024 | - |
| DAT_000110a4 | 0xb800010c | a hardware register, not RAM |

Resolving these classifies every function by the globals it dereferences.

**Functions that reach the flash window (10).** The write path:

| function | lines | callers | globals |
|---|---|---|---|
| FUN_000132c4 | 208 | 1 | chunk limit, program record, staging, unit |
| FUN_0001323c | 29 | 1 | program record, staging - the flush |
| FUN_000131a8 | 38 | 1 | program record, staging |
| FUN_000130f8 | 44 | 2 | max address, program record, shift, staging, unit |
| FUN_000110d0 | 89 | 2 | unit |
| FUN_000112ec | 79 | 2 | - |
| FUN_00011874 | 64 | 15 | unit |
| FUN_00011c60 | 61 | 1 | unit |
| FUN_00011428 | 56 | 1 | - |
| FUN_0001daf8 | 24 | 7 | - |

FUN_0001323c is the flush, and it is three lines of substance:

    puVar2 = *(u32*)0x400132a4 = 0x40030078        the program record
    FUN_000126bc(*(u32*)0x40030078, 0x41100000)    gate on the recorded address
    FUN_00025da4(0x40071e00, 0x41100000, rec[2])   copy staging -> flash window, length rec[2]

which is the reference's claim confirmed at the instruction level: the destination is the fixed
window base 0x41100000 and the length comes from the third dword of the record at 0x40030078.

**Functions that touch the geometry registers.** The two largest functions in the whole blob are here,
and both read chunk limit, max address, shift and unit:

| function | lines | callers | role |
|---|---|---|---|
| FUN_00022ff0 | 613 | 1 | the largest function; full geometry handling |
| FUN_00021930 | 562 | 4 | geometry handling |
| FUN_00013dc0 | 217 | 1 | the MCT parser (MCT block, resident table, shift, unit) |
| FUN_0001db2c | 185 | 2 | the descriptor/range-table parser (table base, table count) |
| FUN_000228f8 | 184 | 3 | geometry |
| FUN_00002af8 | 181 | 1 | chunk limit only |
| FUN_00024994 | 322 | 4 | max address, unit |
| FUN_00014418 | 145 | 4 | unit |
| FUN_00012a64 | 49 | 4 | the program guard |
| FUN_00013b74 | 48 | 2 | the MCT block to LBA shift |
| FUN_0001da14 | 36 | 3 | the range validator |
| FUN_00011b74 | 16 | 1 | ERASE_ALL_MCT (takes no arguments) |
| FUN_00012f18 | 13 | 11 | the MCT block accessor, the most-called geometry reader |
| FUN_00013c9c | 13 | 2 | the shift accessor |
| FUN_00012ea4 | 10 | 2 | the unit accessor |

**Functions that touch the descriptor buffer 0x400304C0:**

| function | lines | callers | role |
|---|---|---|---|
| FUN_000007f4 | 58 | 4 | the install gate |
| FUN_00000060 | 30 | 8 | descriptor access |
| FUN_00000354 | 24 | 7 | the lazy descriptor read |
| FUN_00000fe8 | 45 | 1 | descriptor access |
| FUN_000005bc | 38 | 3 | descriptor access |
| FUN_000007fc | 34 | 1 | descriptor access |

The busiest hubs, for orientation: FUN_000261f4 (58 callers), FUN_0001d9b4 (45), FUN_00025f20 (41),
FUN_0002610c (38). FUN_00010bcc, the server main loop, has 8 callers and 304 lines.

## 5. RTAS protocol

One logical CFP command set, two wire encodings (stage-2 over the loader's bulk endpoints; F-frame over
serial, §5.8). Everything here is ARM-verified from the loader image (base 0x40000000, file offset ==
relative VA) and confirmed against live exchanges.

### 5.1 The three framings

The first u16 of a frame is a **stage** field; the pids' bulk endpoints carry all three.

```
stage 0  Bootrom    00 00 | len u16 | type u8 | flag u8 | b6 u8 | seq u8 | payload
stage 1  RAM loader 01 00 | len u16 | crc32 u32 | body_len u32 | seq u16 | cmd u8 | dir u8 | payload
stage 2  flasher    02 00 | len u16 | body_len u16 | tag u16 | payload | crc32 u32
                     crc32 = zlib.crc32(frame[4:-4]), body_len = len - 4
```

- stage 1: `crc32 = zlib.crc32(frame[8:])`, `body_len = len - 4`, `dir` 0xF0 host / 0xFF device. The
  bootrom accepts this to receive the RAM loader; the 6-byte `01 00 06 00 06 06` switches to it.
- stage 2: `tag` = command in the LOW byte; direction is NOT encoded in a stage-2 tag (that is the
  stage-1 `dir` field).
- The authoritative framing doc on disk is `bb10-autoloader-protocol/docs/PROTOCOL.md`
  (capture-verified, with `tests/test_frames.py`). Observed stage-2 host request tags: `0x00F7` (data
  write), `0x00DF` (device ack), `0x00C8` (device read reply), and command tags
  `b0, b4, b2, bd, bf, cb, d3, d8, d9, de, e1, e9, ee`; `b0` is the hello.
- The port poll routes `buf[0] == 0` to the descriptor engine and `buf[0] == 2 && port_state == 5` to
  the RTAS server - i.e. stage-0 and stage-2 frames.
- A malformed frame is dropped in silence - there is no error reply. Silence means "never arrived",
  never "command rejected".

### 5.2 Wire message frame and object layout

The message object is **frame + 4** (the body_len field):

| object | size | field |
|---|---|---|
| +0 | u16 | body_len (= len - 4) |
| +2 | u16 | tag; the LOW byte is the command |
| +3 | u8 | direction: 0xF0 host request, 0xFF device response |
| +4 | u32 | ADDRESS |
| +8 | u32 | COUNT / length |
| +0xC | u32 | a third word, read by 0xDC |
| +0x24 | u32 | alternate length (0xEE, taken when body_len >= 0x24) |

- On the wire the range commands are `{02 00}{len u16}{body_len u16}{tag u16}{addr u32}{count u32}` -
  **address at frame offset 8, count at 12**. 0xDC (checksum) and 0xE5 (read) take the IDENTICAL payload.
- The hello on the wire (stage 2, tag 0x00B0) = `02 00 0c 00 08 00 b0 00 <crc32>` (12 bytes); the device
  reply is 16 bytes.
- Direction byte: every captured RIM host frame used 0x00 at obj+3, and live frames used 0xF0. Only the
  0xC0 case actually tests that byte (bit 6); handlers that do not test it (hello 0xB0, descriptor
  0xF1, 0xDC, 0xE5) were reached with either. `--dir 0` reproduces the captured frames byte for byte.
- Evidence for the object layout, all ARM from the loader image:
  - 0xDC checksum, case at 0x40013308: `ldmib r4,{r0,r5}` → addr = *(r4+4), count = *(r4+8);
    `bl FUN_0001da14` validates, then the range is walked with FUN_00001148 (the frame CRC).
  - 0xE5 read, case at 0x40001fe8: `ldrb r2,[r4,#3]`; `ldmib r4,{r0,ip}`; `bl FUN_0001da14`;
    `ldr r8,[r4,#8]` with the count bounded against 0x4000.
  - 0xEE erase, case at 0x400134e0: `ldrh r0,[r4]` (body_len), `cmp r0,#0x24`, then `ldrhs r0,[r4,#0x24]`
    or `ldrlo ip,[r4,#8]`; `ldr r0,[r4,#4]` = addr; `bl FUN_0001dacc` validates.
  - 0xFD stage, case at 0x4001335c: `ldrh r0,[r4]` then `sub r5,r0,#0x10` (payload length =
    body_len - 0x10); `ldr r0,[r4,#4]` = addr.
  - 0xC0, case at 0x4001366c: `ldrb r0,[r4,#3]` then `tst r0,#0x40` - the DIRECTION byte (0xF0 & 0x40),
    i.e. "is this a host request". Then `bl FUN_000131a8`, and if that returns zero, `bl FUN_0001323c` -
    the staging flush.

### 5.3 Tags and reply codes

Server command bytes (FUN_00010bcc): 0xB0 hello → 0xD0 (4-byte payload); 0x15 alive (1-byte payload
0x11); 0xB1 flash id (returns 0xC8, not an ID - §4.4); 0xEF end → 0xC7; 0xD4 error; 0xF7 write-chunk
family; 0xE4-0xEB storage ops. The cmd byte IS the device loader tag.

| command | success reply | notes |
|---|---|---|
| 0xB0 HANDSHAKE | 0xD0 + 4 bytes | proven live; host logs "Connected to BootImage" / "Connected to RAM Image" |
| 0xF1 UPGRADE_MCT_TO_RESIZABLE | 0xF6 + `01 00 00 00` | the host name for the range-table install; does NOT prove the table filled |
| 0xDC checksum | 0xCC + 4-byte CRC (accumulated by FUN_00001148 over the 0x41100000 window, seeded from frame+0x0C) | range-invalid → 0xCE + 1 byte 0x03 |
| 0xE5 read | 0xE9 + `{u32 0x3FE8}{data}`, bound `count <= 0x3FE8` | size error → 0x11 |
| 0xFD program | 0xDF | overflow 0x11; commit-fail 0x15/0xD4 |
| 0xEE erase | 0xDE + `01 00 00 00` | |
| 0xC0 complete | 0x06 | the durability commit |
| 0xEF end | 0xC7 | exits the service loop; send LAST |
| 0xF3 ERASE_ALL_MCT | 0xF4 with 4 bytes | the host name; device side FUN_00011b74(void) -> FUN_00012cd8(0x40030070) |
| 0xF4 GET_NUM_UMPS | 0xF7 + 8 bytes | the host name for this read |
| 0xF5 GET_UMP_INFO | 0xF8 + 68 bytes (bounded by table size) | 0x2b8-stride record table |
| 0xF2 RESIZE_MCT_PARTITION | 0xF5 | host name |
| 0xF6 DOWNGRADE_MCT_FROM_RESIZABLE | 0xF9 | host name |

- `0xCE` + 1 byte `0x03` = the validator's own rejection status (FUN_0001da14 @0x4001DAA0).
- Range-command **SILENCE** (no reply at all) is a different fault: FUN_00000354's flash block read
  returned NULL (the magic is not at the block start) - the descriptor/MCT block is unreadable (§7.2).
- 0xEE → 0xDE and 0xEF → 0xC7 are confirmed both sides. `0xF1-F6`, `0xDC`, `0xD9`, `0xE5` and the
  rest of the table are now **confirmed on the host side** from Loader-2012.exe's own command table
  (section 10.3): each pair below is read from a literal argument of the host's exchange call.

### 5.4 The command gate (frame shape)

FUN_0001db2c (the TLV descriptor parser) is reachable ONLY via FUN_00003264, and every command there is
gated on a frame SHAPE:

```
FUN_00000804() == magic present + header >= 0x10011 + 0x1b AND 0x24 AND 0x1c ALL present
```

The install commands branch on it differently:

| tag | reply | condition to actually install |
|---|---|---|
| 0xF1 | 0xF6 | FUN_00000804()==0 AND its synth FUN_00000c7c returns 1 → requires **0x19 + 0x1a** |
| 0xF2 | 0xF5 | FUN_00000804()!=0 plus payload {selector@+4, u32@+8} |
| 0xF6 | 0xF9 | FUN_00000804()!=0 AND **0x1b + 0x1c** present |

- FUN_0001db2c takes NO arguments - it re-reads the shared buffer at RAM **0x400304C0**.
- A 0xF1 that takes the SKIP branch returns 0xF6 with status 1: status 1 is neither an error nor a
  success and proves nothing; gate on the 0xDC reply instead.
- 0xF6's installer FUN_00000e7c takes one 0x1b (base@+4) + one 0x1c (limit@+8); 0xF1's FUN_00000c7c
  takes a 0x19/0x1a pair (source: Loader-2012.exe VA 0x5D0D50 builder; loader disassembly).
- Companions: 0x18 = optional count-derived words at 0x4003046C/70; 0x19/0x1A = the 0xF1 synth input
  plus a one-entry parser path. Range-only + CRC is sufficient for the PARSER itself - the blocker is
  the command gate.
- The unit is written only by FUN_00013dc0 (the boot geometry probe, default 0x80000) and FUN_00015528
  (measured block size in [0x4000,0x80000]). It is never touched by the host path, so it is not zero,
  and field2=base+size is unit-independent for unit>=1.
- No host-side prerequisite exists: the table is written only by the parser and emptied at boot; the
  device-side geometry probe must have succeeded.

### 5.5 Server behaviour

- The server loop FUN_00010bcc reads `cmd = *(byte*)(object + 2)` and `seq = *(byte*)(object + 3)`.
  The reply builder FUN_00018fcc writes exactly those offsets and computes the CRC over the PAYLOAD
  ONLY (`FUN_00001148(ctx, buf+4, payload_len, 0)`).
- CRC = standard CRC-32: table at 0x40026fc0 (pointer stored at 0x1350), seed 0xffffffff
  (FUN_00001128), step FUN_00001130, final `~crc` (FUN_0000125c). Verified byte-exact against the image
  table and zlib.
- On receipt: the server waits for poll event 1 with cmd == 0xB0, then immediately replies
  FUN_00018fcc(0xD0, <seq from frame+5>, 4, DAT_000110c4) where DAT_000110c4 = 0x4003002c, and appends
  "D:" + 8 hex digits built from DAT_000110c8 = 0x0001000F. **No CRC or length validation of the
  incoming message.**
- cmd is read at `*DAT_000110c0 + 2` and seq at +3. That slot (0x400302d8) is never written by code in
  the image (the literal occurs exactly once, in the data word itself), so the stack fills it at
  runtime with a pointer to the message object = frame + 2.
- While polling, the server also answers poll event 3 with cmd 0x15 (a 1-byte alive payload).

### 5.6 Server command dispatch (FUN_00010bcc main loop)

After the hello the loop reads the command at object+2 and dispatches. This maps every tag PROTOCOL.md
lists as unknown (`b4, b2, bd, bf, cb, d3, d8, d9, de, e1, e9, ee`).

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

Handler notes:
- FUN_00003264 case 0xF1 calls FUN_00000c7c then FUN_0001db2c - the descriptor/upload setup path.
- FUN_00001ef4 case 0xE4 writes a constant (DAT_000021cc) to the caller's buffer: a get.
- FUN_0000287c case 0xDA stores a byte and calls FUN_000159a4; case 0xAF calls FUN_000120d0 with a u32
  from the message and replies cmd 0x29.
- FUN_000132c4 case 0xEE bounds-checks a length from the message against 0x24 before use.
- FUN_000021e8 is the large worker (0x1c8 bytes of stack); it backs the widest tag range, reads only the
  seq byte (msg+3) and memsets locals - a status/info gatherer, not a write primitive.
- FUN_0000287c (0xAF, 0xB3, 0xDA, 0xE0, 0xE8) calls FUN_00012428 (the channel read).
- Also in the loop: FUN_000130f8 non-zero sends cmd 0x15 (alive), and if it returns 0xB it sends cmd
  0xD4 (error) instead; the poll returning 3 also sends 0x15 with payload 0x11.

### 5.6a The dispatch tag space, from the disassembly

FUN_00010bcc loads the command byte at 0x40010e60 and dispatches through THREE jump tables:

    0x40010e60  ldrb r0, [r1, #2]                                  the command byte
    0x40010e64  cmp  r0, #0xe1 ; beq 0x40010fbc ; bgt 0x40010f20
    0x40010e70  cmp  r0, #0xc0 ; beq 0x40010f98 ; bgt 0x40010ed0
    0x40010e7c  sub  r2, r0, #0xaf ; cmp r2, #0x11 ; addlo pc, pc, r2, lsl #2    0xAF..0xC0
    0x40010ed0  sub  r2, r0, #0xd1 ; cmp r2, #0x10 ; addlo pc, pc, r2, lsl #2    0xD1..0xE1
    0x40010f20  sub  r2, r0, #0xe4 ; cmp r2, #0x1a ; addlo pc, pc, r2, lsl #2    0xE4..0xFE

The dispatchable set is exactly those three ranges, 62 tags. Every other byte falls through to the
default handler at 0x40011008. The gaps 0xC1-0xD0 and 0xE2-0xE3 are therefore not loader commands,
which matters because three of the host's own commands sit there: 0xC1 SETAUTHKEY, 0xE2 FIXMISC and
0xE3 ADD_OS_EXTENDED belong to another tier.

Shared case bodies, with the handler each calls:

| target | handler | reached from |
|---|---|---|
| 0x40010f98 | FUN_000132c4 (the flash writer) | 0xC0 and several in the 0xE4 table |
| 0x40010fa8 | FUN_00001ef4 | 0xE4, 0xE5, 0xE6, 0xEB |
| 0x40010fbc | FUN_000021e8 | many across all three tables |
| 0x40010fc8 | FUN_00003264 | 0xF0 and neighbours |
| 0x40010fd4 | FUN_0000287c | 0xAF, 0xE9, 0xB3 |
| 0x40010fec | the EXIT path: `mov r0, #0xc7` then the RTAS send | 0xF1 and the exit family |
| 0x40011008 | the DEFAULT: `mov r0, #0x15` then the RTAS send | any tag outside the three ranges |

Every case body is three or four instructions: load the command byte, load the context pointer, call
the handler, and store the handler's result. None of them checks the descriptor before calling, so the
range checks live in the handlers.

The default handler at 0x40011008 sets the reply status to **0x15**, the generic-failure status of
section 10.3, and sends it. So an unhandled tag is answered, not ignored, and the handled/unhandled
split is externally observable: 0xC1, 0xE2 and 0xE3 (the three host commands in the gaps) draw 0x15
from a loader session. The exit path at 0x40010fec sets 0xC7, which is the R_EXIT value already
recorded for 0xEF.

### 5.7 Handler semantics

**FUN_000132c4** (tags 0xC0, 0xDC, 0xEE, 0xF3, 0xFD):
- 0xEE begin/erase on a range: address at msg+2, length = `*(u32*)(msg+0x12) * *DAT_0001370c` when
  `*msg >= 0x24`; validated with FUN_0001dacc against the descriptor, then FUN_00012cd8 / FUN_00012d74;
  replies tag 0xDE with a 4-byte status (1).
- 0xDC checksum a range: FUN_0001da14 validates (addr = msg+2, count = msg+4), then walks the range
  accumulating with FUN_00001148 (the same CRC routine the frame validator uses); replies tag 0xCC with
  the 4-byte CRC.
- 0xFD stage data: `*DAT_000136fc = *(u32*)(msg+2)` records the target address; copies `*msg - 0x10`
  bytes from msg+6 into the staging buffer, guarded by `(offset + len) < 0x80001` (bounded, no
  overflow); range-checked with FUN_0001dacc; then calls FUN_0001323c (flush) and FUN_000131a8.
- 0xC0 reset/abort (reply tag 6, sets a flag, FUN_000030d8).
- 0xF3 get, replies tag 0xF4 with 4 bytes.

**FUN_00003264** (tags 0xF1, 0xF2, 0xF4, 0xF5, 0xF6):
- 0xF1 / 0xF2 / 0xF6 all call FUN_0001db2c - the TLV descriptor parser - i.e. they install the
  host-supplied (address,size) table. Replies 0xF6 / 0xF5 / 0xF9 with 4 bytes.
- 0xF5 table read: index at msg+4 checked against the table size (`< *puVar6`), then a 68-byte reply.
  Bounded. It indexes a 0x2b8-stride record table at 0x4003e5c0 + id*0x2b8 (52+12 B reply) - NOT the
  descriptor region table.
- 0xF4 replies tag 0xF7 with 8 bytes. 0xF3 returns without replying.

**FUN_00001ef4** (0xE4, 0xE5, 0xE6, 0xEB) calls FUN_0001da14 (range check) + FUN_00025f20 (memcpy): the
validated-range read path.

**The flash write.** FUN_0001323c at 0x4001323c flushes the staging buffer to the flash window:

```
0x40013270  ldr r1, [pc, #0x48]   ; 0x41100000  flash window base
0x40013274  ldr r0, [pc, #0x38]   ; 0x40071e00  staging buffer (DAT_00013708)
0x40013278  ldr r2, [r6, #8]      ; length
0x4001327c  bl  #0x40025da4       ; the write
```

Key loader-data addresses:
- DAT_00013708 (staging buffer) = **0x40071e00**
- DAT_000136fc (recorded target address slot) = 0x40030078
- DAT_00013710 = **0x41100000**, and DAT_0001df30 = 0x41100000 with `*DAT_0001df34 = 0x04000000` → the
  fixed region FUN_0001daf8 validates is **0x41100000 .. 0x45100000 (64 MB)**.

### 5.8 The serial (F-frame / BootImage) tier

- Reply classification by tag byte (frame byte 2): 0x1F timeout (retry ≤3, sleep 300) · 0x0F CRC error ·
  0x2E security failure · 0x2D no RTAS · 0xB5 bugdisp log · 0xD0 Connected-to-BootImage · 0xC8 flash-ID ·
  0xC9 MemCfgTable · 0x15+04 not supported.
- Commands (FUN_10039090 first arg): 0xB1 GET_FLASH_ID · 0xD9 GET_MEMCFGTABLE ·
  0xB2/0xD1/0xD2/0xD3/0xD8/0xE1 = SVN/OS/Kernel/Installer/DSP-OS/App metrics.
- Handshake: rate config (FUN_10030eb0, +0x28 ladder, 1382400-bps class) → send/recv loop → tag 0xD0.
- F-frame reply pattern: cmd = request+0xF000, status 6 / 0x80000000; retry status −0x7ffffff9.
- F-frame commands (serial/COM world): F001 RetrieveBootromMetrics (0x0c) · F002 · F006 PASSWORD · F008
  NukeDevice · F009 setup{base,total} · F004 chunk{addr,len,data}, total 0x14+data, chunk 0x100 · F00A
  verify (0x0c) · F005 execute{base} (0x10). Retry ladder 10×; rate-mismatch string "RAM image load at
  1,382,400 bps…".
- Carrier on Windows: BBCFPCOM → COM (BbDevMgr usbser) → SB ChannelPackets. On raw USB at 0x0001: raw
  F-bytes are silently discarded; SLIP-wrapped and SB-wrapped F-frames wedge the pipe.
---

## 6. SB / JavaLoader world (PID 0x8004)

The composite channel world the JVM exposes at 0x8004 and the 507 recovery screen.

SB packet: `[u16 socket][u16 size=len+8][u8 cmd][u8 target][u8 unk][u8 seq][data]`.

Mode arbiter: per-mode named sockets - RIM_JavaLoader 5, RIM_JVMDebug 6, RIM Desktop 7, RIM Bypass 8
(ChannelPacket mode, max 0x3FFC). Select reply 0x08 = granted (socket LE @reply+5); `09ff`+name echo =
rejected/locked. At 507 recovery only RIM_JavaLoader exists (no modem/radio/diag channel). Arbitration is
per-mode. One JL select per boot; `USB d.reset()` frees the slot on the same boot. JL select needs the
mode table up: settle ≥30 s after enumeration, retry up to 5×.

### 6.1 JavaLoader dispatcher (Jvm.dll FUN_1011fef0)

- 0x66 baud · 0x67 install-open (unk, BE-u32 len) · 0x68 chunks/final-verdict · 0x69/0x7B delete-module ·
  0x6A delete-all · 0x6D handles · 0x7E/0x7D module info · 0x71 device-info · 0x72 CLOSE_AND_RESET ·
  0x78/0x79 metrics · 0x7C time · 0x82 groups · 0x87 screen-dump · 0x89 RECOVER_FLASH · 0x8A-0x8C OTASL ·
  0x8D close (0x64 clean / 0x78 reset-required) · 0x8E stack traces · 0x91 factory reset · 0x95
  force-pending-updates.
- Session: select → open-socket → hello (reply 0x65) → SET_UNKNOWN1 (0x70, two-write, reply 0x64).

### 6.2 Install (put) protocol

- Open: two-write form - `jlcmd(sock, 0x67, unk, 4)` then `jldata(sock, BE-u32 total)`. unk: 1 = valid;
  0 = no reply; 2 = valid only with no prior record this boot.
- Chunks: two-write form - `jlcmd(sock, 0x68, 0, len)` then `jldata(sock, data)`. Max chunk 0x7F8.
  Concatenated/single-frame forms stall or double-count.
- Verdicts: `0x64` accept (install + reset) · `0x6F` signature reject · `0x68` header reject · `0x6A`
  alloc-fail (code_size > 0xFFFF, FUN_10079a10) · `0004` overflow-guard (chunk size + accumulated >
  declared total).
- Limits (507 recovery JVM): 4×2040 = 8,160 B accepted per record; 5th chunk → 0004 guard. Append
  across sessions refused (unk=2 open dead with existing record). Stalled chunks are counted;
  re-sending double-counts. ~2-3 puts per boot; a completed put consumes the session.
- Single-chunk put (1,420 B) completes to verdict 0x64. net_rim_cldc (72,492 B) exceeds the recovery
  window - not installable via this channel.

### 6.3 CMM signature court (FUN_10054a40 verdicts, FUN_100574a0 accept chain)

- Module type must be 8. Policy read FUN_1005a500(h, 0x18, 0x74, &f) requires `(f & 8)`.
- Three verifiers FUN_10052ad0(ctx, mod, KEYID, pubkey, 0x80):
  - KEYID 0x33 → pubkey @Jvm.dll 0x104b6c90 (sha256 80a66afd…)
  - KEYID "RBA" (0x414252) → 0x104b6eb0 (7e7bd0d4…)
  - KEYID "CTPC" (0x43505443) → 0x104b6da0 (ae6f68ae…)
- Third-party fallback FUN_10058720(h, 1, &f) bit 1 = allow-3rd-party-install (IT policy).
- Header sentinels: data_ptr/modinfo_ptr = 0xFFFFFFFF (computed layout); finite wild values rejected.
- Positive-verification-only: empty (0xF5-padded) signature slots fail; no default-accept state.
- Reject string: "no sig from 0x33 or RBA or CTPC and 3rd party app install not allowed".

### 6.4 JVMDebug

Malformed SB 0x00 kills USB for the boot (device keeps running). Commands need attach.

### 6.5 COD format

- COD header: flashid/section/vtable/timestamp/user_version/fieldref/maxtype+reserved/data_section=0xFFFF/
  module_info=0xFFFF/version/code_size/data_size/flags (RIM parser + live + CODExtract, triple-sourced).
  COD v5+ = ZIP-wrapped (0x04034B50). Sibling-COD resources {type_ptr, size, data_ptr} u16s into the
  data segment.
- Signature trailer (min 132 B): {u16 type=0x0003, u16 len=0x0084, KEYID u32, RSA-1024 sig 128 B}; larger
  trailers (300/404/540 B) extend the sig region. Unfilled slots 0xF5-padded.
- On-device install route: the MIDlet installer accepts JADs with `RIM-COD-URL: file:///SDCard/...` or
  `file:///store/home/user/...` (local file, no desktop); JAD integrity = RIM-COD-SHA1 per module; gated
  by the third-party-downloads IT-policy bit.

---

## 7. Flash path

The device's storage model (MCT), the descriptor that gates the loader's range commands, the write path,
and the host's CFP implementation.

### 7.1b Programming: units, staging, and the erase requirement

The program path is FUN_00012a64. Its guard names every constant that governs a write:

    param_4 + (param_2 << (*0x40030058 & 0xff)) <= *0x40030054     address scaled by the unit
    param_4 <= *0x40030050  ||  ((*0x40030050 - 1) & param_4) == 0  chunk limit / power-of-two divisor
    *0x40030070 <= param_1                                          address at or above the MCT block

| constant | meaning | value |
|---|---|---|
| 0x40030054 | frame ADDRESS unit | 0x80000 (the boot geometry probe's default) |
| 0x40030058 | address shift | 0x13, and 2^19 = 0x80000 |
| 0x40030050 | chunk limit | 0x1000 |
| 0x40030060 | max address | - |
| 0x40030070 | MCT block index | 0x10 |

A 0xFD frame records its address (0x40030078), appends its bytes to the staging buffer 0x40071e00
guarded by (offset + len) < 0x80001, then calls FUN_0001323c to flush. The staging is 0x80000 bytes,
exactly one unit, so one frame ADDRESS takes unit/chunk = 128 frames that append into it. That is
why the frames for a unit all carry the SAME address rather than stepping by block.

The device's chunk limit is 0x1000, not the unit: a 0x10000 chunk overflows the stage-2 u16 length
field (a frame is 8 header bytes plus a payload that is itself 8 plus the chunk).

A program requires ERASED flash. A run that sends only 0xFD frames is refused on its first frame;
the 0xEE erase for the partition must precede the programs. Frames, in order:

    0xF1 descriptor (whole table plus the gate types)
    0xEE erase the partition, size in bytes
    0xFD x (units x 128)
    0xC0 commit
    0xDC verify
    0xEF exit

Two device-state facts learned live: a leftover loader at 0x8001 usually has a spent port state and
its gate query (0x07) goes silent, so a session cannot be opened against it; a bootrom window at
0x0001 is the reliable entry, where the opener uploads a fresh loader. The bulk pipe wedges after
roughly 190 units (about 24 MB), which needs a re-enumeration and a resume.

### 7.1a The flash layout (byte addresses) and where the regions come from

The device's own table uses the `(blocks)` chunk types: their values are BLOCK indices, and a
0xEE/0xFD frame ADDRESS is in the same unit. The factory installer `9900mfi.exe` carries two
further MCT-format tables that use the `(addr)` types, and those values are BYTE addresses:

    @0xd7ec0   Flash Chip 0x01000000-0x017fffff (24 MB)  FS Dynamic 0x00010000-0x017effff unit 0x10000
    @0xd7f18   Flash Chip 0x01000000-0x013fffff  (4 MB)  FS Dynamic 0x00010000-0x013fffff unit 0x10000
    both       OS Dynamic 0x01010000, OS NV 0x002000

Both carry unit 0x10000, agreeing with the device table's chunk 0x26. A layout byte address becomes
a frame address as `byte_address // block_size`. Parsed by tools/bb9900/layout.py
(find_tables, regions, block_size, to_frame_addr).

The host maps an image onto those regions through RIM_CFP::Mapping ("Mapping: 0x%08X-0x%08X ->
0x%08X"), set per image type (OS, FS, DSPOS, OSExt).

An SFI's own record ranges are IMAGE LOAD addresses (parse_sfi restricts them to
0x40000000..0x50000000 and 0xFFFE0000.., where the loader runs), NOT flash regions. FlashPlan
therefore takes `descriptor_table=` for the ranges the descriptor declares; without it the plan
falls back to the load addresses and is rejected with 0xCE.

NOTE: firmware/archived-mfi/Configuration.xml is the Storm 9500's configuration
(`<product id="0x06001404" model="Storm 9500">`, mfi MFI-21968-001). It contains no 9900 entry and
is not a 9900 repair input. The 9900's factory installer is host-download/mfi-42383/extracted/
9900mfi.exe with its overlay image.

### 7.1 The MCT

The MCT (Memory Configuration Table) is a NAND **flash block** on the device and the source of its whole
storage model. Source: format strings in RIM's host tool Loader-2012.exe (quote them verbatim when
re-checking).

```
MCT:          block %d
External MCT/HWV:  %sabled
Flash ID: no MCT!        Number of chips: no MCT!
OS Address: no MCT!      Total Size: no MCT!
Block Size: %u           Sector Size: %d
MCT: Error in MCT:
%i,%i,%i (Version, Requested Region, Actual Region)
%-14s     error retrieving partition info
```

- Host region-range string: `ACTIVE MCT NAND: 0x%08X-0x%08X`, alongside `NV:`, `OS NAND:`, `UMP NAND:`,
  `BR:`.
- Fields the host takes FROM the MCT: **flash id, chip count, OS address, total size, block size, sector
  size.** Each is a `no MCT!` error when the table is unavailable, which is what makes the attribution
  certain.
- Structure is chunked: **header** (Num Records, Data Checksum, Header Version, Header Length) then
  **chunks** (`Type: 0x%02X`, Chunk Header, Block Size, Headers Length) then **records** (`ID: 0x%08X`).
  Field offsets/sizes and the checksum algorithm are NOT established.
- `External MCT/HWV: %sabled` is a DEVICE-REPORTED boot-mode field (printed with `Boot Mode:`,
  `Boot OS Count:`, `Factory`, `Expired factory mode`), not a host config path.
- HWV is a version map: `HWV Entry %d: %04d - %04d`; the host reads it under the registry key
  `Software\Research In Motion\BlackBerry\Loader`.
- "Overlay" is an OS-type table: `RAM_FACTORY_OS`, `FACTORY_OS`, `SHIPPING_OS`, `RMA_OS`, `STP_RAMIMAGE`,
  `UNTRUSTED_OS`, plus `Overlay Table: 0x%08X`. That names what `9900mfi_exe_overlay_image.bin` is.
- Region vocabulary (the host's own words): MBR, MCT, Bootrom, Bootrom 2nd, Bootrom RSRV, Flash Chip,
  OS Fixed/Dynamic/Installer/NV, FS Fixed/Dynamic/Fix Min/Nand FAT/Native, AppStore, Apps EFS, Cal
  Working/Backup, MFG Data, Modem EFS, BSNRegion, Branding, BugDisp, Radio Fixed, QualComm NV, NAND Test,
  MMC Enhanced, GP0-3 MMC, Boot0/1 MMC, QNX Partition. Region entries carry virt/phys addresses, sectors,
  blocks, totals and flags. The host resolves "Requested Region" against "Actual Region" - a requested
  range may land in a different region.

Relation to the loader:

- The loader reads the MCT block lazily into RAM **0x400304C0** (via `FUN_00000354 ->
  FUN_00000318(mode 1, 0x400304C0, 0x1000)`).
- The range validator `FUN_0001da14` checks a range against the region table built from the MCT. Its
  multiplier - the "unit" at RAM **0x40030054** - is the MCT's **block/sector size**.
- The resident entry is `{0x181, 0x200f}` with unit 0x80000 (seeded by the boot geometry probe).

Repair route for an unreadable MCT: **`External MCT/HWV`** - the MCT can be supplied from outside the
device. The factory configuration carries `nuke="500"` (a nuke timeout) and `WipeOS=true`, i.e. the
factory flow expects to rebuild a device from the outside.

Factory/repair material on disk: MFI packages (`Configuration.xml` maps hardware IDs to MFI ids; an MFI
blob is an SFI - it begins `7d79ab59`), `9900mfi.exe` with its overlay image,
`loaders/loader-9900-2012.bin` (176,688 B), `Loader-2012.exe`, `BBCFPCOM.dll`.

Established (device loader and host tool, verified against two real MCTs):

- Framing: magic 0x92BE564A at +0; u16 header length and u16 header version (<= 1) at +4; chunks
  from +8 as {type u8, len u8 incl. the 4-byte header, u16 extra, payload...}; terminator type 0xFF
  or len 0; CRC chunk type 0x09, len 0x08, u32 @+4 == zlib.crc32(block[0:crc_offset]).
- Chunk type to region wording: 59 entries, Loader-2012.exe jump table @VA 0x5A0110.
- Self-describing: the loader keeps the block's location in RAM 0x40030070, written only by
  FUN_00013dc0 from the resident MCT - chunk 0x32 -> value@+4; else 0x29 -> value@+8 + 1; else
  0x18 -> value@+8 + 1. The value is a BLOCK INDEX in the flash unit (*0x40030054), not a byte
  address (FUN_00013b74 shifts it to a 512-byte LBA).
- Content: recon/device-day/info-full.bin @0xF4 and bootrom_metrics.bin @0xDC carry complete MCTs,
  byte-identical to each other (19 chunks, CRC 0xC191B54C). Chunk 0x32 holds 0x10, so the block
  index is 0x10.
- The loader's range parser (FUN_0001db2c) accepts chunk types 0x1b/0x1c/0x24/0x22/0x1f/0x20/0x21;
  in this table those resolve to Apps EFS 0x51-0xD0, Modem EFS 0xD1-0x150, FS Nand FAT
  0x2010-0x1FFFF, in block units.
- Code: tools/bb9900/mct.py parses it (parse, ranges, block_index, format_report).

Byte address: index * block size. For this table index 0x10 and chunk 0x26 gives block size
0x10000, so the MCT block is at 0x100000 (1 MiB); under the loader's default 0x80000 it would be
0x800000 (8 MiB). The loader stores the 512-byte-LBA shift as dev->0x34 = *0x4003005C - 9
(ARM 0x40014034). tools/bb9900/mct.py: block_size(), block_lba(), block_address().

MCT commands: 0xD9 -> 0xC9 retrieves the MCT (device FUN_000117fc). 0xF3 -> 0xF4 is the host's
ERASE_ALL_MCT; on the device it is FUN_00011b74 -> FUN_00012cd8(*0x40030070), i.e. it erases the
MCT block itself. The host's "ACTIVE MCT NAND" line (Loader-2012.exe VA 0x949e78, printed at
0x5eac6a) reports the device-supplied range; it does not compute the block.

Repair primitive: 0xF3 erases the target block, then 0xEE (optional) / 0xFD + 0xC0 program the
frame into block index 0x10.

The MCT / descriptor BLOCK is 0x1000 bytes - an accepted descriptor command programs 0x1000 B to
it. This is distinct from the flash BLOCK SIZE (the erase/address geometry unit, 0x10000 for the
captured table). The plan is built by flash.mct_repair_plan() and driven by the CLI's repair-mct
verb, whose frames are, in order:

    F3  ERASE_ALL_MCT      device FUN_00011b74(void) -> FUN_00012cd8(DAT_00012008); takes NO
                           parameters, so the frame payload is empty
    EE  erase block 0x10   1000000001000000
    FD  program 0x10       the 0x1000-byte table, 4a56be92 19000100 at offset 8
    C0  commit             a1d2b792
    EF  exit               cceaab80

Every write verb is dry-run unless --commit is given with --confirm matching exactly.

The table is also carried in the device's own state reply: traffic.log @ 17:17:01.130, a 756-byte
reply with the MCT at offset 0xF4 - the same offset as recon/device-day/info-full.bin - carrying
the same 19 chunks and the same CRC (4cb591c1 little-endian = 0xC191B54C). So the table on disk is
the device's own table, not a reconstruction.

Bootstrap: the primary MCT read is flash BLOCK INDEX 0 (byte 0), one block, from image-baked
defaults. The loader's reset code copies 0x568 bytes from image file 0x29F48 into RAM 0x4002FF48
(ARM 0x40000060), seeding 0x40030074 = 1, 0x40030054 = 0x80000, 0x40030050 = 0x1000,
0x40030060 = 0x80, so FUN_00011874's loop runs once at index 0. FUN_00000528 at 0x40013f60 is the
first MCT access (MCT base = ret + *(u32)(ret+0x94) with ret = 0x40070684), validated by
FUN_00000408. 0x40030074 has one writer (FUN_00013dc0) and one reader (FUN_00011874); the
circularity is broken by the image seed. FUN_000074d0 (flash-ID probe) is a pure read and cannot
drive the read address.

Frame ADDRESS units: BLOCK indices. The device multiplies both the frame ADDRESS and the
validator's table bounds by unit = *0x40030054 (block bytes); LENGTH stays bytes. Live RIM session
in traffic.log @ 17:17:07.993: tag 0xDC, ADDRESS 0x00000181, LENGTH 0x00001000, and 0x181 is
byte-for-byte the descriptor's own TLV 0x19 region field. Host side: FUN_1002ea60 (ERASE_SECTOR)
puts region.base into the frame verbatim (the block/byte modes cancel); its "ERASE_SECTOR 0x%X:0x%08X"
print is block-index : byte-address. Device side: FUN_0001335c (0xFD) stores obj+4 into 0x40030078
verbatim; FUN_00012f18 compares the frame ADDRESS directly to *0x40030070.

The SFI's record ranges are IMAGE/RAM LOAD addresses (parse_sfi restricts them to
0x40000000..0x50000000 and 0xFFFE0000.., where the loader itself runs) and are NOT descriptor
regions. Passing 0x467071f1 declares block 0x467071f1, which the device multiplies by the block
size and rejects with 0xCE/0x03 - the observed rejection. descriptor_frame now refuses such values.
The descriptor's regions are the MCT's block-index ranges (Apps EFS 0x51-0xd0, Modem EFS 0xd1-0x150,
FS Nand FAT 0x2010-0x1ffff for this table).

Not established: the byte offset of the MCT inside block 0 (data-dependent signature scan; no 9900
block-0 dump exists).
MCT's correct content source.

### 7.1c The CRC primitive, and why zlib.crc32 is exact

Both the MCT checksum and the frame checksum come from one function, Loader-2012.exe FUN_005d4160:

    void FUN_005d4160(u32* state, const u8* buf, u32 len)
    {
        for (i = 0; i < len; i++)
            *state = (*state >> 8) ^ table[((buf[i] ^ *state) & 0xff)];
    }

- It is table-driven and reflected, one byte at a time, with the table at VA 0x009459a8.
- The first argument is a pointer to the CRC STATE, not the buffer, so it is streaming: callers can
  accumulate across calls. That is why the frame sender can checksum a buffer whose trailer it then
  overwrites (section 10.6).
- It seeds and finalises nothing itself. The callers seed 0xFFFFFFFF and invert the result.

Verified: the 256-entry table at 0x009459a8 is byte-identical to the standard reflected CRC-32 table
(polynomial 0xEDB88320), and replaying the loop with seed 0xFFFFFFFF and a final inversion reproduces
`zlib.crc32` exactly. On the real device MCT all three agree: the stored CRC at chunk offset 0xD4 is
0xC191B54C, the replayed host loop gives 0xC191B54C, and `zlib.crc32(mct[0:0xD4])` gives 0xC191B54C.

So `mct.py`'s `zlib.crc32(block[0:crc_offset])` is exact rather than merely close, and the same
function is the right primitive for the frame trailer.

### 7.1d The host's geometry derivation, and the NAND gap

Loader-2012.exe FUN_004a9d00 (the ARM programmer's geometry) walks the MCT and computes the flash size:

    for each MCT_FLASH_CHIP (type 3) chunk:
        chip index and count = the bytes at chunk+2 and chunk+3, printed as "MCT Flash chip %d/%d"
        size = *(u32*)(chunk + 8) - *(u32*)(chunk + 4) + 1        end@+8 minus start@+4
        total += size
    with no MCT: total = 0x800000, logged "No MCT, assuming 8M device"
    print "Total physical flash space: %dK"  = total >> 10

    gated on platform id 0x104, 0x404 or 0x4000404:
    for each MCT_FS_FIXED (type 7) chunk:
        size = *(u32*)(chunk + 0xC) - *(u32*)(chunk + 8) + 1      end@+0xC minus start@+8
    total = fixed_fs + chip_count * 0x10000, then + 0x200000 if non-zero

So the per-type field offsets differ: FLASH_CHIP reads a span at +4/+8, FS_FIXED at +8/+0xC, and the
sizes are BYTES (the no-MCT fallback of 0x800000 is the 9900's 8 MiB, printed as 8192K).

**The 9900 exercises the other branch.** Its own MCT carries no type-3 chunk: it carries 0x1D,
MCT_FLASH_CHIP_NAND, which the legacy loop above does not read, so for this device FUN_004a9d00 sums
zero and takes the 8M fallback. The NAND path is a different function (FUN_005cfa10, which looks up
MCT_FLASH_CHIP_NAND, MCT_MAPPING and MCT_FLASH_CHIP by name) and its field offsets have NOT been read.
`mct.py` therefore carries FIELD_OFFSETS for 0x03 and 0x07 only, with the NAND types explicitly
recorded as not established rather than guessed. The device's 0x1D chunk does hold two dwords that
look like (0, 0x1FFFF), which is a plausible span, but that is not evidence.

### 7.1e Two MCT flavours: the factory's legacy set and the device's NAND set

The 9900's MCT exists in two flavours whose chunk-type sets are disjoint apart from the CRC chunk.
Verified by parsing both:

| source | chunk types | Flash Chip | FS Dynamic unit |
|---|---|---|---|
| `9900mfi.exe` @0xD7EC0 (8 MiB) | 0x02 0x03 0x05 0x08 0x09 0x0A | 0x01000000..0x017FFFFF | 0x10000 |
| `9900mfi.exe` @0xD7F18 (4 MiB) | 0x02 0x03 0x05 0x08 0x09 0x0A | 0x01000000..0x013FFFFF | 0x10000 |
| the device's own (`info-full.bin` @0xF4) | 0x09 0x18 0x19 0x1A 0x1D 0x1E 0x20 0x21 0x22 0x23 0x25 0x26 0x2B 0x31 0x32 0x36 | none, it carries 0x1D | - |

Only `0x09` (the CRC chunk) appears in both. The factory tables are the LEGACY set: byte-address region
types 0x01-0x17, which is what `layout.py`'s ADDR_REGION_TYPES reads and what the host's geometry loop
in 7.1d iterates. The device's own table is the NAND/MMC set, which that loop does not read.

Consequences worth holding on to:

- The host's region model for a 9900 comes from the FACTORY table, not from the device's. A tool that
  reads only the device's MCT sees no Flash Chip chunk and no byte-address regions at all.
- The factory tables give the block size directly (FS Dynamic unit 0x10000) and the sector size
  (OS NV unit 0x2000), which is where the 64 KiB block / 8 KiB sector pair comes from.
- The descriptor we install (from `info-full.bin` @0xF4) is the device's NAND-flavour table, and the
  types the installer collects (0x1c, 0x22, 0x1b, 0x1f, 0x24, 0x20, 0x21) are all NAND types, so the
  two are consistent with each other even though neither matches the factory table.

### 7.2 The descriptor (flash-backed)

- **0x400304C0 is a flash-backed descriptor buffer, NOT the RX buffer.** The RTAS RX buffer is
  **0x40101F34**; replies live at **0x40102F34**; the port state object is at **0x400302C4**.
- 0x400304C0 has exactly two writers: `FUN_00000354 -> FUN_00000318(mode 1, 0x400304C0, 0x1000)` = a lazy
  one-shot FLASH BLOCK READ (behind flag 0x4002FF48); and `FUN_000007f4/FUN_000007fc` = re-encode the
  descriptor, then `FUN_00000318(mode 2)` = PROGRAM 0x1000 B BACK TO THE FLASH DESCRIPTOR BLOCK.
- **Every descriptor-path reader goes through that read** - the gate FUN_00000804, the walker
  FUN_000004e8, the header gate FUN_000117fc, the parser FUN_0001db2c, the synths FUN_00000c7c/0e7c/0870
  - so **the host stage-2 payload is NEVER consulted.** A descriptor frame built host-side installs
  NOTHING; the real delivery is a flash write of the descriptor block, and content changes require a
  block write plus a fresh read.
- **0xF1 / 0xF2 / 0xF6 are FLASH-WRITING, not RAM-only:** an accepted one makes FUN_000007f4 program
  0x1000 B to the descriptor block. It writes a re-encoding of the RESIDENT block, not the host payload,
  so the descriptor command alone triggers the write (no 0xFD pre-staging).
- **0xF5 is NOT a descriptor read.** Case 0xF5 indexes a 0x2B8-stride record table at
  `0x4003E5C0 + id*0x2B8` (52+12 B reply).
- The resident entry is `{0x181, 0x200f}`, unit 0x80000. The validator bound `(limit+1)*unit` (no base
  term) then accepts only addresses up to ~0x200f, so there is **NO writable scratch range until the
  descriptor block is rewritten**. The bootstrap is a FLASH WRITE of the descriptor block (erase → 0xFD →
  0xC0) BEFORE any 0xF1; the descriptor is read at boot, so this block is boot-critical.
- **Range-command SILENCE (no reply at all)** means FUN_00000354's flash block read returned NULL - the
  magic is not at the block start, so the descriptor/MCT block is unreadable. `0xCE` + `0x03` is what the
  validator emits when it RUNS. (Distinct faults, distinct fixes.)
- Host builder: `Loader-2012.exe` VA **0x5D0D50** emits
  `{magic 0x92BE564A}{header 0x0001001A}{region TLVs}{09 08 00 00}{zlib.crc32}{FF FF FF FF}`, total =
  body + 20. BBCFPCOM.dll never builds it; it validates received magic frames at 0x100194D6 / 0x100195FA
  / 0x1002B16F (`cmp [buf],0x92BE564A`; `cmp word[buf+6],1` = the header>>16 ≤ 1 gate).
- Verified descriptor for the 9900's 16 spans, minimal whole-image form (56 B):
  `4a56be921a0001001b0c0000f1717046886bfeff240c0000f1717046886bfeff1c0c0000f1717046886bfeff09080000b74e27c7ffffffff`

### 7.3 Region validation

**Two distinct region structures - do not conflate them.**

1. The **descriptor-populated table** - the one every range command validates against:
   - table : loader RAM **0x4010AD8C** (50-entry (address,limit) table)
   - count : loader RAM **0x40030460**
   - unit : loader RAM **0x40030054** (runtime page/sector size, seeded at device init)
   - Sole writer: `FUN_0001db2c`, the TLV descriptor parser reached from 0xF1/0xF2/0xF6.
   - Table/count/unit all live in RAM beyond the loader image, so none can be read out of the image
     statically. The validator is `FUN_0001da14`; its rejection is status 3, replying tag **0xCE** with
     the 1-byte **0x03**.
2. A fixed device-resident **4-entry** table at loader RAM **0x40101E00**, built by the flash probe
   `FUN_00013dc0`. It is NOT what the range validator walks - never substitute it for the descriptor
   table.

- The validator's acceptance test (ARM @0x4001da80..0x4001da8c: `subs/sbcs/movhs`) is
  `unit*addr + (length - 1) <= (limit + 1) * unit` (the UPPER BOUND) with **NO base term**. `base` only
  acts as a floor: the ARM skips an entry whose base is above the operation address
  (`subs r0, addr - base; sbcs r1; blo -> next entry`).
- `unit` is the runtime global at loader RAM 0x40030054. It is BSS/RAM, written by no code in the image,
  so its value is not statically recoverable; with unit == 0 the bound collapses to `length - 1 <= 0` and
  rejects everything.
- The validator's table is RUNTIME, not static: at VA 0x4001df24 the loader holds the literal `0x4010ad8c`,
  and at 0x4001df2c the literal `0x40030054` - both RAM addresses beyond the 176,688-byte loader image
  (0x40000000..0x4002b230). The bytes 0x4001df00..0x4001df4c are a literal pool (`0xe12fff1e` = `bx lr`,
  then 0x4010ad8c, 0x40030460, 0x40030054, 0x41100000, 0x4002802c, 0x40030070, 0x000001cd, 0x07001204,
  0x40030464, 0x4003005c, 0x4003046c) and 0x4001df50 onward is code. So the region map cannot be read
  statically; what populates the table is either the descriptor install (FUN_0001db2c via 0xF1/0xF2/0xF6)
  or something else (a device query, a flash probe at init).
- The bootrom masks (§3.4) are the bootrom's own windows and are NOT what the loader validator uses:
  0x41100000 sits inside the last bootrom window, but the loader validator rejects it with 0xCE/0x03.

### 7.4 Write path: erase / stage / program / verify / commit

- `FUN_00025da4` is **`memcmp`** (Thumb, behind `add ip,pc,#1; bx ip` at 0x40025da4), NOT a write. Four
  of its five call sites are ordinary compares.
- The "flush" FUN_0001323c is `FUN_000126bc(target, 0x41100000)` (read flash → window) +
  `memcmp(staging 0x40071e00, window 0x41100000, len)` = a **READ-BACK VERIFY**, not a write.
- The real program is `FUN_000131a8` (0x400131a8) → FUN_000130f8 → FUN_00012a64 → FUN_00012574 →
  FUN_00014a18; called immediately BEFORE the verify in both the 0xFD and 0xC0 paths.
- **0xFD**: data source = obj+0xC (= frame+0x10); data length = `obj+0 - 0x10`; the trailing 4 bytes are
  a CRC32 and are NOT programmed. `obj+0` is the total object length. The staging `offset` is a RUNNING
  offset in `*0x40030080` (staging base 0x40071e00, 512 KiB) and is NOT derived from the address. Bound
  is `cmp r1,#0x80000` (512 KiB). **COUNT (obj+8) = the number of 0xFF pad bytes appended after the
  data** - not the data length, so 0 for a plain program.
- **Flush trigger**: exactly TWO callers - 0x4001340c (0xFD, only when the pending flag 0x40030090 is
  set, after the program) and 0x40013690 (0xC0). Not every 0xFD.
- **Address**: the flash address is the recorded target **0x40030078**, passed into the driver - so the
  declared address IS honoured. The memcmp touches only the fixed 0x41100000 window and the fixed
  0x40071e00 staging. Flash latch poked: `0xb800010c = 1`. No chip-erase exists anywhere in the image.
- **0xEE**: the length multiplier is `*0x40030054` (a RAM global set at runtime, NOT in the image).
  Short form (`body_len < 0x24`): length = COUNT (obj+8) - **use the short form for a plain range
  erase**. Long form: obj+0x24 x UNIT. Erase is a unit/sector erase through the partition-table
  translator. `obj+0x10 == 3` suppresses the erase.
- **0xC0**: gate = `tst dir,#0x40` (the only such test in the image; true for 0xF0 and 0xFF) AND caller
  status == -1. Success = program → verify → clear write context → reply **0x06** → `0x40030024 = 1` →
  FUN_000030d8 (reset). **This IS the durability commit.**
- **Ordering**: NO erase-before-program enforcement. The hard precondition is descriptor /
  partition-table coverage (FUN_0001da14, table 0x4010ad8c, count 0x40030460) - otherwise reply `0xCE`
  with 1 byte `0x03`. No per-sector written state; only one global pending-staging flag (set by a
  successful 0xEE).
- **0xEF**: dispatcher case → reply **0xC7**, sets local_3c=1 so the service loop tears down and returns
  (exit). Send it LAST; required to end cleanly.
- Tags: 0xFD → 0xDF (overflow 0x11; commit-fail 0x15/0xD4); 0xEE → 0xDE payload `01 00 00 00`; 0xC0 →
  0x06; 0xEF → 0xC7; range-invalid → 0xCE / 1 byte `03`.
- Caveat: the bottom driver core (FUN_0000919c / FUN_0001489c) sits behind a device-ops table and was
  not fully reversed; it does not affect the protocol, ordering or tag verdicts. Reusable artifact:
  `research/armdis.py` (annotated ARM/Thumb disassembler + desync-immune BL-site scanner).

### 7.5 Descriptor frame format

```
{u32 magic 0x92BE564A}{u32 header 0x0001001A}{12-byte range TLV...}{8-byte CRC TLV}
```

- **The header word MUST be 0x0001001A.** `FUN_000117fc` rejects any frame whose `frame[4] >> 16 > 1`.
  Carrying the range count there (e.g. `len<<16`) gets the frame DROPPED BEFORE ANY TLV IS READ, which
  leaves the region table empty and makes every range command answer 0xCE/0x03. Host builder total =
  body + 20 (Loader-2012.exe VA 0x5D0D50; §7.2).
- **TLV = {type u8}{len u8}{2 ignored bytes}{value}**, and the length counts the WHOLE TLV including its
  4-byte header. The loader reads the value at +4 and ignores +2/+3. So a range pair is 12 bytes:
  `1C 0C 00 00 <addr u32> <addr+size u32>`, and the CRC TLV is `09 08 00 00 <crc32>`.
- **The validator has NO base term.** Its bound is `(field2 + 1) * unit`, so field2 must be an
  address-like LIMIT (`addr + size`), NOT a byte size.
- Gate requirement for the frame to reach the installer (see §5.4): TLV types **0x1b AND 0x24 AND 0x1c**
  all present. A 0x1c-only frame takes the SKIP branch and installs nothing. `descriptor_frame` must be
  able to emit the full 0x1b/0x24/0x1c set.
- Verified example, 2 ranges (40 bytes):
  `4a56be92 1a000100 1c0c0000 00001041 00101041 1c0c0000 00101041 00201041 09080000 c515e23d`
- `FUN_0001db2c` is the sole writer of the region table (base RAM 0x4010AD8C, count RAM 0x40030460, unit
  RAM 0x40030054). It also runs at loader start with an invalid frame and EMPTIES the table - so 0xDC/0xE5
  always fail until a descriptor is installed.
- **Gate on the 0xDC reply, NOT on 0xF6**: 0xF6's status 1 comes from a branch that SKIPS FUN_0001db2c, so
  it does not prove the table was filled.

### 7.4b2 0xF1 is a ONE-SHOT conversion, and that is why the table is empty

`FUN_00000804` returns **1 when the block already carries 0x1b AND 0x24 AND 0x1c**, 0 otherwise. The
0xF1 and 0xF2 cases test it with OPPOSITE polarity:

    case 0xf1:
        iVar2 = FUN_00000804();
        if (iVar2 == 0) { local_20 = FUN_00000c7c(); if (local_20 == 1) FUN_0001db2c(); }
        else            { local_20 = 1; }                       // SKIP - table not filled
    case 0xf2:
        iVar2 = FUN_00000804();
        if (iVar2 != 0) { local_20 = FUN_00000870(...); if (local_20 == 1) FUN_0001db2c(); }

So 0xF1 installs ONLY when the block still LACKS the fixed chunks - i.e. while it is still in the
factory shape with 0x19/0x1a. That is why the FIRST 0xF1 worked and every later one does not: after the
conversion the gate returns 1, 0xF1 takes the skip branch, replies 0xF6 with status 1, and the table
stays EMPTY. 0xF2 runs on the opposite condition, which is why it is the one that still reaches
FUN_0001db2c.

**This is the mechanism behind "gate on the 0xDC reply, NOT on 0xF6"** (7.3): the 0xF6 status 1 is
literally the skip branch, so it proves nothing about the table.

Measured, with 0xF1 then 0xF2 then the probes:

    0xF1 -> 0xF6 status 1 (skip, expected)
    0xF2 -> 0xF5 payload 01 (FUN_0001db2c ran)
    0xDC (0x181, 1 block) / (0x182, 1 block) / (0x183, 7821) / (0x181, 7823)  -> ALL 0xCE

So even with the parser reached, a request exactly matching a table entry is refused. **The
FUN_0001da14 accept rule in 7.4b is therefore still not right**, and the refusals are not explained by
an empty table either. Treat the validator's semantics as OPEN.

### 7.4c The descriptor block is FROZEN once 0x19/0x1a are consumed (measured)

Measured on the brick, in a serving session. The resident table is rebuilt only by the 0xF1/F2/F6 path:
FUN_0001db2c zeroes the count at 0x40030460 FIRST, then returns early on any failure, so **the table is
EMPTY at boot and every range is refused until an install runs.** (This is why 0xDC refuses everything
in a session where no install has been sent - a fact that cost several wasted probes.)

The install's input is the RESIDENT block, not the frame (7.2). FUN_00000c7c derives the fixed chunks
from the resident block's 0x19/0x1a; FUN_0001db2c then parses the block's 0x1b/0x1c/0x24/0x22/0x1f/
0x20/0x21 chunks into the table; FUN_000007f4 writes the result. Consequences, all measured:

- The FIRST 0xF1 found 0x19/0x1a in the factory block and consumed them, producing
  `(385,385) (386,386) (387,8207)` - which SPLITS the OS partition (385..8207) across three entries.
- A SECOND 0xF1 carrying `dynamic=(383,8207)` changed NOTHING: the resident block no longer holds
  0x19/0x1a, so the derivation has no source and the block is left as-is. The frame payload is not
  consulted, so the ranges cannot be set from the host.
- 0xF2 (FUN_00000870) rebuilds the block from a frame value and programs it via FUN_000007f4, which
  bypasses the validator - so it looked like the way out. It is NOT: `0xF2` with the 0x1b selector and
  value 7823, and then with value 16, both replied `0xF5` with payload `01 00 00 00` (i.e. 1, the
  success/skip code) and left the block byte-identical. FUN_00000870 returns 1 WITHOUT writing when
  `aiStack_278[2] == uVar5`, the aligned value already equal to the current block count.

**The 3-chunk idea was tested and REFUSED.** The entries `(385,385) (386,386) (387,8207)` together
cover 385..8207, so writing them as three separate requests looked like the way through - and the
earlier refusals of those exact ranges were meaningless, because they came from sessions with no
install sent (empty table). Measured with the install sent FIRST and the table confirmed populated:

    0xF1 -> 0xF6 ; entries (0x51,0xd0) (0xd1,0x150) (0x181,0x181) (0x182,0x182) (0x183,0x200f) (0x2010,0x1ffff)
    0xDC (0x181, 1 block)     -> 0xCE
    0xDC (0x182, 1 block)     -> 0xCE
    0xDC (0x183, 7821 blocks) -> 0xCE
    0xDC (0x181, 7823 blocks) -> 0xCE

So a request that EXACTLY matches one of the table's own entries is still refused, with the request's
scaled end equal to the entry's scaled end (`(end+1)*unit`). The accept condition is therefore NOT
"the request fits one entry" as read from FUN_0001da14 - that reading is wrong somewhere, and the
boundary behaviour is unit-independent (both sides scale by the same unit), so the unit value is not
the explanation either. **Do not act on the FUN_0001da14 model in 7.4b; it is disproven by these four
measurements.** The correct rule is still unknown.

**Net effect: the ranges are frozen at `(385,385) (386,386) (387,8207)`, the validator requires a whole
request inside ONE entry, and therefore NOTHING in the partition is writable.** The descriptor block is
also not reachable by 0xEE/0xFD - measured: 0xDC refuses `(0x10, 1 unit)` and `(0x10, 1 block)`, so the
"bootstrap = erase the descriptor block" route cannot run either. The only writer of that block is
FUN_000007f4, driven by 0xF1/F2/F6, and it re-encodes the resident content.

Do NOT run 0xF3 (ERASE_ALL_MCT -> FUN_00011b74 -> FUN_00012cd8(*0x40030070)): it erases the descriptor
block with no validator, and FUN_00000354's flash read then returns NULL, so FUN_00000804's gate fails
and the block can never be rebuilt. It is the one unrecoverable step.

Route left: A21 - RIM's own tool drives the device as mass storage (PID 0x0007, IOCTL_STORAGE_*), which
does not go through this validator at all.

### 7.4a The erase payload and the range validator, read from the decompile

`FUN_000132c4(param_1, param_2, param_3, param_4)` is the 0xEE/0xFD/0xDC handler. **`param_2` is a
`ushort *`**, so `param_2 + N` sits at byte offset 2N - which is what resolves every field below.

    if (param_1 == 0xee) {
        if (*param_2 < 0x24)  iVar5 = *(int *)(param_2 + 4);                    // byte +8  = payload+4
        else                  iVar5 = *(int *)(param_2 + 0x12) * *DAT_0001370c; // byte +0x24 = payload+0x20
        FUN_0001dacc(*(undefined4 *)(param_2 + 2), 0, iVar5, 0, mode, &local_28, 2);  // byte +4 = payload+0
    }
    else if (param_1 == 0xdc) {
        iVar5  = *(int *)(param_2 + 2);                                        // payload+0 = start
        iVar12 = *(int *)(param_2 + 4);                                        // payload+4 = length
        FUN_0001da14(iVar5, 0, iVar12, 0, mode, &local_28);
    }

So the payload is `{start u32, length u32}`, the body length at byte 0 picks the branch, and
`DAT_0001370c` resolves to `0x40030054` - the unit register. The long branch is therefore exactly
`blocks x unit`, the same quantity the short branch takes literally. **0xDC takes `{start, length}` in
the same units**, so it is a usable read-only check of any range before a write.

### 7.4b The units, and why 0xCE happens

`FUN_0001da14(param_1, param_2, param_3, ...)` is the validator:

    uVar4 = *DAT_0001df2c;                                   // the unit, = *0x40030054 = 0x80000
    lVar1 = uVar4 * (entry_end + 1);                         // the entry's scaled end
    uVar2 = param_1 * uVar4;  iVar3 = uVar2 + param_3;       // the request's scaled end
    ... accepted iff the request's scaled range fits inside the entry's

`param_1` is a BLOCK index (multiplied by the unit) and `param_3` is added to it **unscaled**, so
`param_3` is in BLOCKS x unit. That is the whole reason a bare block count is wrong and the host's
long form (`blocks x *0x40030054`) is right.

**The request must fit inside ONE entry, not merely inside the union of the entries.** The table
installed by a plain 0xF1 - the device derives 0xF1's ranges from 0x19/0x1a, see 7.6c - comes out as
`(385,385) (386,386) (387,8207)` when 0x19 = 385. The partition is 385..8207, so no single erase fits
and the device replies `0xCE`. Installing with `0x19 = PART - 2` gives `(383,383) (384,384)
(385,8207)`, which does fit, and the erase is accepted.

Accepted at 0x13 and applied: the erase payload is the host's 36-byte form with the block count at
+0x20, and the install must override the dynamic span to `(PART - 2, PART_END)`.

### 7.5a The 0xF1 and 0xF2 payload forms, host vs ours

The host's own senders give both payloads exactly (Loader-2012.exe FUN_005e09d0 and FUN_005e08f0):

    FUN_005e09d0  UPGRADE_MCT_TO_RESIZABLE  0xF1 -> 0xF6
        *(u8*)(dev + 0x24) = 0xff            the payload byte
        FUN_005db810(0xf1, 0xf6, 0, &status, 1, timeout)     payload length 1
        success requires the reply's first payload byte == 0x01

    FUN_005e08f0  RESIZE_MCT_PARTITION      0xF2 -> 0xF5
        *(u32*)(dev + 0x24) = <base>         payload dword 1
        *(u32*)(dev + 0x28) = <size>         payload dword 2
        FUN_005db810(0xf2, 0xf5, 0, &status, 8, timeout)     payload length 8
        success requires the reply's first payload byte == 0x01

So the vendor's 0xF1 payload is a SINGLE BYTE, 0xFF, and 0xFF is the TLV list terminator (mct.py
END_CHUNK_TYPE). The device-side parser (FUN_0001db2c) reads a TLV list terminated by 0xFF, so the
host's payload is an EMPTY list: "upgrade the MCT to resizable, no ranges supplied, use your own
defaults".

Our `descriptor_frame_from_table` sends a full 260-byte table for the same command, and the device
also accepts it (0xF6). Both are therefore valid, and the difference is meaningful: the vendor asks
the device to derive the layout, while we supply the ranges explicitly. The reply's first payload byte
is 0x01 on success in both cases, which is what `R_DESCRIPTOR = 0xF6` with payload `01 00 00 00`
already recorded.

This narrows two unknowns: the 0xF1 payload form is a TLV list terminated by 0xFF (an empty one is
legal), and the 0xF2 payload is two u32s.

### 7.5b MEASURED: the 0xF1 install DID take effect, and the erase failed on units

CORRECTED by evidence. An earlier reading of this section concluded that the 0xF1 ack was hollow and no
table was installed, on the strength of a following erase being refused `0xCE`. A capture taken after
those writes shows otherwise: `recon/device-day/mct-readback.bin`, 244 bytes, parses at offset 0 as a
valid MCT, `crc_ok=True`, with 20 chunks and header length 0x1A - and 0x1A is exactly what the host's
own builder writes (`_Dst[1] = 0x1001a`, section 10.5), where the factory table carries 0x19.

| | header len | chunks | gate types 0x1b/0x24/0x1c |
|---|---|---|---|
| the factory table (`info-full.bin` @0xF4) | 0x19 | 19 | absent, it carries 0x19 and 0x1A |
| the readback after our 0xF1 | 0x1A | 20 | **present**, and 0x19/0x1A are gone |

And the ranges the readback yields cover the partition:

    (0x51,0xD0) (0xD1,0x150) (0x181,0x181) (0x182,0x182) (0x183,0x200F) (0x2010,0x1FFFF)

0x181, 0x182 and 0x183-0x200F together cover the OS partition, which is what the erase targets.

So the install worked and the table is usable. The `0xCE` had a different cause, found in 7.4a: our
erase payload paired a block index with a BYTE count, so its end (`0x181 + 512,622,592`) was far outside
the table, and the refusal was correct for what we sent. Both readings agreed that the erase was refused;
only the attribution was wrong, and it was wrong in the direction of doubting working code.

One open question the readback raises: the range 0x181-0x200F is covered by THREE entries, not one.
Whether the validator accepts a range that spans entries, or requires it to sit inside a single entry,
is not established. The erase we now send is the whole partition in one range.



The caveat that "an accepted 0xF1 does not prove the region table filled" now has a mechanism and a
measurement. A run that sent our 260-byte descriptor frame and then the erase:

    22:32:03.059  << 0x13 02                                  the device's ready signal
    22:32:03.059  >> 0xEE erase addr=0x181 len=0xF4700000
    22:32:03.060  << 0xCE                                     RANGE-INVALID
    22:32:03.061  >> 0xFD program ...                         (the device then left the bus)

`0xF1` answered `0xF6` and the erase was still refused with `0xCE`, "the flash region specified is out
of range". So the ack means the frame parsed, not that a table was installed: after our descriptor
frame the range table still does not cover 0x181, which is the partition's own first unit.

The host's payload form is the obvious thing to try next, and it is the opposite of ours. Per section
7.5a the vendor sends ONE byte, 0xFF - the TLV terminator, an empty list, meaning "upgrade the MCT to
resizable and use your own defaults". We send a full table. If the device's parser treats the leading
bytes of our MCT-format block as a chunk rather than skipping them, our frame parses to something
unusable and the table is never replaced, which is exactly what `0xCE` says.

Not tried, and not to be tried without a deliberate decision: a `0xF1` carrying the single byte 0xFF
from a bootrom-opened session, then the erase, then the programs.

### 7.5c The descriptor installer, FUN_0001db2c, read in full

This is the function the range table comes from, and it explains the silent failure in 7.5b. Its
structure:

    *count = 0
    range = FUN_000117fc(&start, &end)          resolve the payload's own span
    if (!range) return
    crc_chunk = FUN_000004e8(9, 0)              find the CRC chunk, type 0x09
    if (!crc_chunk) return                      no CRC chunk -> NOTHING IS INSTALLED
    FUN_0001148(state, start, crc_chunk - start)  CRC over [start, crc_chunk)
    if (*(u32*)(crc_chunk + 4) != computed) return   CRC MISMATCH -> NOTHING IS INSTALLED
    base = FUN_00000528(0x18, 0)                chunk 0x18 supplies the base/limit pair
    for t in (0x1c, 0x22, 0x1b, 0x1f, 0x24, 0x20, 0x21):
        for each chunk of type t: append (value@+4, value@+8) to the table; count++
        stop at count >= 0x32                      50 entries, the table's cap

Three things follow.

1. The payload is walked BY TYPE, not sequentially: FUN_000004e8(type, index) returns the Nth chunk of
   a given type. So the order of chunks in our frame does not matter, but the presence of each type
   does. `mct.py`'s RANGE_CHUNK_TYPES = (0x1B, 0x1C, 0x24, 0x22, 0x1F, 0x20, 0x21) matches this list
   exactly, and the 50-entry cap matches the table's 50 entries.
2. **The install is gated on the CRC.** A missing CRC chunk, or a stored CRC that does not equal the
   CRC over [start, crc_chunk), makes the function return having installed nothing, with no error and
   no reply beyond the `0xF6` ack. That is the most likely reason our frame is acked yet the following
   erase is refused `0xCE` (7.5b): the ack comes from the frame parser, while the table install is a
   separate step that quietly did nothing.
3. It reads chunk 0x18 (MCT_BOOTROM_NAND) for the base/limit pair it stores at record[3] and
   record[4], so a frame without 0x18 has no base.

The immediate check, and it is static: recompute the CRC over our 260-byte frame's payload from the
payload start to the CRC chunk's offset and compare with the value we put there. `mct.py`'s selftest
reports `crc_ok` for that frame, so if the CRC is right the gate is elsewhere, and the next candidate
is the range FUN_000117fc resolves for the payload.

### 7.6 Address mapping

- **There is NO RAM→flash translation in the loader.** The program chain
  `FUN_000130f8 -> FUN_00012a64 -> FUN_00012574 -> FUN_00014a18 -> …` programs staging 0x40071e00+cursor
  to flash at `*(0x40030078)` = the host's 0xFD address (frame offset 8). **The declared address IS the
  flash address.** RIM's own host agrees: its flash commands pass `RIM_CFP::MemoryRegion.base` straight to
  `FlashProgram` (FUN_100313c0) and `ERASE_SECTOR` (FUN_1002ea60).
- **0x41100000 is a RAM scratch buffer, not an MMIO window** - the DESTINATION of flash reads, inside the
  bootrom's writable mask 0x40000000-0x4FFFFFFF; 0x41100000..0x45100000 is the read buffer whose pointers
  FUN_0001daf8 range-checks.
- **F009/F004/F005 = BBCFPCOM's "UploadRamImage"** and carry RAM addresses (base 0x40000000, guard
  "non-DWORD aligned base address"). Those are the RAM-upload path. The FLASH commands are the RTAS tags
  0xEE/0xFD/0xDC.
- **Partition names → addresses are NOT statically recoverable.** The loader has zero name hits, the
  corpus copy of PROTOCOL.md is names-only, and RIM's host reads the MCT FROM THE DEVICE, so the MCT
  needs a non-destructive device read. The OS image's own 16 coalesced spans (0x467071f1..0xFFFE6100) are
  concrete and are what the host programs.
- Unresolved tension (recorded, not papered over): the store research (§9) found the image's record
  destinations are RAM load addresses; this section says the same spans are what the host programs to
  flash. Both may be right if a record carries BOTH a load address and a flash address in different
  fields.

### 7.7 The CFP sequence and its host implementation

RIM's CFP is ONE logical command set in TWO wire encodings:

```
F-frame (COM/serial)  [u32 ~crc][u32 total][u16 seq][u16 cmd]   cmd = 0xF000|enum / 0xFF00|enum
RTAS (USB, stage-2)   [u16 total][u8 cmd][u8 seq][payload][u32 ~crc]
                      the cmd byte IS the device loader tag
```

Recovered from `Loader-2012.exe fcn.005d9b00` (VA 0x5d9b00) and `BBCFPCOM.dll`; the enum numbering is
proven by the name-formatter `BBCFPCOM fcn.1002c1c0` switching on `cmd-0xFF00` (case 0xFF00 PING ..
0xFF0A WRITE_RAM_VERIFY). Full evidence: `research/cfp-sequence.md`.

Ordered sequence: rate lead (F007, transport-only) → setup (F009) → program chunks (F004, repeated,
chunk ≤ 0x100) → verify (F00A) → execute/complete (F005), with reply statuses 0x80000000 ok /
0x80000007 block-done / 0x80000008 accepted / 0x8000000A CRC-or-RSA verify FAILURE, and a 10× sender
retry.

| CFP | device tag | status |
|---|---|---|
| CMD_PING F000 | 0xB0 → 0xD0 | proven both sides |
| CMD_EXIT F002 | 0xEF → 0xC7 | proven both sides |
| CMD_WRITE_RAM_VERIFY F00A | 0xDC → 0xCC + CRC | proven both sides |
| CMD_READ_METRICS F001 | 0xB1/B2/B4/D1/D2/D3/D8/D9/E1 (FUN_000021e8) | proven (numbers) |
| flash dump | 0xE4/0xE5/0xE6/0xEB (validated-range read) | proven (E4/E5/E6) |
| HIS / LAL | 0xDA / 0xB3 | proven |
| CMD_WRITE_RAM F004 | 0xFD (stage → 0x40071e00 → flush 0x41100000) | device tag proven, host byte inferred |
| CMD_WRITE_RAM_SETUP F009 | 0xF1/F2/F6 → FUN_0001db2c (TLV descriptor) | device tag proven, host byte inferred |
| CMD_DEVICE_NUKE F008 | 0xEE (begin/erase → 0xDE) or a nuke tag | inferred |
| CMD_EXECUTE_RAM F005 | 0xC0 flags 0x40 = COMPLETE/flush | host-verified (device decompile reads 0xC0 as reset/abort; host reading is primary) |
| CMD_CHANGE_BPS F007 | none (transport rate-set) | proven |
| CMD_PASSWORD F006, CMD_FRESHNESS_SEAL F003 | not located | open |

Implementation: `tools/bb9900/flash.py` speaks the RTAS encoding (the live-proven tier). It provides
`descriptor_frame(ranges)`, `erase_payload` / `program_payload` / `verify_payload` / `complete_payload`
(0x40), and `FlashPlan(ranges, region).steps(image)` (the ordered command list) / `.frames()` (the wire
frames) / `run(session, plan, image, dry_run=True)`. `dry_run=True` is the default; each step carries its
own provenance note. Verified: the descriptor frame carries magic 0x92be564a and its TLVs; a 0x4000-byte
region plans as setup → erase → 4× program → complete → verify → exit, and the first frame parses as a
stage-2 frame with tag 0xF1. `send b0 --dir 0` → `02000c000800b0004b593500` (the captured hello);
`send dc 0000104100100000 --dir 0` → `020014001000dc00000010410010000046948348` (the captured 0xDC
frame). The captured 0xDC frame's tag is `dc00` (direction 0x00); live frames used 0xF0 and also worked;
only 0xC0 tests that bit.

### 7.8 Boot authentication and anti-rollback

- **No device-side version comparison exists.** The OSBL's only verifier (`boot_authenticate_image`
  @0x40004414) tests `policy = *(*0x46634248 + 0x1c)`: if 0 it returns 1 = ACCEPT WITH NO CRYPTO;
  otherwise it runs a signature check (RSA-1024/ECC). Never a version compare.
- **The verifier has no boot-time caller.** A whole-file ARM `BL` scan shows
  `boot_authenticate_image_get_entry` (0x40004140) is called from exactly ONE site, 0x40006094 = OSBL
  download command 5. The digest/RSA verifier is called from one site (inside the auth fn). **A normal
  boot authenticates nothing.**
- **The RAM loader is CRC-only.** Tag 0xDC = CRC32 over a descriptor-validated range; 0xC0 = flush +
  readback byte-equality. The loader image has **0** occurrences of "version".
- **No counter/floor storage in the SFI.** The tail is signature manifests (format version 0x10001) only.
  Host floor strings ("requires OS Version", "will downgrade", "Back-level") are absent from the image (0
  hits).
- **The host tool is permissive.** `Loader-2012.exe` offers a selectable "Downgrade device system
  applications" / "Back-level" / "Leave system applications unchanged" flow. The only hard refusal is
  "Cannot downgrade bootrom." `allowOSDowngrades=false` exists only in the OTA update-server XML, NOT as
  a device rule. "MCT downgrade" = memory/partition layout, not OS version.
- "downgrade"/"rollback" string hits in the binaries are unrelated: RoHC/WPA protocol terms, EGL surface
  rollback, SQLite, an EFS `.efs_private/.rollback/` backup dir, and a symmetric flash-FS layout reconcile
  (`FS: init1(older/newer ...)`).
- Verdict: the BBOS 7 boot/verify chain has **no version floor**. Flashing a newer OS does not close the
  door on later flashing 7.0.0.585. Confidence HIGH for everything readable on the device; the only
  unreadable element (mask-ROM BootROM) cannot implement a BB10-style dynamic floor anyway, since there
  is no counter in flash for it to read.
- Could not inspect: the mask-ROM BootROM (0xfffe0000.., undumped) and the Java/OS runtime layer (the SFI
  does not embed the CODs).
- Leads: who writes 0x46634248 / the policy word, and whether the download-path auth is reachable with
  policy 0.
---

## 8. The image (SFI)

The signed firmware container, its version model, the pre-flash verifier, and the sourced build.

### 8.1 Container format

- Header magic **0x59AB797D** + ARM vectors = the initial image (6,816,632 B, 9900).
- Records from 0x68038c: `{u32 dest, u32 len, u16 flags}` + payload + FF pad; **5,637 records**; dest
  bases 46/49/4a/4c/4d/4e/4f/ff (2133/370/1014/28/1043/406/640/3); flags 0x20 data, 0x21 fill.
- The records are a **sparse RAM image**: destinations are RAM load addresses (0x40000000 OSBL, 0x49AD0000
  second component, 0xFFFE6100 BootROM), with flags 0x20 copy (x3,956) and 0x21 zero-fill (x1,680)
  interleaved.
- Tail **17,545,164 B** = signed manifest clusters (§8.2).
- Round-trip rebuild verified exact (`tools/vdmkenny_sfi_rebuild.py`).

### 8.2 Security envelope

The tail is three signed sections, each with a triple manifest:

| marker | tag | block | algorithm |
|---|---|---|---|
| `RIMOS-ECC-SHA512\0`+pad | OSEH | u32 136 + 136 B sig | ECC over SHA-512 |
| `RIMOS-ECC-SHA256\0`+pad | OSEL | u32 136 + 136 B sig | ECC over SHA-256 |
| `RIMOSSA1` | - | 136 B | RSA over SHA-1 (legacy) |

- Section boundaries at tail+8, tail+591,892, tail+17,544,588 (sig section; ELF cluster with real ELFs,
  e.g. NFC_java.elf with source paths; final cluster).
- **Device-side enforcement: none.** The SFI initial image contains zero OSEH/OSEL/RIMOSSA1 tags and no
  tag-parsing code; OSBL verifies nothing; the tiers are host-enforced only. SHA-1/SHA-256/CRC32 sites in
  the initial image: 0x38fe0, 0xfd1a8, 0x397330, 0x50836c.

### 8.3 Version identification

- The phone runs **7.0.0.585** (build Nov 30 2011). Every 9900 package on disk is newer:

| artifact | module version | evidence |
|---|---|---|
| the phone's own modules (`recon/device-day/net_rim_*.cod`, read off the device) | **7.0.0.585** | net_rim_cldc.cod 72,492 B, net_rim_os.cod 87,844 B, version string at 0xC6CA/0xCEAA |
| `work/firmware/9900/` (from 9900.msi → Data1.cab) | **7.1.0.342** | net_rim_os.cod 979,014 B, 13 hits; net_rim_cldc.cod 3,012,188 B |
| `work/firmware/9900-1033/` | **7.1.0.1033** | net_rim_os.cod 980,162 B; net_rim_cldc.cod 3,039,018 B |

- `7.0.0.585` occurs 0× in the image; `7.1.0.342` occurs 0× on the phone.
- **The SFI carries no module version at all.** It does not embed the Java modules - they ship beside it
  inside the installer CAB - so the version must be read from the CODs, not the SFI. And a version-like
  header field is not a build number: 0x07001204 is the hardware/OS-line field.
- Consequence: flashing either on-disk image is an **upgrade**, not an identical-firmware repair. Two
  routes: (a) source the 9900 7.0.0.585 package and flash that, or (b) dump the phone's own flash, repair
  host-side, write back (preserves the build and the 1020 modules). `Mar 10 2012` inside the image is the
  7.1.0.342 *code* build date; the container/packaging date is 2012-05-08.
- net_rim_cldc.cod is 72,492 B; a pristine 7.0.0.585 copy is on disk at `recon/device-day/net_rim_cldc.cod`.

### 8.4 Pre-flash verification (sfi.py)

`tools/bb9900/sfi.py` verifies an image before a byte is sent. It does NOT reimplement the record parser:
it imports the proven `tools/vdmkenny_sfi_rebuild.py` (byte-identical round-trip) and adds the container
decode plus the checks. Checks, in order:

1. **Structural integrity** - parse + rebuild must be byte-identical. A file that cannot be rebuilt
   exactly is inconsistent, whatever else it says.
2. **Identity** - header magic 0x59ab797d; the model/version field in the first 0x400 bytes decoded
   against a known table (`0x07001204` = 9900 Dakota UMTS, `0x05001204` = 9930 Dakota CDMA); the build
   date; the "RIM BlackBerry Device" string. `verify(path, expect_hwid=...)` turns a mismatch into a hard
   ERROR, so a 9930 image cannot be flashed onto a 9900 by accident.
3. **What it would write** - the record stream coalesced into disjoint (address,size) spans. This IS the
   descriptor the flasher must declare.
4. **Payloads** - component-directory entries (magic 0x5770a1a9): name, size, ELF check, and a
   per-component payload sha256; plus the code/load blocks (0xd7a82d1f) with load address and entry point.
   A component payload that runs past EOF is an ERROR.
5. **Signatures** - the 18 signature records (tags 0xb5a60bfd / 0xc6b71c0e / 0xd7c82d1f) and the signer
   manifests (RIMOS-ECC-SHA512/SHA256, RIMOSSA1, RIMUMP-*) with blob fingerprints. Presence and
   fingerprint only: RIM's SFI keys are not in the corpus, so no signature VERDICT is claimed.

- Verdict is `ok` / `warn` / `fail`. `flash.FlashPlan.from_sfi(path, expect_hwid=...)` runs the
  verification first and refuses to build a plan from a `fail` image (the image's own ranges become the
  descriptor). CLI: `bb9900-cli sfi <image> [--expect-hwid 0x07001204] [--json out.json]`, exit 1 on a
  failed verification.
- Verified output: the 9900 image → OK, 5,637 records, byte-identical, 15 spans
  0x46605190..0xfffe6b88, "9900 (Dakota, UMTS) / build Mar 10 2012", 4 ELF components with hashes, 2
  code/load blocks, 18 signature records + 19 manifests. The 9930 image → OK, "9930 (Dakota, CDMA) /
  build Aug 24 2011", 15 spans from 0x45d04d90. Passing the 9930's field as `expect_hwid` for the 9900
  image is refused.
- Span counts differ per image: 7.1.0.342 → 15 spans, 7.1.0.1033 → 16, A7.0.0.585 → 16. The "15 spans
  0x46605190.." figure belongs to the other 9900 image in `firmware/9900/`. The 585 image is 16 spans and
  unmodified.

### 8.5 Sourcing the exact firmware

The phone runs **A7.0.0.585** (build date Nov 30 2011). The exact package is downloadable:

```
https://archive.lunar-project.org/BlackBerry%20OS/Firmwares/Generic%20Firmwares/
  BlackBerry%C2%AE%20Bold%E2%84%A2%209900%20Smartphone/
  BlackBerry%20Handheld%20Software%20v7.0.0.2406%20(Multilanguage)/
  9900M_PBr7.0.0_rel2406_PL5.0.0.734_A7.0.0.585_Wind.exe
```

- **A7.0.0.585** = the apps version = the phone's. PL5.0.0.734, bundle rel2406, WIND Mobile variant.
- Verified: HTTP 200, 230,432,752 bytes (219.8 MB), `accept-ranges: bytes` (resumable).
- The archive (Lunar Project, miniserve) holds five 9900 releases: v7.0.0.1465 (=A7.0.0.296),
  v7.0.0.2406 (=A7.0.0.585), v7.1.0.1149 (=A7.1.0.342, the on-disk image), v7.1.0.2061 (=A7.1.0.714),
  v7.1.0.2807 (=A7.1.0.1033, the other on-disk image). The directory name is the PACKAGE/bundle version,
  not the apps version - check the filename inside, do not infer.
- Naming convention: `9900<variant>_PBr<bundle>_PL<platform>_A<apps>_<carrier>.exe`. The apps version
  (A…) is the OS version users quote; the bundle (rel…) is what directory listings use.
- Caveat: a WIND Mobile variant, not necessarily the phone's original carrier variant. The OS *version*
  is identical, and carrier differences are service books (not the image), so it is the identical
  firmware for this purpose.

Extraction (full write-up `research/585-extraction.md`): the extracted tree is
`work/firmware/9900-585/extracted/` (274 MB, 1762 entries, `SHA256SUMS.txt` all verify). `UMTS/rim0x07001204.sfi`
(67,409,168 B, sha256 `21c600d7670fd6ddc3668ed00cb953da718b32ff3d1584bb95241bb9e8021c9c`), 1,718 Java
`.cod` modules (which the SFI does NOT contain), and 43 `.alx` manifests including `Platform.alx` (which
names `UMTS/rim0x07001204.sfi`). Verification output: verdict OK, round-trip byte-identical, 5092
records, 18 signature records / 19 manifests, 16 spans.

It is the phone's own build, confirmed three ways:
1. The SFI verifies as identity **9900 (Dakota, UMTS)** with build date **"Nov 30 2011"** - the exact
   build date the phone reported.
2. **`net_rim_cldc.cod` is BYTE-IDENTICAL to the phone's own module** (72,492 B, sha256 `ae8aa211...`).
3. `net_rim_os.cod` carries the same version 7.0.0.585 and shares the header and the first 22,440 bytes,
   but is 89,884 B against the phone's 87,844 B - a different intra-version refresh (flagged, not
   resolved; it does not affect the image).

Extraction method: the `[0]` InstallShield stream is proprietary, but the bootstrapper's only job is to
decompress it into a normal MSI and hand off to `msiexec`. Running the .exe under a dedicated Wine prefix
with `/s /v"/qn"` drops `BlackBerry 9900.msi` (231,270,080 B) into Wine's Temp; `msiextract` on that MSI
yields the whole tree.

### 8.6 Carrier branding and OS customization

**ALX conditional packaging.** One RIM OS per hardware; carrier content = conditional packages selected
by the factory vendor ID (46 ALX manifests). `platform.alx`: `<os series="Dakota">UMTS/rim0x07001204.sfi</os>`;
`_vendorID="~100|102"` NOT-condition (`~` prefix, pipe-list). Theme CODs = visible branding
(`net_rim_theme_tmobile_BlackBerry7_640x480_b.cod` gated `"123|134|169|170|171|202|250|271"`;
att/telekom/china variants). Carrier apps = dedicated ALX+COD pairs (bbcequinttmo vs bbcequintverizon).
Media packs self-destruct after load. Install path = the put protocol + signature court (§6.2/§6.3). The
pre-OS splash is fixed in the boot chain; carrier branding starts one screen later. Runtime carrier layer
= service books + IT policies (OTA). Vendor ID is a factory device property, not SIM-read.

**VSM format.** 2,236 carrier blobs (archive.org item mfi-multi-loader-2.0.1.3 → VSM.7z). Layout: TLV
region {u16 tag, u16 len} - vendor ID = tag 0x0001 len 2; text TLVs 0x0010 (splash greeting), 0x0110
(boot thank-you), 0x0210 (carrier name); standalone PNG boot logos (magic-scanned, 2-4 B length prefix);
footer/signature region. Images swappable in-place if padded to slot length (CRC32).

Vendor IDs: 100 T-Mobile US · 101 Cingular · 102 AT&T · 103 Nextel · 104 Sprint · 105 Verizon · 107
Rogers · 109 Bell · 114 T-Mobile DE/AT · Vodafone cluster
118/120/124/130/132/133/137/138/139/143/148/152/153/161/166/167/168/176/188/194/195/197/198/199/222/238/247
· 119 Orange FR · 123 T-Mobile UK · 125 O2 UK · 126 Telus · 129 Telefonica ES · 204 China Mobile.

**MEP format.** Plaintext INI, 474 B (MEP-04103-001 universal default). `[General]` MepFileID (16 B
hex-space); five lock categories `[Network]` `[NetworkSubset]` `[ServiceProvider]` `[Corporate]` `[SIM]`,
each {Activated, Enabled, Entries, Retries, PasswordLength=16}. All-zeros = fully unlocked.

---

## 9. The module store

The JVM flash filesystem the OS modules live in. Full evidence: `research/store-format.md`.

- **The store is NOT in the OS image.** Both 9900 SFI images contain **0 hits** of the store magic
  `0xDA7ABA5E` and **0** of the descriptor magics `0xFFFFDA7A`/`0xFFFFDA7B`. No (address,size) pair in the
  image can source store bytes, so "flash only the damaged range from the pristine image" cannot work -
  the correct bytes do not exist in any file on disk. The store is device-specific runtime state; a full
  OS flash re-creates it.
- **Format** - a sector-based JVM flash filesystem (RTTI `VMNandFileSystem` / `VMBlockFileSystem` /
  `VMBackingFileSystem`):
  - sector header, 0xC bytes: `+0x00 u32 magic 0xDA7ABA5E`, `+0x04 u8 version 2`
  - record header, 8 bytes: `u16 size`, `u16 handle`, `u8 f0` (0xFF = end of sector), `u8 f1`, `u8 f2`,
    `u8 f3` (0xFF = uncommitted, 0x00 = committed), then `u32 id` + payload
  - module descriptors: id `0xFFFFDA7A` creating / `0xFFFFDA7B` installed, 0x58-byte record
  - bookkeeping: per-sector count/used/size/free/base arrays, clean-vs-dirty sectors, a clean-reserve
    sector, and a 0xC-byte handle/dictionary table
  - NAND semantics: erased state is 0xFF, commits use a "secure" protocol
- **The device's own recovery** (FS `init1`) validates magic and version, marks bad sectors, rebuilds the
  record chains and the handle table, and rebuilds the free list and clean reserve. It is **lossy by
  design**, which is why a bad enough corruption still ends at 507.
- **The JL `0x89` chain is NOT the store repair.** `FUN_1007f5b0 -> FUN_1007f3c0 -> FUN_1009a7a0 ->
  FUN_100920a0` operate on the live JVM's in-RAM free-region/heap accounting (`VM:LFRAs=%x`), do no flash
  I/O, and cannot fix a flash store.
- **JL recovery at 507 does not reach the store.** The 507 here came from a codesize-0x1FB0 field
  mutation: the device allocated `code_size+0x2C` (8,108 B) while the full 72,492 B was still appended, so
  ~64 KB landed on top of module-store bookkeeping. There is no single byte to restore and no
  pre-corruption copy of that region exists, so a byte-level write-back is impossible. Measured at the 507
  recovery state:

  ```
  0x71 DEVICE_INFO        -> ok, 40 B: HWID 0x07001204, PIN 0x842E1329
  0x89 RECOVER_FLASH      -> timeout then resp 0x76   (no session context)
  0x6d GET_MODULE_HANDLES -> resp 0x76                (same)
  0x72 CLOSE_AND_RESET    -> ack 0x64, but no re-enumeration (bus stayed 0x8004)
  ```

  `0x76` is the documented `param_1 == 0` (no session context) error. The recovery JVM serves the JL
  channel but exposes neither the repair nor the module operations: the repair needs a booted OS, and the
  corrupt store is what prevents the boot.
- Consequence: store repair via JL is **closed** as a route. Recovery is a flash-tier reload. The JL
  channel itself works at 507 and is still useful for identity/state reads.
- **In code:** `tools/bb9900/store.py` - the constants, `scan()`, `iter_records()`, `describe()` and a
  self-test (`python3 bb9900/store.py`). It has NOT been run against real flash (no dump exists), so treat
  its output as a hypothesis to confirm, not as fact.
---

## 10. The host tool

RIM's Windows host stack: the CFP/RTAS implementation, the device-manager channel layer, the USB driver,
and the factory tool. All binaries are on disk.

### 10.1 The CFP/RTAS host stack (Loader-2012.exe, BBCFPCOM.dll)

- **RIM host binaries store strings as UTF-16.** Search ASCII *and* UTF-16 (`s.encode("utf-16-le")`); an
  ASCII-only search reports "no hits" and is wrong.
- Loader.exe (11,077,720 B): personas in `.rdata` - `RIM UPL` 0x940f7c, `RIM-BootNUKE` 0x940f9c,
  `RIM-RAMLoader` 0x940fb8, `RIM-BootLoader` 0x940fd4 (+ `patriot` 0x940f8c). Mode switch at 0x5b6610
  (switch on mode 0..4, each case pushes a persona into a SetMode virtual call). Logs: "Attempting to
  open Channel" (0x940ff4), "ramimage channel already open" (0x940eb0), "Checking if stuck in
  ramimage..." (0x940f34), "Device in ramimage, attempting to reset by closing channel..." (0x940ef4),
  "RTAS error: 0x%X" (0x940f68). COMRTASSupport / IRTASSupport classes; COM server CLSID
  {0379C87F-28BC-4BDF-9744-DAF0C4285BE4}, IID {1C741F3A-5EED-4C67-9EB9-BAE0C5729524}.
- Loader.exe ramimage upload at 0x5d9b80: builds F009 frames
  `{u32 ~crc}{u32 total=0x14}{u16 seq}{u16 tag=0xf009}{u32 a}{u32 b}` via 0x5d4160, sends via 0x5d8e30,
  validates the reply (tag 0xff09, len 6, status 0x80000000) - confirms the tier-2 F-frame format.
- Loader.exe-2012: 39,041 fns. RPC server (`LoaderRpcServer::ConnectDevice/DisconnectDevice/SecurityWipe`;
  CLI `/rpcservermode` `/resettofactory`). Connection ladder BuiltIn → ARM → Intel → QNX-ARM
  (`BuiltInConnection` @0x4d5c50). `connectTimeoutProc` @0x4a9fe0: COM worker thread; timeout branch →
  "device reset" → vtable dispatch `[connection+0x14]` = the reset wire-command in each connection class.
  Reports "Bootrom Version: %s (%ssecure)". Caller-flag "Skipping OS Signature verification as requested
  by caller".
- **BBCFPCOM.dll (5,128,192 B)** implements that CLSID; contains the UTF-16 personas (0x1007f684
  RAMLoader, 0x1007f6a0 BootLoader), "RTAS error: 0x%X", "Requesting RTAS permission",
  "UploadRamImage ...", "STP/BRL/EDW ramimage", `RamImageFileImage`. It is the host RTAS/CFP stack.
  `OpenChannel(mode)` = FUN_10025c20:

  ```
  log(5, "Attempting to open Channel")
  switch (mode) { 0: L"RIM-BootLoader"; 1: L"RIM-RAMLoader"; 2: L"RIM-BootNUKE"; 3: L"patriot" }
  iVar1 = (*obj->vtbl[0x10])(obj, persona, this+8, &out)   // OpenChannel(persona)
  if (iVar1 < 0) log(1, "RTAS error: 0x%X", this+0x454)
  // failure map: -0x7ffbfffe "Already open"; -0x7ffbffff "Not supported" (mode 0/2 also reset);
  //              -0x7ffbfffb "Unexpected transport channel."
  ```

- Classes in BBCFPCOM.dll (RTTI): `CFP`, `Transport`, `USBDriver`, `USBDriverInternal`, `SerialDriver`,
  `Patriot`, `PatriotTransport`, `PatriotSBEPInterface(_Condor/_Falcon/_Orion)`, `PatriotTMPInterface`,
  `Bootrom`, `BootromInterface`, `BootImageInterface`, `RAMBootImage`, `RamImageFileImage`, `OS`,
  `OSExt`, `App`, `HardwareSpecifics`, `CIncompatibleRamImageLib`, plus COM `CCFPGRSCOM` (CLSID_CFPGCOM,
  IID__ICFPEvents).
- The connect path CoCreates a COM object and calls **`BBDevMgr::Advise()`** (string 0x1007f828), so the
  chain is: BBCFPCOM (CFP) → BbDevMgr (device manager COM) → RimUsb.sys (KMDF bulk transport) → device.
  BBCFPCOM also carries Sentinel-dongle (`\\.\SntnlUsb`, IOCTLs 0x170002/0x220000/0x22001c) and serial
  (`Serial: ReadFile`) transports - those DeviceIoControl sites are NOT the BlackBerry path.
- RTAS itself is a driver capability ("USB driver is too old to support RTAS. Upgrade to at least
  4.0.1.1."; "USB driver does not support RTAS") - the persona/RTAS handshake is performed below
  BbDevMgr. The RimUsb.sys on disk is 4.2.0.14 (KMDF bulk R/W, rimusbbulkrwr.c), so it qualifies.
- BBToolAuth.exe (143,360 B): the RTAS permission broker ("RTAS error. See BBToolAuth log for details.").
- Still open: the `BBCFPCOM -> BbDevMgr::Advise() -> RimUsb.sys` IOCTL to the wire form.
- `loaderclient.dll`: RPC client only. `LoaderRpcConnectionSpec/Result` +
  `LoaderRpcVersionCheckOptions` marshal a property bag over COM (GUID
  {c9f38a56-449f-e694-1fd9-c3a6cd76461c}) to the Loader RPC service: connect_device / disconnect_device /
  connection_type / max_attempts / tries_left / device_pin + version-check properties (upd_msg, imei,
  bundle_ver, os_ver…). `bootrom_secure` and `connection_no_bootrom` are property NAMES (consumers
  @100106b0/100108c0/10012330). Reset trigger is server-side.
- PE reference-search technique: find the string's file offset, map to VA via the section table (remember
  SizeOfOptionalHeader is at e+20, not opt+16), then scan `.text` for the 4-byte LE VA; disassemble with
  capstone (Xcode python has it).

### 10.2 BbDevMgr control channel

- COM classes IVSP/IVSPMgr/IVSPConnection. Handshake: SB 0x01 echo (QPC timestamp) → 0x05 attr ladder →
  0x1B (version-gated) → BbUsbDevice channel opens. Password: SB 0x0F + 0x44-B HCRYPTKEY blob. Writes via
  overlapped WriteFile to `\\.\{SetupAPI}\MAIN` + RimUsb ioctls.
- Channel auth: the 2008 build = one-way decrypt-and-go; the modern build = a mutual challenge-response
  ladder CHANNEL_AUTH_{CHALLENGE, CHALLENGE2, RESPONSE, RESPONSE2, RESPONSE_NO_UI, FAILURE, FAILURE2} +
  IChannelAuthEvents. Ladder states live in two .data descriptor structs (@0x470868, @0x47d408),
  ATL-runtime-built (no static xrefs).
- BbDevMgr.exe (372,736 B) message layout, from FUN_00410649 (ACK/NAK handler) and the receive dispatch
  FUN_00411c16..FUN_00411d9f:

  ```
  +0x00 u8  status        0x09 = NAK, anything else = ACK
  +0x01 u8  channel       used downstream as the channel handle
  +0x02 u16 total length  (bounds-checked 8..0x4000)
  +0x04 u8  message type  (dispatch switch)
  +0x14 ...  payload      (length = total - 0x18 -> 0x14 header + 4-byte trailer)
  trailer 4 bytes         (candidate CRC-32; NOT yet read)
  ```

- Message types (receive dispatch): 0 CODE_REJECT, 1 ECHO_REQUEST, 2 ECHO_REPLY, 4 RESET_REPLY,
  5 INFO_REQUEST. The send path also uses 0xffff0003 (RESET_REPLY) and 0xffff0004. Lifecycle strings:
  OPEN_REQUEST, OPEN ACK, OPEN NAK, INFO_REQUEST/INFO_REPLY, ECHO_REQUEST/ECHO_REPLY, RESET_REPLY,
  CODE_REJECT, DEVICE_FAILURE, TERM_REQUEST, EVENT_CHANNEL_CONNECT, QUEUEDEAD.
- Channel error codes - the 6-entry table at 0x443110 is `0x80040000 .. 0x80040005` (a NAK carries an
  index into it; index >= 6 → 0x80044005 "Unexpected transport channel."). Verified meanings (from
  Loader.exe's ramimage-upload branch targets): `0x80040001 -> "ramimage channel not supported!"`
  (0x5b690a, push 0x940e90); `0x80040002 -> "ramimage channel already open"` (0x5b6903, push 0x940eb0).
  These are the codes a channel open returns, i.e. the host's OpenChannel(persona) result.
- Driver interface: DeviceIoControl against RimUsb.sys uses 0x222044 (GET_DRIVER_KEY, out `"USB\\"+key`)
  and 0x222048 (SET_DRIVER_KEY, in = devnode/parent string); registry key
  `SYSTEM\CurrentControlSet\Services\RimUsb\Parameters`.
- **OPEN_REQUEST = message type 7** (the open path tests `byte [msg+4] == 7` and requires the u16 length
  at +2 to be >= 0x18, BbDevMgr 0x411a2d). The OPEN ACK/NAK path (0x411e30) requires length >= 0x1a,
  memcmp's a 16-byte block at +4 against the pending channel's stored name (chan+0x14), and compares byte
  +3 with chan+0x28.
- Channel events (dispatcher BbDevMgr 0x405f9e..0x406101): 0x20003 EVENT_NOTIFY_CHANNEL, 0x20004
  EVENT_CHANNEL_CONNECT, 0x20005 EVENT_CHANNEL_CLOSE, 0x20006 EVENT_NOTIFY_QUEUEDEAD, 0x30000
  EVENT_TRIGGER_READ (+ EVENT_DATA_IN/OUT, EVENT_CALLBACK_*).
- More error codes: 0x80040006 = channel open timeout (set on "Got a timeout on channel %ls");
  0x80004004 = "ControlChannel::OpenChannel failed, aborting open"; the open path is also gated by a flag
  ("CtrlChan: OpenChannel failed: allowOpenChannelReqs = FALSE").
- Still open: the trailer contents, byte +1 semantics, and how the 16-byte channel name at +4 relates to
  the type byte in the same slot. Library: `tools/bb9900/channel.py` (build/parse/NAK_CODE_TABLE/err_text).

### 10.3 RimUsb.sys

- IRP dispatch @0x1fdaa; FILE_DEVICE_UNKNOWN 0x22, functions 6..19, both methods:

| ioctl | function |
|---|---|
| 0x222018 | get device descriptor (ctx+4..+0x14) |
| 0x222020 | read pipe (ctx+0x18 buffer, u16 len clamp) |
| 0x222034 | get string descriptor (wide, langid-aware) |
| 0x222038 | read rx-buffer (ctx+0xb8 ptr / +0xbc len) |
| 0x22203C | get usb-version byte @+0x18+8 ×2 |
| 0x222040 | reset/abort (FUN_00012ae4) |
| 0x222044 | get symbolic link (ctx+0xac) |
| 0x222048 | PASSWORD / channel claim - pool tag "RIMp", password → wide @ctx+0xb0, set-config FUN_00012644, branch on channel byte @+0x18+8 == '2' → FUN_00012858 vs FUN_00013fc8 |
| 0x22204E | channel select guarded by magic 0x55aa1230 @ctx+8; reads [+0x60]+4 |

- Full dispatch (FUN_0001fdaa, param_5 = IOCTL), all METHOD_BUFFERED / FILE_ANY_ACCESS:

  ```
  0x222018  device info out (>= 0x12), copies ctx+4..+0x14
  0x222020  copy stored buffer, len = min(user_len, ctx+0x18[2])
  0x222034  name/len query (FUN_000130e6)
  0x222038  copy stored buffer, user_len must be >= ctx+0xbc
  0x22203c  one byte*2 out (>= 4)
  0x222040  FUN_00012ae4
  0x222044  GET_DRIVER_KEY (RtlInitUnicodeString(ctx+0xac) + FUN_000124f4)
  0x222048  SET_DRIVER_KEY: pool 'RIMp' of in_len*2+2, ANSI->wide copy bounded
            by in_len with a NUL inside the allocation - no overflow
  0x22204e  requires magic 0x55aa1230 in a device-reported structure, then
            branches on a length read FROM THE DEVICE: < 8 -> err, >= 0x8001 ->
            err, > 0x3ff -> FUN_00014654, else returns 8 bytes (ctx+0xe8)
  0x222050  gated on ctx+0x8b, calls DAT_0001e2bc(ctx+0x8c)
  0x222054  returns byte(ctx+0x25)+1
  ```

- **No control-transfer IOCTL exists** - RimUsb.sys is bulk transport plus key/info storage. It never
  issues SET_DESCRIPTOR, so the persona handshake is not driven from this driver.

### 10.4 JavaLoader host, deviceupdate, and the simulator

- `javaloader.exe` / Jvm.dll: device-side dispatcher is §6.1; the host tool speaks the SB/JL channel.
  DeviceManagerProperties.dll (DMP, 7,312 fns): BootromMetrics/ModelNames/ImagePath/DebugLogEncoding
  property tables, diag logging with symbol resolution. deviceupdate.dll (8,665 fns):
  IDeviceImpl::initialize/add_transport (hwid, PIN, VendorId via rdm/BbDevMgr), bootrom_metrics reads,
  IDeviceMonitorImpl::DeviceAttached; update endpoints cs.sl.blackberry.com/cse/ping,
  Desktop/Download/XML/MediaManager.xml; CE.dll crypto imports. RimSerial.sys (147 fns): "RIM Modem"
  COM-port plumbing, no protocol layer.
- fledge9900.dll (16,412 fns): `RIM_NO_RTAS` / `BOOTROM_LINK_ADDRESS` / `RIM_MSM8K_BOOTROM_BINDING` are
  simulator option flags (cPlatform table); emulation config-gated. BootromVersion site @0x100187ca.
  Bootrom emulation covers metrics only - no startSend magic, no data phase.

### 10.5 Factory surface (MML 2.0.1.3)

- **MML 2.0.1.3** (853 MB, archive.org): MML.exe (.NET orchestrator), RIM_MFGAUX.dll, BBToolAuth.exe,
  GRSNVLibCOM.dll, DmProtocolDLL, RIMRadioDriver/COM, MFI/NVD/PRL/MEP libraries, Configuration.xml.
  Hidden service menu: Shift+Ctrl+Alt+F12.
- **MML operations:** CFP Nuke · Full Erase · Java Wipe · LoadMEP/VSM/NVD/PRL/SVP · Clear MEP · MSL
  detection · Engineering Screen Unlock. Orchestrates BBCFPCOM + GRSNVLib + BBToolAuth + BerryBits/FactoryOS
  DBs.
- **Configuration.xml:** RIMSOUTH oracle factory DB · station-32 logging · timeouts (bootrom 40 s, nuke
  500 s, idle 30 s) · BSNBlockList.xml RMA blocklist · factory write sequence flags · default
  MEP-04103-001.
- **BBToolAuth** (842 fns): client-server auth over sockets ("Requesting permission to run tool…"),
  denial codes, SSPI, registry `Software\Research In Motion\BBToolAuth` (AuthMethod, SavePassword),
  DecryptBlob. The manufacturing gate is host-side (server permission + registry credentials + BbDevMgr
  version gate). An MML-era unlock = shipping a 2008 one-way BbDevMgr.
- **GRSNVLibCOM** (1,339 fns): ConnectToDevice/ConnectToUsbDevice · GetMSL · GetOTKSL · GetAKEY(+CheckSum)
  · GetCurrentAnPwd · GetSipPwd · GetPRLVersion · SetESN · WriteNV · WriteGpsAlmDb ·
  SetServerProvider/SetDeviceType/SetRadioOff · PutMslLock · RestoreNV/ValidateNV · UnlockDevice.
  **MSL/OTKSL/AnPwd are ESN-derived** (algebraic functions of the ESN; SetESN retargets and recomputes).
- **NV-file text format:** `# RIM BLACKBERRY <model> NV File` header; lines `[+/-][0x/$]nnnn[%B/W/D/Q]`
  (item address + type B/W/D/Q); `NV Field[%d][%d]` indexed; templates for 7250/7130e/8703e/Saturn/Jupiter/Europa.
- **NVD format:** `NvFileFormat=2` + `BBModel = <model> <codename>`; per item
  `{item#,NAME,T,index?,value(s)+type}`; type suffixes %B/%W/%D/%Q; 8330 NVD (NVD-17520-001) carries 348
  named items = the CDMA NV dictionary.
- **DmProtocol:** CAL_NETWORK_MODE_{GSM, CDMA_EVDO, CDMA_ONLY, EVDO_ONLY, GLOBAL, HYBRID_OFF, INVALID};
  DMPRTCL_RADIODRIVER_* incl. BAD_SPCMODE (SPC = service programming gate).
- **RIMRadioCOM:** ADC channels (VBATT, THERM, PA_I/V_SENS, HEADSET_DET, MIC*), APP_METRICS,
  A5_2_Enabled. RIMRadioDriver.dll wraps QLIB (Qualcomm diag library).
- **BBCFPCOM device classes:** CFP_TYPE_{NORMAL, EDW, BRL, PATRIOT, STP, RMA}.

---

### 10.3 The RTAS command set (host side, Loader-2012.exe)

The host's RTAS layer is three functions. Every name and every cmd/reply pair in this section is read
from Loader-2012.exe (PE32, image base 0x400000); the device-side handlers are in section 5.

| function | role |
|---|---|
| FUN_005f93b0 | send one command frame |
| FUN_005f9450 | receive one reply; nonzero return = transport failure |
| FUN_005db810 | the exchange: send, receive, apply the retry loop, decode the status |
| FUN_005db430 | the status decoder: reply status byte -> host error code |

The exchange absorbs three non-terminal statuses and re-sends the frame:

    0x19  retry requested by the device  -> re-send the same command
    0x18  the payload names a RAM image  -> logged "RAMIMAGE: %s"
    0x1A  QCFM idle timeout              -> logged, the host attempts recovery

Only when the status is none of those does the exchange hand it to FUN_005db430:

    status == expected  -> 0 (success)
    0x1F  -> timeout, or device removal when the device is gone
    0x0F  -> "CRC error on host"
    0x2E  -> "Security Failure on device"
    0x2D  -> "USB driver does not support RTAS"
    0x16  -> "Failure: missing required access permissions"
    0x15  -> generic failure; the detail byte is at reply+0x4020
              0x04            "Command is not supported on this device"
              0x03/12/13/14   "Command failed due to flash operation failure"
    other -> "Unexpected response. Expecting 0x%02X, Actual 0x%02X" -> 0x6C

So **0x6C means "not the expected status and not a recognised fault"**. The callers treat it as
retryable, sleep 300 ms, and then inspect the RAW status byte for the device-specific codes:

    0xCE  "The flash region specified is out of range.  Check Address and length"
    0xCF  "not a multiple of a DWORD / WORD"
    0x11  "Failure: overflow"
    0xD4  "Failure: The flash region specified is write protected."

Retry is therefore two-layered: 0x19 inside the exchange (device-driven, unbounded in the loop), and
0x6C at the caller (host-driven, bounded by the device record's field at +0x801C, 300 ms apart).

The command table. `reply` is the status byte the host expects; the payload column marks the commands
whose reply is parsed rather than compared.

| cmd | reply | name | notes |
|---|---|---|---|
| 0xAF | 0x29 | SET_RAMIMAGE_TEST_MODE | "Setting RAMImage test mode (0x%08X)" |
| 0xB0 | 0xD0 | HANDSHAKE | 4-byte payload |
| 0xB3 | 0xB4 | GET_LOADER_ACTION_LOG | LAL_RESPONSE |
| 0xB4 | 0xD2 | GET_FLASH_REGIONS_INFO | payload: region table |
| 0xB5 | 0xD3 | GET_FLASH_INFO | payload |
| 0xB6 | 0xF2 | USBMS | USBMSON / USBMSOFF / USBMSFORCE |
| 0xB7 | 0xF3 | HASH_BOOTROM | |
| 0xBB | 0xFB | SET_BOOT_REGION | reply is the boot count response |
| 0xBC | 0xBB | SET_LOAD_STATUS | no log strings in the sender |
| 0xBD | 0xBE | GET_HARDWARE_ID_OVERRIDE | |
| 0xBE | 0xBF | SET_HARDWARE_ID_OVERRIDE | |
| 0xBF | 0xD9 | GET_DRAM_INFO | |
| 0xC0 | 0x06 | COMPLETE | durability commit; host call is FUN_005db810(0xc0, 6, 0x40, &status, 0, tmo) - mode byte 0x40, zero-length payload |
| 0xC1 | 0x40 | SETAUTHKEY | PROVISION_AUTHKEY_RESPONSE |
| 0xD4 | 0xC4 | APPSTORE_NUKE | destructive |
| 0xD5 | 0xC5 | SUPER_NUKE | destructive |
| 0xD6 | 0xC6 | RAM_DUMP | "Dumping Ram: 0x%08X - 0x%08X" |
| 0xD9 | 0xC9 | GET_MEMCFGTABLE | payload: the MCT block |
| 0xDA | 0xCA | HIS | |
| 0xDB | 0xCB | GET_VENDOR_ID | |
| 0xDC | 0xCC | DO_CRC_VERIFY | request 0x24 bytes; payload: u32 CRC |
| 0xDD | 0xCD | FLASH_DUMP | DONE_FLASH_DUMP |
| 0xE0 | 0xC3 | REMOVE_INSTALLER | INSTALLER_REMOVED |
| 0xE2 | 0xED | FIXMISC | FIXMISC_RESPONSE |
| 0xE3 | 0xF1 | ADD_OS_EXTENDED | |
| 0xE5 | 0xE9 | READ | device-side; payload u32 capacity + data |
| 0xE7 | 0xD1 | GET_DEVICE_PIN | |
| 0xE9 | 0xFB | GET_BOOT_COUNT | BOOT_COUNT_RESPONSE |
| 0xEA | 0xFC | GET_DEVICE_BSN | |
| 0xEC | 0xFD | GET_BLOCKED_OS_CFP | |
| 0xED | 0xFE | GET_BLOCKED_RADIO_OS_CFP | |
| 0xEE | 0xDE | ERASE_SECTOR | address + length, DWORD-multiple |
| 0xEF | 0xC7 | EXIT | sent via FUN_005f93b0, LAST |
| 0xF1 | 0xF6 | UPGRADE_MCT_TO_RESIZABLE | installs a partition range table |
| 0xF2 | 0xF5 | RESIZE_MCT_PARTITION | |
| 0xF3 | 0xF4 | ERASE_ALL_MCT | |
| 0xF4 | 0xF7 | GET_NUM_UMPS | payload u32 count |
| 0xF5 | 0xF8 | GET_UMP_INFO | payload UMP record |
| 0xF6 | 0xF9 | DOWNGRADE_MCT_FROM_RESIZABLE | |
| 0xFD | 0xDF | FLASH_DATA | sent via FUN_005f93b0 |

`0xFD`, `0xC0` and `0xEF` bypass the exchange: the host calls the raw sender FUN_005f93b0 and reads the
reply itself, so they have no expected-status constant. `tools/bb9900/hostcmd.py` holds this table.

### 10.4 Programmer abstraction and the flash geometry probe

Loader.exe carries one programmer class per chip family, each a self-contained implementation:

    ARMProgrammer      FUN_004a9d00 ...  the 9900's family (Qualcomm MSM8655)
    HTTPProgrammer     FUN_004b0e10 ...
    IntelProgrammer    FUN_004b6e20 ...
    JavaProgrammer     FUN_004ba970 ...
    NessusProgrammer   FUN_005873f0 ...
    PatriotProgrammer  FUN_00588f30 ...
    QNXProgrammer      FUN_0058b3a0 ...
    BuiltInProgrammer  FUN_005901b0   (getBuiltInDeviceProgrammer / BuiltInDeviceProgrammerLoader)

The connection ladder the tool walks is BuiltIn -> ARM -> Intel -> QNX-ARM (FUN_004d5c50 logs
"Attempting BuiltIn bootrom connection" and each sibling). Region wording printed by the flash map
printer FUN_0059f870, one line per MCT entry:

        BugDisp / AppStore / FS Fix Min / FS Fixed / QualComm NV / OS NV / Erased Entry
        format: 0x%08X-0x%08X Virt %d, Phys %d, Sectors %d, start >= 0x%08X

Flash geometry is read from the chip's own registers and printed by FUN_005a3d80 / FUN_005a3fe0:
ERASE_GRP_MULT, ERASE_GRP_SIZE, ERASE_SECTOR_SIZE, ERASE_BLK_EN, ERASE_GROUP_DEF, SANDISK_ERASE_ARG,
WP_GRP_SIZE, HC_WP_GRP_SIZE, plus the named chip shapes `FLASH_4MB_8x8KB_63x64KB` and
`FLASH_8MB_8x8KB_127x64KB`. "No MCT, assuming 8M device" is the host's fallback when the table is
absent, which is why an absent MCT still produces a working (if wrong) geometry.

### 10.4a The bootrom connection ladder and the transport selector

Both live in Loader-2012.exe FUN_004d5c50.

The bootrom ladder walks four personalities in order, each with an attempt and an outcome message:

    Attempting BuiltIn bootrom connection    -> "BuiltIn bootrom connection succeeded"
    Attempting ARM bootrom connection        -> "ARM bootrom connection succeeded"
    Attempting Intel bootrom connection      -> "Intel bootrom connection succeeded"
    Attempting QNX-ARM bootrom connection    -> "QNX-ARM bootrom connection succeeded" / "... failed"

BuiltIn is first, which is the one a 9900 takes.

The transport is selected separately, by the field at device-record offset 0xE54:

    1 -> "serial"
    2 -> "USB"
    3 -> "network"
    otherwise -> "Attempting connection to %s device" with an empty name

So a host session is (transport, bootrom personality) and the two are chosen independently: the
transport names come from a small string table at 0x931674-0x931680, the personalities from the
ladder above.

### 10.5 The MCT as the host models it

The host's MCT entry-type table is a 56-entry array of 0x28-byte records at VA 0x00dd7928:

    { char* name; u32 kind; u32 sub; ... }        kind: 1 = block device, 2 = flash chip, 3 = region

Names in order: MCT_OS_FIXED, MCT_OS_DYNAMIC, MCT_FLASH_CHIP, MCT_MAPPING, MCT_OS_NV, MCT_QC_NV,
MCT_FS_FIXED, MCT_FS_FIXED_MINSTART, MCT_FS_DYNAMIC, MCT_FS_DYNAMIC_MINSTART, MCT_CRC, MCT_PASSWORD,
MCT_BRANDING, MCT_INSTALLER, MCT_APPSTORE, MCT_BUGDISP, MCT_HWV_ENTRY, MCT_DSP_OS, MCT_OS_EXTENDED,
MCT_BSN_REGION, MCT_BOOTROM_START, then the NAND and MMC families (MCT_BOOTROM_NAND, MCT_OS_DYNAMIC_NAND,
MCT_FS_DYNAMIC_NAND, MCT_OS_FIXED_NAND, MCT_RADIO_FIXED_NAND, MCT_FS_FIXED_NAND, MCT_INSTALLER_NAND,
MCT_FLASH_CHIP_NAND, MCT_OS_NV_NAND, MCT_EFS_MODEM_PARTITION, MCT_EFS_APPS_PARTITION, MCT_FAT_FS_NAND,
MCT_RAM_CHIP, MCT_UMP_FIXED_NAND, MCT_ENHANCED_NAND, MCT_NAND_CFG, MCT_FS_NATIVE_NAND, MCT_TEST_NAND,
MCT_BOOTROM_SEC_NAND, MCT_BOOTROM_RESERVED, MCT_BOOT0_MMC, MCT_BOOT1_MMC, MCT_GP0_MMC, MCT_GP1_MMC,
MCT_GP2_MMC, MCT_GP3_MMC, MCT_USR_MMC, MCT_HWV_NAND, MCT_MFG_NAND, MCT_MBR_NAND, MCT_OS_QNX,
MCT_BRANDING_NAND, MCT_CAL_WORKING, MCT_CAL_BACKUP, MCT_QNX).

That array is an INTERNAL enum, not the wire type byte. The wire type byte maps to region wording
through the 59-case switch at VA 0x5A0110, which is the table `tools/bb9900/mct.py` uses. The two
numberings differ: wire 0x32 is "MCT: block %d" while enum index 50 is MCT_MBR_NAND.

The host's MCT builder FUN_005d0d50, which is the byte-exact model for what a device should hold:

    _Dst[0] = 0x92be564a                 magic
    _Dst[1] = 0x1001a                    header length 0x1A, version 1
    memcpy(_Dst + 2, body, mct_len)      body at +8
    FUN_005d4160(_Dst, mct_len + 8)      CRC over [0, mct_len + 8)
    _Dst[(mct_len + 8) >> 2] = 0x809     CRC chunk: type 0x09, length 0x08
    buffer padded with 0xFF, total = ((mct_len + 8) >> 2) + 3 dwords

This confirms the reference's model independently: magic, 8-byte header, body from +8, CRC chunk
`09 08` whose value covers everything before it, 0xFF padding. The CRC offset is exactly `mct_len + 8`,
which is the CRC chunk's own offset. FUN_0059f760 is the find-chunk-by-type helper, called with 0x1b,
0x1c, 0x1d, 0x15, 0x26, 0x39, 0x35, 0x24, 0x16, 0x0b and 0x1a.

### 10.6 The host's frame send and receive

The send buffer is `device+0x20`; the receive buffer is `device+0x401C`. The signature is
`FUN_005f93b0(cmd, mode, buf, payload_len)`; call sites read
`FUN_005f93b0(0xee, 0, dev+0x20, 0x24)` and `FUN_005f93b0(0xef, 0x80, dev+0x20, 0)`.

Send (FUN_005f93b0):

    *(u16*)(buf + 0) = payload_len + 8      total length
    *(u8*)(buf + 2)  = cmd
    *(u8*)(buf + 3)  = mode
    crc32(buf, len - 4)                     over everything before the trailer
    *(u32*)(buf + len - 4) = 0              the REQUEST trailer is zero
    transport_write(buf, len)               vtable +0x14

Receive (FUN_005f9450):

    recv(buf, &len, 0x3ffc, timeout)        vtable +0x18, 0x3FFC cap
    len == -1                  -> status 0x1F   (timeout sentinel, synthesized by the host)
    len != *(u16*)buf          -> status 0x2F   (length mismatch, synthesized by the host)
    ~crc32(buf, len - 4) != *(u32*)(buf + len - 4) -> status 0x0F   (CRC mismatch)
    status = buf[2]                         the reply's own command byte IS the status
    *(u16*)buf = len - 8                    the payload length, left for the caller

So the reply trailer must equal the **bitwise complement** of the CRC, while the request trailer is
zero. 0x1F, 0x2F and 0x0F are host-synthesized statuses and never appear on the wire. The 0x3FFC
receive cap is the same bound the loader's own read path advertises (0x3FE8 usable), and the 0x3FF8
echo length recorded in the loader tier sits inside it.

`FUN_005f9370` (called before each exchange) invokes transport vtable +0x20 with `(0, -1, -1)`, a
flush/reset of the transport queues.

**Header order is not fully settled.** The host's function writes the length at buf+0, the command at
buf+2 and the mode at buf+3, then treats buf+8 as the payload start, so its header is 8 bytes. Our
captured wire frames, which the device accepts and answers, are
`[u16 0][u16 len][u8 cmd][u8 mode][u16 pktid][payload]` - the same 8 bytes with the first two words in
the opposite order. Both cannot be true of the same buffer. What is established: the total length is
8 + payload and the payload begins at offset 8 in both views. What is not: whether the buffer the
host hands to FUN_005f93b0 is the transmitted frame or a view two bytes into it. Settling it needs a
disassembly read of the call site plus the transport entry (vtable +0x14) rather than the decompile.

## 11. Tooling

Library `tools/bb9900/` and the `bb9900-cli` front end. Extend, never duplicate.

### 11.1 bb9900 library

- `crc.py` - the single CRC-32 (reference §5.5); `usbdev.py` - find / log_ev / start_buswatch /
  port_reset + `EP_OUT`/`EP_IN` + `Session` base (claim + traffic log); `_s1_frames.py` - stage 0/1/2
  framing (capture-derived); `frames.py` - control frames + personas; `sessions.py` -
  BootromSession/LoaderSession; `rtas.py` - `cmd_frame`/`data_frame`/`RTASSession`/`request_frame`;
  `status.py` - status decode over `parse_s1`; `regions.py` - info block + region tables; `channel.py` -
  BbDevMgr control channel; `flash.py` - CFP/RTAS flasher; `sfi.py` - pre-flash verification; `store.py`
  - module store; `mct.py` - the MCT model.
- Rule: any new script or host tool imports the library; a second CRC, a second frame builder, or a
  second transport wrapper is a bug. The scratch `usbtee.py` is only a shim over `usbdev`.

### 11.2 CLI (bb9900-cli)

Verbs:

| group | verbs |
|---|---|
| offline (no device) | `status`, `sfi`, `store`, `regions`, `plan` |
| device, read-only | `probe`, `read`, `checksum` (0xDC/0xE5 only) |
| device, WRITE | `descriptor` (0xF1/F2/F6 - FLASH-WRITING), `erase`, `program`, `complete`, `end`, `flash`, `send` |
| existing | `load`, `loader`, `rtas` |

- **Safety model.** Every write verb defaults to a DRY RUN: it prints the exact frame bytes and the
  warning "This writes the device's flash", and sends nothing. Actually sending requires BOTH `--commit`
  AND a matching `--confirm TOKEN` (an `ADDR:SIZE` target, the word `complete`/`end`, or the full tag hex
  for `send`). `--commit` with a wrong/missing token refuses (exit 1, nothing sent). Exit codes: 0 ok /
  1 fail / 3 verification failure.
- `descriptor` is a WRITE verb, not read-only. `probe` is genuinely non-mutating (only 0xDC/0xE5;
  0xF1 and 0xB1 removed). `send` fires exactly one stage-2 frame through `rtas.request_frame`
  (framing/CRC from the library - nothing hand-rolled).
- The descriptor-frame form (magic 0x92be564a, header 0x0001001a, 12-byte range TLVs with field2 =
  addr+size, 8-byte CRC TLV) is ARM-verified and matches a live 2-range case byte-for-byte. The TLV TYPE
  (`--tlv-type`, default 0x1c) is a knob: the region table is populated at runtime, so the type's
  correctness is NOT proven; a 0x1c-only frame takes the §5.4 SKIP branch.
- `regions.loader_region_ok()` uses the ARM bound `unit*addr + (length-1) <= (limit+1)*unit` with NO base
  term (base is only a floor) and a unit<=0 guard; the two region structures are documented separately;
  named reply constants + `reply_name()`; `read_reply_data()` strips 0xE5's `{u32 cap}` header; a shared
  `open_loader_rtas()` opener in sessions.py.
- `--dir 0` reproduces the captured RIM host frames exactly (hello `02000c000800b0004b593500`); live
  frames used direction 0xF0 and also worked. Only the 0xC0 case tests the direction byte
  (`tst dir,#0x40`), so 0x00 would fail THAT gate.
- Flagged, not fixed: `regions.parse_info_block` reports a checksum of 0x92be564a for info-full.bin -
  that is the descriptor magic, so the parser likely has a stale offset.

---

### 11.1 Command and status tables in the tooling

`tools/bb9900/hostcmd.py` holds the loader's command set and status bytes, named from Loader-2012.exe
(section 10.3). Every reply constant in `flash.py` was cross-checked against it and all match. Use it
rather than bare hex:

    from bb9900 import hostcmd as H
    H.name(0xEE)            -> 'ERASE_SECTOR'
    H.reply_for(0xEE)       -> 0xDE
    H.status_name(0xCE)     -> 'flash region out of range'
    H.is_nonterminal(0x19)  -> True      (the exchange re-sends on this)

`bb9900-cli cmds` prints both tables offline.

### 11.2 Recovery verbs

`bb9900-cli recover` probes the device with the benign 0x01 ping and escalates:

    1. probe as-is                                    (0x01 -> 0x02 expected)
    2. close_channel    release + set_configuration(0) + re-establish
                        the vendor's reset-by-closing-channel, Loader.exe FUN_005b6610
    3. probe again
    4. port_reset       then wait for a fresh 0x0001 bootrom window
    -> 'responsive' | 'bootrom-window' | 'silent'

`--probe-only` reports just the ping result. `port_reset` is the reliable route to a 0x0001 window on
a device that enumerates but will not answer: a USB port reset lands the bootrom window within about a
second, and `wait_pid(PID_BOOTROM_WAIT, poll=0.02)` catches it.

`close_channel` is a SOFTWARE reset and does not power-cycle the device. A device whose USB engine has
stopped completing transfers stays silent through it; a bulk-OUT write timeout in particular means the
endpoint is not being serviced at all, which no host-side reset fixes. Distinguish the two: a silent
READ is a parser or gate state, a silent WRITE is the device's USB stack.

Every cycle should end with `usbdev.release()` - leaked handles are what turn a later claim into the
misleading USBError 13.

### 11.3 The restore path, complete

    bb9900-cli flash <585 sfi> --table recon/device-day/info-full.bin:0xF4 --region 0x181:0x1E8F

`--table FILE:OFFSET` takes the MCT out of the bootrom capture directly (it lives at 0xF4 in the
768-byte info block). `--region ADDR:SIZE` is in BLOCK units - first block, block count - the same units
the descriptor's range table uses, and the same units the erase needs. Without `--data` the programs
come from the SFI itself.

Dry-run output for the real 7.0.0.585 image, verified:

| step | count | payload |
|---|---|---|
| 0xF1 descriptor | 1 | 272 B, the whole table plus the gate types |
| 0xEE erase | 1 | 36 B long form: start 0x181, end 0x200F, blocks 7823 |
| 0xFD program | 125,152 | 512,622,592 B total, equal to the image |
| 0xC0 commit | 1 | zero-length payload |
| 0xDC verify | 1 | {addr, block count} |
| 0xEF exit | 1 | zero-length, sent last |

Order: 0xF1, 0xEE, 0xFD x N, 0xC0, 0xDC, 0xEF. 125,157 frames. The erase range is inside the descriptor
table's range, which is the measured fix for the 0xCE of section 7.4a.

What is still unproven is the run itself: the plan is coherent and every constant in it now traces to
either the host's own code or a live measurement, but no complete write has been executed against a
device since the erase form was corrected. The next live attempt is the first real test of it.

## 11a. The full path, traced end to end

Every frame our tooling emits, against the loader's own handler for it and the host's own equivalent.
Sources are named per row: `blob` is the loader image (loads at 0x40000000), `host` is
Loader-2012.exe, `ours` is this repo's tooling.

### Phase A - bootrom tier (PID 0x0001), stage-1 control frames

| # | frame (ours, hex) | loader / host | reply |
|---|---|---|---|
| A1 | `0000180007ff000052494d2d426f6f744c6f616465720001` setmode(BootLoader) | blob FUN_0000xxxx dispatch on the stage-1 cmd byte; host FUN_005b6610 selects the persona | 49-byte type 0x09, name echoed |
| A2 | `0000190007ff000052494d2d52414d4c6f6164657200000001` setmode(RAMLoader) | same; the 0x0001 window answers this with a 26-byte reply and then goes silent at 0x0A | type 0x09, name echoed, counter incremented |
| A3 | `000008000aff0000` 0x0A pwd-info | the bootrom's password-info command | `0000080010010200` (READY, no password) |
| A4 | (device sends) `00000c001302000000000000` 0x13 ready | unprompted; the pipe desyncs if it is not read | - |
| A5 | `010010007b092b960c000000000001f0` STARTSEND magic | opens the stage-1 data phase | - |
| A6 | `01001800ee5e519f14000000010004f0...` cmd 04 write-memory | stage-1 data write; the host's equivalent is the ramimage upload at host 0x5d9b80 | - |
| A7 | `010010007a29cdc60c00000002000bf0` cmd 0x0B load-commit | commits and runs what was streamed | 0x0C, then re-enumerate to 0x8001 |

Then the loader is uploaded, verified and executed, and the device re-enumerates as 0x8001.

### Phase B - loader control tier (PID 0x8001)

| # | frame (ours) | loader / host | reply |
|---|---|---|---|
| B1 | `0000190007ff...52414d4c6f6164657200000001` setmode(RAMLoader) | the loader's per-persona mode tables | `000031000802010052494d2d52414d4c6f6164657200000100` + capability suffix |
| B2 | `000009000aff000002` 0x0A mode 2 | the port-state gate | the port state advances |

### Phase C - RTAS tier, stage-2. Frame layout `{02 00}{total u16}{body u16}{tag u16}{payload}{crc u32}`

The loader's `r4` (its message pointer) is the BODY, i.e. frame+4, so **`msg+4` is payload+0**. That one
fact resolves every field offset below.

| # | tag | payload (ours) | loader handler | host equivalent | reply |
|---|---|---|---|---|---|
| C1 | 0xB0 | 0 bytes | blob server main loop FUN_00010bcc, case 0xB0 | host FUN_005e1400 `FUN_005db810(0xb0,0xd0,0,...)` | 0xD0 + 4 bytes |
| C2 | 0xF1 | 260 B, the whole table + gate types | dispatch case 0xF1 -> FUN_00003264, whose `switch` covers 0xF1-0xF6 and calls **FUN_0001db2c**, the range-table installer | host FUN_005e09d0 `FUN_005db810(0xf1,0xf6,0,_,1,_)` - a single 0xFF byte | 0xF6, first payload byte 0x01 |
| C3 | 0xEE | 8 B: `{start u32, length u32}` = `{0x181, 0x1E8F}` | dispatch case 0xEE -> **FUN_000132c4**, ARM at 0x400134E0 | host FUN_005db960 `FUN_005db810(0xee,0xde,0,_,0x24,_)` - 36 B | 0xDE + `01 00 00 00` |
| C4 | 0xFD | 4104 B: `{addr u32, pad u32, data}` | dispatch case 0xFD -> FUN_000132c4, ARM at 0x4001335C | host FUN_005dcdb0, sent via FUN_005f93b0 | 0xDF |
| C5 | 0xC0 | 0 bytes | dispatch case 0xC0 -> ARM at 0x4001366C, tests `msg+3 & 0x40` | host FUN_005de580 `FUN_005db810(0xc0,6,0x40,_,0,_)` | 0x06 |
| C6 | 0xDC | 8 B: `{addr u32, size u32}` | dispatch case 0xDC -> FUN_000132c4, ARM at 0x40013308, `ldmib r4,{r0,r5}` | host FUN_005dcc30 `FUN_005db810(0xdc,0xcc,0,_,0x24,_)` | 0xCC + u32 CRC |
| C7 | 0xEF | 0 bytes | dispatch case 0xEF -> ARM at 0x40010FEC, `mov r0,#0xc7` | host FUN_005db630 "Requesting BootImage Exit" | 0xC7 |

### What the trace changed

**The erase (C3) was wrong twice, in opposite directions, and the second error was mine.** The handler
branches on the BODY LENGTH at `msg+0`:

- body < 0x24 -> length is taken from `msg+8` = payload+4, used as given (the SHORT branch)
- body >= 0x24 -> length is `*(u32*)(msg+0x24)` = payload+0x20, multiplied by `*(u32*)0x40030054`,
  the frame-ADDRESS unit 0x80000 - a BYTE count (the LONG branch)

Our original payload was 8 bytes with a byte count, so the branch was right and the value wrong. I then
"fixed" it to the host's 36-byte form, which selects the LONG branch and therefore multiplies again -
the structure was right all along and the 36-byte form is actively wrong for a table in block indices.
The host can use it because its table is in byte addresses (7.1e).

The plan now sends 8 bytes, `{0x181, 7823}`, body_len 0x10, SHORT branch, range `[0x181, 0x2010)` -
the partition, inside the table.

**The program (C4) is correct and always was.** The handler's count is `*(u16*)(msg+0) - 0x10`, i.e. the
BODY LENGTH minus the 16-byte frame overhead, not a payload field. Our body_len for a 4104-byte payload
is 0x1010, so the count is 0x1000 = 4096 = exactly the data length. The address is `*(u32*)(msg+4)` =
payload+0, which is where we put it.

**The complete (C5) mode is right.** The handler tests `msg+3 & 0x40` and `msg+3` is the tag's high byte,
so our DIR_HOST 0xF0 sets bit 6 and passes. The host's own value is 0x40 (7.4b).

**Verified against the loader:** 0xEE and 0xEF route exactly where the jump table says, 0xF1 reaches the
installer through FUN_00003264, and the installer's type list (0x1c, 0x22, 0x1b, 0x1f, 0x24, 0x20, 0x21)
and its 50-entry cap match `mct.py`'s RANGE_CHUNK_TYPES exactly.

### Still not traced

The bootrom stage-1 data phase (A6/A7) is the least verified part: the frames are capture-derived, the
bootrom is mask ROM, and the reference has no disassembly of it. Everything from B1 onward is checked
against the loader's own code.

## 12. Exploit surface

Consolidated catalogue of every lead (current and closed/negative): **`notes/exploit-leads.md`** (the
index). The entries below are the leads with their primitives and status.

### 12.1 Layered gates

1. BootROM (mask ROM): verifies the uploaded loader image; scope open. Password gate = SHA-512 challenge;
   absent on this retail unit.
2. Load layer (BBCFPCOM): address-range check only (device-supplied ranges, table stride 0x2c, +0x1c). No
   signature.
3. OSBL download mode: FD = CRC-only; policy getter +0x1c zero-skip.
4. CMM install: three-key RSA court + two policy bits (§6.3).
5. Secure flavor: metrics word post-connect (ladder 0x20000/0x30002/0x30005/0x3000b/0x3000e); source
   open; host-side checks skippable.

### 12.2 Device-side primitives

- **Unauthenticated RAM write (stage-1):** 34,167 cmd-04 frames (69,152,480 B) written to 0x40000000+ in
  one session, no challenge, retail unit, no password set. Write ranges per the info's 0x0c23 masks:
  [0x00000000..0x0FFFFFFF], [0x20xxxxxx], [0x40000000..0x4FFFFFFF]. Bootrom's own image (0xFFFE0000) is
  outside the writable masks.
- **The signature gate is active at execute, not at write:** the RIM-signed 176-KB loader verifies status
  6; the 69-MB SFI verifies status 10 (different code - format or hash mismatch). Execute refuses (8/5)
  in both cases → jump condition ≠ verify alone; an additional gate exists.
- **Measured candidate primitives:** cmd-04 declared len 0x1000 w/ 0x400 data → reply `ff 15 .. 03` = the
  range-validator rejection (FUN_0001da14 port); session survives (write-length confusion CLOSED,
  validated). cmd-04 edge-exact {0x4FFFF000, 0x1000} → SILENT + hard session hang (DoS-class, not a lever,
  not a brick). seq replay: not reached - open.
- **The gate is an unauthenticated 16-byte memcmp** - knowing the persona string is the whole requirement
  to reach the loader's RTAS server (no signature, no challenge). The OPEN_REQUEST channel name is
  memcmp'd the same way.
- **The echo disclosure primitive** (§5.7/§4.5): cmd 0x0E/0x10/0x11 copies a fixed 0x3ff8 bytes out of the
  RX buffer and takes the reply length from the host frame (clamped only at 0x3ffc), with no port-state
  check - reachable at port state 0, before the gate. Request up to ~16 KB and read loader RAM back. Frame
  `{00 00}{len u16}{0E}{..}`, len up to 0x3ff8.
- **No engine case takes a host-supplied address**; the only host-influenced length is the echo's reply
  length (clamped). The gate itself is a plain 16-byte string compare with no signature or password.
- **The image-descriptor parser (FUN_0001db2c) is bounded** to a 50-entry table and verifies the frame CRC,
  but copies (address,size) pairs unvalidated; every range check (FUN_0001da14/FUN_0001dacc) validates
  against that host-supplied table, so the host chooses which ranges are legal for erase/checksum/stage.
  The flush writes to the fixed 0x41100000 window, so the destination is bounded by the window, not the
  declared address. Enforced bounds: 0xFD staging `(offset+len) < 0x80001`; 0xF5 index < table size; the
  50-entry cap - no host-length overflow found in these handlers. Open: `FUN_0001daf8`'s fixed-region
  check (DAT_0001df30 + *DAT_0001df34) - whether a host descriptor naming RAM addresses would be accepted.
- **JVMDebug crash primitive:** malformed SB 0x00 kills USB for the boot; the phone keeps running.

### 12.3 COD / JL leads

- **E-A. COD put-parser overflow - proven (destructive).** Declared total (BE u32 @0x67) vs streamed
  accumulation: the guard fires only after the chunk lands; a ~64-KB stream into a ~19-KB allocation
  corrupted the module store (Error 507). Control redirection unproven; heap layout unknown. Rides the
  same channel as legitimate installs.
- **E-B. Alloc-cap refusal - proven (negative).** code_size > 0xFFFF → 0x6A (FUN_10079a10). Overflow
  staging must declare ≤ 0xFFFF.
- **E-C. Signature empty-slot confusion - closed, not exploitable.** Positive-verification-only accept
  chain; 0xF5-empty trailers fail.
- **E-D. Trailer self-length confusion - hypothesis.** Trailer {u16 len} clamp to file size unproven.
- **E-E. SFI SHA-1 tier - resolved: host-enforced only (§8.2).**
- **E-F. RTAS RAM-image path - open.** Upload primitives decoded; verification scope of the RTAS-loaded
  image unknown. Cleanest code-exec door if RTAS loads pre-verification.
- **E-G. Bootrom wait-state commit - proven (benign).** 0x0B→0x0C with zero payload leaves the wait state
  cleanly.
- **E-H. IT-policy third-party bit - known-benign.** FUN_10058720 bit 1 gates unsigned installs (policy,
  not a bug).
- **E-I. Loader underflow window - proven static.** `ramloader_parse_stored_components` (0x40002af8):
  persistent-table type-0x24 entries; trailer length bounds reject >0x690, truncate >0x230, never reject
  0-3; 0x40002d50 computes `len−4` unconditionally → 0-3 wraps to a ~4 GB CRC32 over-read. Family-wide
  (all 55 loaders). Entry: unauthenticated persistent write (E8/F) → len≤3 entry → any F4/F5. Defensive
  fix: reject len<4.

### 12.4 Host-side and device→host

- RimUsb.sys IOCTL surface (device type 0x22): 0x220408, 0x22040c, 0x220414, 0x220420, 0x220424, 0x222018,
  0x222040, 0x222044 - all METHOD_BUFFERED (no METHOD_NEITHER), so no obvious dispatch-method
  memory-safety bug; all FILE_ANY_ACCESS, i.e. any local user who can open the device handle can drive it.
- BBCFPCOM/BBToolAuth expose the CFP/RTAS COM objects (CLSID 0379C87F-28BC-4BDF-9744-DAF0C4285BE4) to any
  local user; the "RTAS permission" step is a host-side authorization gate (BBToolAuth), not a device-side
  check.
- **Device→host trust surface:** the 0x22204e path requires magic 0x55aa1230 in a *device-reported*
  structure and then branches on a length taken from the device, using it for buffer handling. Since the
  project controls the device firmware, a crafted device-reported structure is a plausible device→host
  kernel surface. All other paths check lengths before copying and size allocations from the same length,
  so the dispatch is otherwise clean.

---

## 13. Unknowns

Things not yet established. (Section references point at the consuming topic.)

| # | not established | anchor |
|---|---|---|
| 1 | BootROM data-phase pacing/format (one write accepted, second wedges) | mask ROM; no corpus source; fledge metrics-only |
| 2 | OSBL download-mode sustained entry (state byte 2; 0x100E window) | §3.7; re-entry 0x400061a8 |
| 3 | BootROM verify scope of the uploaded loader | mask ROM |
| 4 | DM/DIAG channel availability (needs full-OS boot) | §2 |
| 5 | E8 persistent-write frame layout | OSBL 0x40005ef4 loop |
| 6 | Loader cmd-tail payload semantics (E4, EB only; EE/DC/DA/AF/B3/E0 now named from the host) | §5.7, §10.3 |
| 7 | Secure-flavor metrics producer | part-11 trace |
| 8 | BootROM 0x11/0x12 semantics | 0x11 answers `00000c000000010011010300` |
| 9 | JL unhandled dispatcher arms | §6.1 |
| 10 | MFGAUX decode | MML package |
| 11 | ~~Flash block size~~ CLOSED: 0x10000, read directly from the factory MCT's FS Dynamic unit (both 9900mfi.exe tables), so MCT index 0x10 is byte address 0x100000. The pre-0x40030070 MCT read is still open | §7.1, §7.1e |
| 12 | Partition names → addresses. Narrowed: the FACTORY MCT (legacy flavour) gives them as byte addresses - Flash Chip 0x01000000..0x017FFFFF, FS Dynamic 0x00010000..0x017EFFFF unit 0x10000, OS NV 0x017F0000..0x017F3FFF unit 0x2000 - so the names-to-addresses mapping is available statically from 9900mfi.exe for the legacy flavour. The device's own NAND-flavour table still needs a read | §7.1e, §7.6 |
| 13 | How the host delivers the descriptor into the descriptor flash block. Narrowed: the host's 0xF1 carries only 0xFF (an empty TLV list), so the vendor route never supplies a table - the table comes from the device. Our 260-byte 0xF1 is the host-route variant, and both are accepted | §7.2, §7.5a |
| 14 | ~~Which tag actually reaches FUN_0001db2c (descriptor install)~~ CLOSED: the install takes effect. The post-write readback (`mct-readback.bin`) is a valid MCT with the host builder's header length 0x1A, 20 chunks, the gate types 0x1b/0x24/0x1c present and 0x19/0x1A gone, and ranges covering the partition (0x181, 0x182, 0x183-0x200F). The erase's 0xCE was our units, not the table | §7.4a, §7.5b |
| 15 | The store-vs-flash span tension (record carries both a load and a flash address?) | §7.6, §9 |
| 16 | ~~0xF2 payload form~~ CLOSED: 8 bytes, two u32s (base, size); reply byte 0x01 on success | §7.5a |
| 17 | ~~The 0xF1/0xF2/0xF6 host cmd byte~~ CLOSED: 0xF1 UPGRADE_MCT_TO_RESIZABLE, 0xF2 RESIZE_MCT_PARTITION, 0xF6 DOWNGRADE_MCT_FROM_RESIZABLE (host literals) | §10.3 |
| 18 | BbDevMgr channel trailer contents, byte +1 semantics, name-vs-type relation | §10.2 |
| 19 | How the persona handshake is issued below BbDevMgr. Narrowed: the handshake is an ordinary bulk frame (`FUN_005f93b0(cmd, mode, dev+0x20, len)` -> transport vtable +0x14), not a control transfer, which is why no control-transfer IOCTL is needed | §10.1, §10.6 |
| 20 | `BBCFPCOM -> BbDevMgr::Advise() -> RimUsb.sys` IOCTL to the wire form. Narrowed: the wire form is the 8-byte-header frame of §10.6; the remaining gap is the vtable +0x14/+0x18 transport entry and the buffer's relation to the transmitted bytes | §10.1, §10.6 |
| 21 | seq replay (stage-1 / loader) | not reached |
| 22 | store.py output (never run against real flash - no dump exists) | §9 |
| 23 | `regions.parse_info_block` checksum offset (reports the descriptor magic) | §11.2 |
| 24 | The frame header's first two words: the host's send order vs the captured wire order (§10.6) | §2.1, §10.6 |
| 26 | Whether the range validator accepts a range SPANNING table entries, or requires it inside one. The readback covers 0x181-0x200F with three entries, and the erase we send is one range over all three | §7.5b |
| 25 | Whether the host's request trailer being zero (vs the reply's ~CRC) is enforced by the device | §10.6 |

Boot-chain note: the forced-download-mode counter is threshold N = 0x400 = 1024 failed boots (flash
@0x46613748); the hook table is runtime-installed (placeholder 0x2 @0x46613758); thunk 0x4005bf38
(`[+0x3c]` hook on param==0); boot callbacks @0x46605200..21c (8 ptrs). Forced download mode by boot
interruption is impractical.
