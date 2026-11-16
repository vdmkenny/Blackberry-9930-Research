# SESSION 2 — DEVICE DAY STATE

**One-page pickup doc.** Narrative: `vdmkenny-session02-device-day.md` (session 2 record) and `vdmkenny-session01-firmware-loader-policy-and-callers.md` (session 1, parts 1–14).
Evidence & repro: `../recon/device-day/`. Verify against that before acting on anything here.

## Goal
Bypass the 9900's firmware-verification chain → persistent custom code / Linux.
Immediate objective: enter download/flash mode (USB PID 0x8008/0x800A/0x800B) without hardware mods.

## Device (live, on desk)
- BlackBerry Bold **9900** (not 9930), OS **7.0.0.585**, PIN 0x842E1329, VID 0x0FCA.
- PID map: **0x8004** = booted normal · 0x0001 = boot transit (proven non-protocol) · off = rebooting.
- Flash states 0x8008/0x800A/0x800B: **never entered**. Flash NEVER written. Battery full (stall was software).
- Phone lands in full-screen "PC ↔ BlackBerry" desktop mode after boots; JL channel works from that state.

## Verified channel (tools/bb_jl.py — proven all day)
- SB framing `pkt()`; select mode "RIM_JavaLoader" → socket 5 → HELLO 0x64 → 0x70 loaderDebugMode(false).
- **Mode lock: ONE JL session per phone boot.** Broadcast SB_RESET (0x03→0x00FF) frees it via reboot.
  Resets can be DELAYED 1–2 min — don't misread a later reboot as spontaneous.
- JL replies: `[05 00][u16 len][payload]`; ack payload `64 00 <seq>`; error `69 00 00 00`; unsupported `00 04 00 00`.
- Module read: `0x80 name→id` → `0x7e id→size` → `0x68` chunks (`0x6e` data, `0x64` end). Works (net_rim_cldc 100%, net_rim_os 98%).
- Async: SB 0x0b = socket close, 0x13 = seq handshake; directory arrives as data pushes. Drain between commands.

## COMPLETE JL command table (decompiled: Jvm.dll FUN_1011fef0 — definitive)
0x66 baud · 0x69/0x7b DELETE_MODULE(force) · 0x6a delete-all · 0x6b del persist-store ·
0x6d GET_MODULE_HANDLES · 0x6e/0x7d GET_(SIBLING_)MODULE_INFO · 0x6f GET_MODULE_DEPENDENCIES ·
0x70 DEBUG_MODE(bool) · 0x71 GET_DEVICE_INFO · **0x72 CLOSE_AND_RESET** · 0x73/0x74 eventlog ·
0x78 GET_OS_METRICS · 0x79 GET_BOOTROM_METRICS · 0x7c SET_TIME · 0x7e GET_MODULE(handle) ·
0x7f GET_MODULE_SIBLING_HANDLES · 0x80 GET_MODULE_HANDLE(name) · 0x81 SET_RADIO_STATE ·
0x82 GET_GROUP_HANDLES · 0x83 GET_GROUP_HANDLE(name) · 0x84–0x86 GROUP ops · 0x87 SCREEN_DUMP ·
0x88 CLEAR_EVENT_LOG · **0x89 RECOVER_FLASH (CLOSED: store-repair check; u32 trace-only)** ·
0x8a–0x8c OTASL · 0x8d CLOSE (0x78 reply = "reboot required") · 0x8e LOG_STACK_TRACES ·
0x8f/0x90 WAF on/off · 0x95 FORCE_PENDING_UPDATES.

**Live-tested negatives:** 0x89(1)/0x89(2)+reset = normal boot. Bare gap commands 0x60–0x94 mapped, no reboot-to-flash.
**STRATEGIC: the OS tier contains NO path to download mode.** Entry is below the OS.

## Ranked doors (open)
1. **OSBL persistent flags** — boot-failure counter forces download mode at N failures (notes l.323);
   counter = persistent-table TLV entries (types 0x19/0x1a appear in transformers at init+0x27f4c/0x28262/0x2860c;
   TLV getter entry = init+0x4c5da). UNKNOWN: threshold N, forcing value, write path. Next: decompile around
   init+0x27f60 case-tree (calls getter with types 0x24/0x1b/0x19/0x1a) and find the counter compare + decision.
   NOTE: no BL calls reach the table subsystem — invoked via callback tables (one found at 0x40002224+, entry 0x4004c5c7@0x40002248).
2. **BootROM USB session** (F007/SLIP family, from BBCFPCOM decode) — needs device already in bootrom.
3. **Boot-transit timing** — counter-lengthened 1→8 s window; 35-opener campaign was silent (JL/brm/SLIP forms tried).
4. **Exploit route** — COD parse-before-verify (session 25); parser crash = recoverable App Error 104.

## Assets (all on disk)
- Ghidra projects (`work/ghidra-projects/`): native2 (init image @0x40000000, 18k fns) · thirdimg (@0x46000000, 54k fns — NOT 0x4ce00000, corrected) · r49 (@0x49000000) · r4a (@0x4a000000) · jvmdll (simulator JVM peer, x86, JL dispatcher) · jloader (javaloader.exe symbols) · blackberry-loaders/host (prior sessions).
- Simulator `scratch/bb9900-day/sim9900/`: 1,785 CODs + **4,910 .debug files** (7.1.0.318) + Jvm/fledge DLLs.
- Toolchain: cod2jar (`scratch/bb9900-day/bb-tools/target/release/cod2jar`, debug-dir=sim9900/Debug) + VineFlower → readable Java (proven: 887 files from net_rim_os).
- Live CODs: `scratch/bb9900-day/cods/` + `recon/device-day/`.
- Loader/host corpus: MFI-40572-025, 3 SFIs, javaloader.exe (full symbol set), BbDevMgr, BBCFPCOM.

## Rules of engagement (user, verbatim)
- "windows host not available." · "stop saying ghost" · never call mid-boot "booted" (progress bar ≠ booted; ~30 s+ latency; user's screen report is ground truth) · battery pulls tick the boot-failure counter · no flash writes on weak battery (currently full) · never publish to upstream repo (private fork only).
- Keep docs clean as you go; everything written so the next agent can continue.
