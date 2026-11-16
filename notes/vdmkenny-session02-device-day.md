# vdmkenny session 2 — device day (the physical 9900)

Continuation of `vdmkenny-session01-firmware-loader-policy-and-callers.md` (static/offline work).
Session 2 = everything with the live device. One-page summary: `vdmkenny-session02-state.md`.

## Part 15 — Live JavaLoader session

Device arrived (eBay, sold as 9930). First USB poll: `RIM Composite Device`
cycling on/off every ~12 s = brown-out boot loop (dead JM-1). After ~20 min on
a GaN wall charger it booted; user selected USB mode at the prompt.

**Identity (via JavaLoader `0x71`, not the listing): this is a 9900, not a 9930.**
HWID bytes `07 00 12 04` (BE `0x07001204`) in DEVICE_INFO and BOOTROM_METRICS;
9930 would be `0x05001204`. PIN `0x842E1329`. OS **7.0.0.585** (module metadata,
build date "Nov 30 2011"). 1020 modules on device (incl. prior-owner apps).

USB states observed: PID `0x0004` during boot-loop phase, PID `0x8004` when
booted with USB mode selected. Vendor interface 0 (class 255/1/255) carries the
serial channel; **data endpoints are `0x02` OUT / `0x82` IN** (512-byte bulk),
not `0x01`/`0x81` — the latter accept writes but are dead air for this protocol.

Upstream `tools/bb_jl.py` (session 25) works on macOS/pyusb 1.3.1 as-is:
select `RIM_JavaLoader` → socket 0x0004 → HELLO → commands. Verified this
device: `0x71` DEVICE_INFO (40 B), `0x78` OS_METRICS (460 B), `0x79`
BOOTROM_METRICS (732 B), `0x6d` GET_DIRECTORY (2040 B = 1020 u16 entry IDs),
`0x6e` GET_DATA_ENTRY (module name+version strings), `0x87` screenshot → 16 B
geometry only (`0280 01e0` = 640×480) — pixel snapshot blocked, consistent with
SFI string "BORK snapshot not allowed on secure device; use javaloader or
escreens". `0x92` (NvStoreDump) rejected resp `0x00` — loader-channel only, as
session 25 found.

BOOTROM_METRICS tail (novel, session 25 didn't parse): property records
`0x0c23` ×3 with values `0x00/0x20/0x40` and bit-masks `ffffff0f/2f/4f`, a
`0x0809` record = `0xc191b54c`, then ~800 B of `0xFF` — shape of an eFuse
readout with sparse programmed bits. Property `0x32` (JVM secure flag root per
session 25) present as `0f000000 3208 0000 10000000` — value reads 0x10; exact
encoding unresolved. Raw dumps saved scratch-side (`bb9900-day/*.bin`).

Next: OS image hunt for the serial-channel mode table beyond
`RIM_JavaLoader`/`RIM_JVMDebug` (none in .sfi strings — the loader/download
path stays a pre-OS state); boot-failure counter route into OSBL download mode;
parse `0x0c23`/`0x0809` records against the OS handler.

## Part 16 — Device day 1 (cont.): download-mode campaign

**SB_RESET primitive verified.** Channel-layer `SB_COMMAND_RESET (0x03)` (Barry
`protocol.h` naming) sent raw on EP `0x02` reboots the booted device — proper
`RESET_REPLY (0000080004ffXXXX)` then clean re-enumeration. Mid-boot resets can
crash the JVM (observed: white screen **App Error 104**, recovered on second
boot) — evidence the OS boot-failure path is tickable from software.

**Transit state identified.** Every cold boot transits a brief pre-OS USB state:
PID `0x0001`, product string "BlackBerry" (no serial), single vendor interface
255/1/255, bulk pairs `0x81/0x01`+`0x82/0x02` at 64-byte maxpacket
(`dl-pid0001.json`). OUT traffic is accepted on `0x02` only; `0x01` times out.
No spontaneous announcement on either IN endpoint. Transit length grows with
repeated failed boots (1x → 3x per cycle after ~6 software ticks), consistent
with the OSBL boot-failure counter (`0x19`/`0x1a`) extending its download-listen
window.

**Probes into transits: no replies yet.** Fired into live windows, all accepted
on write, zero responses: loader-framed `0x0b ff×8` / `0x10` / `0x12` / echo /
`F4` / `E4` / `B1` / `D8`; BootROM-framed (`[u32 total][u32 crc][u16 cmd][u16
seq][fields]`) `F00A`/`F009`; bare CFP magic `59ab797d`. Either the opener is a
command we haven't guessed or the serving stage needs a session bootstrap.

**Factory tooling chain (downloaded + inspected).** MFI MultiLoader 2.0.1.3
(archive.org, range-fetched members only): `MML.exe` (.NET) contains
`ConnectToBootrom`, `BootromTimeout`, `PasswordHash`, `GetRandomPassword`,
`passwordNuke`, mode string `RIM_JavaLoader` and `RIM_MFGAUX` (manufacturing
aux mode?), and shells out to **`Loader.exe -u -w{0} deviceinfo`** — Loader.exe
has a CLI verb dialect ("Patriot" commands) worth enumerating. `BbDevMgr.exe`
(native) knows only composite PIDs `0004`/`8004` → the reboot-into-BootROM is a
serial-channel command, not a separate USB identity; its USB protocol delegates
to a `RIM_VSPLib*` DLL (not yet pulled). Loader.exe help block hunt hit xmllint
strings (false lead on "free").

**Toolchain breakage (blocker, unresolved).** Ghidra 12.1.3 Java headless
scripts stopped loading after 13:09 ("class could not be found / Failed to get
OSGi bundle") — persists across: fresh script dirs, cache nukes, full
`~/Library/ghidra` reset, JDK swap to homebrew OpenJDK 27. pyghidra (CLI and API
modes) crashes with JVM SIGBUS `BUS_ADRALN` in CoreFoundation/FSEvents — same
Temurin 21.0.12.1 JVM. Conclusion: JVM-on-macOS-27.2.1 native bug affecting
class/bundle file operations. Mitigation: radare2 6.2.6 installed; PE/string
analysis continues outside Ghidra.

**Live now:** `softloop4` (JL-echo-paced software ticking, transits lengthening)
+ `dl_rotate2` (one candidate opener per transit, 3 s reads).

## Part 17 — JVMDebug engagement (live), framing correction, Barry command table

`RIM_JVMDebug` mode select on the live 7.0.0.585 device: **accepted with no
password/BBID challenge** (unlike session 25's 7.1.0.1066 device) — screen
shows "debugger attaching". Select reply carries mode-info TLVs
(`01 0007 00 | 02 0007 00 | 03 010000 | 04 010000 | 05 1003 00`); socket 6;
OPEN_SOCKET → OPENED. Channel then pushes an `SB_SEQUENCE_HANDSHAKE (0x13)`
notify (informational — bb_jl skips it, no reply needed).

JVMDebug command set (from Barry `packet.h` comments — they never finished
their attach implementation): `0x01` unknown/attach-ish, `0x02` Stop (VM halt —
DANGEROUS, no known resume), `0x06` GetStatus, `0x08` GetThreadsList, `0x0d`,
`0x0e`, `0x33`, `0x44`, `0x45`, `0x46`, `0x50`, `0x53`, `0x54`, `0x6f`,
`0x84`, `0x85`, `0x8d` GetModulesList.

**Framing lesson (cost a crash):** JVM/JL-family commands go as the SB-layer
command byte (`jlcmd`-style `[sock][size][cmd][unknown][psize]`), NOT as body
payload under command byte 0x00. A body-framed packet read as garbage echo and
killed the channel; device dropped off USB and stayed dark 8+ min (wedged or
battery-flat after 90 min of boot loops — screen state per user pending).
Corrected probe staged: `jvmdebug2.py`.

**JL gap-probe results (live, 20 commands, no destructive ones):** `0x82` →
ACK + 184 B table of 92 ascending u16s (entry/offset table — unidentified);
`0x8e`, `0x93` → bare ACK; `0x6c`, `0x7a` → error 0x71; `0x83`, `0x8b` →
error 0x69; everything else → unsupported (0x0004). No reboot-to-download
command found in the JL gap space.

**BBCFPCOM.dll (factory protocol lib) decoded highlights:** BootROM opener is
command **`0xF007`** (frame len 0x0e, seq u16, fields 2 B — candidate 0x0010
from `mov dword, 0x10` near the packet build), sent before F009/F004/F00A/F005;
then a read loop on transport vtable+0x18. Connection types: BuiltIn / ARM /
Intel / QNX-ARM. Radio reset paths are serial-AT (not handset). MML shells out
to `Loader.exe -u -w{0} deviceinfo` (Patriot CLI dialect). Our F007 attempts
into transits were all write-accepted, never answered — stable download state
still required.

## Part 18 — Download-mode campaign: verdict and consolidation

**Transit characterization (final).** ~35 well-formed openers were delivered into
live `0x0001` windows across every variant we could derive from ground truth:
loader-framed (`0x0b/0x10/0x12/echo/F4/E4/B1/D8`), BootROM-framed bare
(`F00A/F009`, 12/14/16-byte `F007` with field 0/1/0x10/0x0010), and the same
**SLIP-wrapped** (`0xC0`+escapes, per BBCFPCOM's "Received invalid SLIP frame").
Writes were accepted (mostly on EP `0x02`; `0x01` rejects) — zero replies, ever.
Windows ranged 1–8 s, lengthening with failed-boot accumulation, clearing after
one successful boot. Conclusion: the `0x0001` transit is the boot-time USB
re-init, not a served protocol state; no reply was ever going to come.

**Counter observations.** OSBL boot-failure counter confirmed live: repeated
interrupted boots lengthen the download-listen transit (1 s → 3×/cycle ~8 s),
and a single clean boot resets it. Battery pull mid-progress-bar is the tick;
SB_RESET mid-boot can crash the JVM (App Error 104) which also counts.

**Reset semantics.** Broadcast `SB_RESET` (target `0x00FF`) reliably reboots a
booted, sessioned device. It is IGNORED with a pending USB-mode popup, and a
frozen UI (popup hang after socket-scoped reset) required a battery pull.
Socket-scoped reset (`jlcmd(sock, 0x03)`) wedged the UI once — do not use.
`0x93` (undocumented, bare-ACK) + reset → normal reboot: not the loader flag.

**Factory-stack decode (BBCFPCOM.dll / BbDevMgr / MML).** CFP class hierarchy
(`RIM_CFP::Bootrom/CFP/FileSystemImage/...`); bootrom connect = transport config
→ `F007` (14-byte lead packet, fields 2 B) → SLIP framing with CRC + sequence
validation ("Bad sequence number", "Invalid frame (CRC) sent"). Connection
applies to a device ALREADY in bootrom. The composite-channel command that puts
a healthy phone there was NOT found: it lives below BBCFPCOM in the
BbDevMgr/VSP (RDM) layer (`RIM_VSPLibConnect_RDM` et al.), and the VSP DLL is
not in the MML package (it ships with Desktop Software's driver set — not yet
extracted). MML's own mode string is `RIM_JavaLoader` — factory CFP rides the
same JL socket we already hold.

**Next-session entry points (ranked).**
1. Windows host (any box/VM with real USB): run stock `Loader.exe`/MML against
   the phone ONCE with a USB sniffer (or our logger on the same VID/PID filter)
   — captures RIM's own reboot-to-bootrom exchange verbatim. Definitive.
2. Extract Desktop Software drivers (Data1.cab) → VSP/RDM DLL → decode the
   reset-to-bootrom command; replay over bb_jl.
3. OS-side dispatcher: `RIM_JavaLoader` string exists only in the SFI initial
   image with no literal refs — dispatcher is in record-loaded regions
   (possibly compressed); needs the record-region images dumped and scanned.

**Session inventory (all pushed).** Notes parts 15–18; raw dumps
(device-day/*.bin, descriptors, gap-probe table); factory binaries (MML.exe,
BBCFPCOM.dll, BbDevMgr.exe, RIM_MFGAUX.dll); Barry sources (protocol.h,
m_jvmdebug.cc, packet.h/cc, socket.cc); probes and loop scripts in
`bb9900-day/`.

**Desktop driver set extracted (Data1.cab → `bb9900-day/desktop-drv/`).**
`BbDevMgrPs.dll` = COM proxy/stub for **IVSP/IVSPMgr/IVSPConnection/IVSPEvents**
(the virtual-serial-port API — marshalling only, no implementation). The
Desktop-build `BbDevMgr.exe` (577 KB, Nov 2011 — newer than MML's) watches SIX
PIDs: `0004/8004` (normal pair), **`0008/8008` (boot-phase pair — never
observed on our device), `800A`/`800B` (unpaired special modes — flash/download
candidates)**. The transition command lives in this binary's VSP implementation
(the `RIM_VSPLib*` C API); first disassembly passes found PID strings only in
device-notification registrations — the protocol functions need a systematic
pass (next session; ~hours, all materials saved). Note `RimUsb.sys`/NT.inf and
`RimSerial.sys`/inf also extracted — the kernel drivers contain the raw
endpoint/pipe logic if the service decode stalls.

## Part 19 — rimser hunt, factory-stack completion, SB-layer discoveries

**rimser.dll is legacy.** Traced the full chain: BbDevMgr/BBCFPCOM load
`RIM_VSPLib*` dynamically from `\Research In Motion\USB Drivers\rimser.dll`
(the LoadLibrary string is in BbDevMgr) — but no accessible era ships it:
Desktop 7.1 Data1.cab (no), MML 2.0.1.3 (no), USB Drivers 5.0.0.2 (2016 MSI —
WinUsb era, no), Desktop 6.1 (DM6.1 b038, 122 MB installer pulled from
archive.lunar-project.org — its MSI+cab also no). Conclusion: the VSP
protocol implementation lives **inside BbDevMgr.exe** in all accessible
builds; the VSPLib import strings are legacy fallbacks. The reboot-to-bootrom
command therefore = a focused disassembly of the Desktop-build
`BbDevMgr.exe` (saved) — needs a working decompiler (Ghidra JVM broken on
macOS 27; fix queued).

**Complete loader API vocabulary recovered** from BBSAK 1.9.11's bundled
RIM `javaloader.exe` (161 KB, also saved): 56 `loader*` entry names
(alphabetical registry, not a command map) — includes
`loaderRecoverFlash`, `loaderSetNoResetMode`, `loaderDebugMode`,
`loaderJavaDump`, `loaderForcePendingUpdates` — several map to JL numbers
we probed; `loaderSetNoResetMode` implies loads normally trigger resets.

**SB-layer gap sweep (live, 44 commands).** Unknown SB commands mostly echo
(`cmd 0x00` reply). Real finds: **SB `0x16` → reply `0x17`** = Extended
Properties query (returns UTF-16 "Extended Properties Version" +
"NetworkType" records — undocumented subsystem, param-indexed); SB `0x12` →
sequence resync (`0x13`); **SB `0x20` with any 4-byte payload silently
consumed and FREEZES the device UI** (serial-service wedge; battery-pull
recovery; not a mode switch — device stays `0x8004`). Freeze reproduced
once via socket-scoped `SB_RESET` too: channel-layer control commands can
wedge the UI — probe with care.

**Acquired this stretch:** Desktop 6.1 installer (122 MB, lunar archive),
USB Drivers 5.0.0.2 MSIs x86/x64 (anpho/BlackBerryInstallers mirror),
BBSAK 1.9.11 (`BBSAK.exe`, RIM `javaloader.exe`, `Language.txt`),
`Interop.BBCFPCOMLib.dll` (full CFP COM API: `ConnectToBootrom`,
`LoadBootrom`, `HeadInTheSandMode(bChangeMode, pbHISMode)`,
`Connect/ConnectAnyUSB/ConnectUSB` all take `nResetTimeOutMs` — the reset
is PART of connect), typelib fragments (`ConnectToBootrom(W,W,W)`), and the
ICFPGRSCOM vtable (67 entries, thunks at `0x10065120` dispatcher).

**Where the entry mechanism hides (next session):** BbDevMgr-desktop.exe
device-IO cluster: CreateFileA sites `0x40fc3c/0x418862/0x41a7d8...`,
overlapped WriteFile `0x418bba`, DeviceIoControl cluster `0x418faa+`;
SetupAPI enumeration; PIDs `0008/8008/800A/800B` special modes.

## Part 20 — Ghidra restored; BbDevMgr service protocol decoded

**Ghidra working again** via the LG-project recipe: `JAVA_HOME=<temurin>
GHIDRA_INSTALL_DIR=<install> ~/Library/ghidra/ghidra_12.1.3_PUBLIC/venv/bin/python`
+ pyghidra `open_program()` — NOT the Xcode python with pip pyghidra (SIGBUS)
and NOT analyzeHeadless Java scripts (OSGi). Project locations must avoid
dot-dirs (`~/.hermes/...` → IllegalArgumentException; use work/). The venv
lives INSIDE the settings dir — do not rename it (I did; restored).

**Desktop BbDevMgr.exe (2,672 fns analyzed) — the service architecture:**
- `BbUsbDevice` (ctor 0x41a696, vtable @ 0x45c8a4, 19 methods): opens
  `\\.\{SetupAPI path}\MAIN` (CreateFileA 0xc0000000), completion port,
  overlapped Write (0x418b69), ioctl cluster 0x222038/0x22203c/0x222044/
  0x222048/0x22204e/0x222054 (RimUsb.sys driver interface).
- `_IntDevice` COM class (vtable @ 0x456184, 16 methods): device channel API.
  idev[13] (0x414bd6) = **the service connect/handshake**; idev[9] (0x41429b)
  takes a wide-string property (ConnectUSB(bstrProperty,bstrValue)-shaped).
- **SB packet builder 0x411c9b** — byte-exact match to bb_jl `pkt()`:
  `[u16 socket=0][u16 size=len+8][u8 cmd][u8 target][u8 unknown][u8 seq][data]`
  — our framing was always correct.

**Service handshake (full sequence, 0x414bd6 + 0x412797):**
1. SB `0x01` (echo) with 8-byte QueryPerformanceCounter timestamp (0x412797)
2. SB `0x05` ladder with u32 attr words: `0x10014, 0x40008, 0x50004, 0x60004,
   0x70004, 0x80004, 0xa0004, 0xb0004, 0x207d0`, then `0x110004` ×N (loop
   until `ipv4address` property set, ≤10 × 1 s)
3. SB `0x1b` with u32=1 — version-gated (`fw >= 0x202 && flag==0`)
4. BbUsbDevice ioctl channel opens; `HubAddress` property write
- Password path: SB `0x0f` with 0x44-byte crypto blob (HCRYPTKEY), challenge
  from `SB_PASSWORD_CHALLENGE` — 0x40c641.
- Properties dispatcher (0x41620c, resp to 0x16): case1=GUID(20B),
  2="BR Metrics", 3="OS Metrics", 4="NetworkType"+"BBPIN" — matches our live
  0x16/0x1b probe results.

**No reset-to-bootrom found in the service** — transport/handshake only.
The reset lives in the client layer: `loaderclient.dll` (642 KB, Desktop's
loader client) has `connection_no_bootrom` / `bootrom_secure` / mode strings —
Ghidra project `loaderclient` queued; command senders with parameters are the
next decode target. Our JL gap sweep was BARE commands only; RIM's own
param'd JL usage from loaderclient will map that space.

## Part 21 — OS image (native2) analyzed: mode channels + JvmOSReset

**Initial image fully analyzed in Ghidra** (project `native2`, ARM:LE:32:Cortex
@ 0x40000000, 18,321 functions; headless import `-loader-baseAddr` works fine —
only Java postScripts are broken; pyghidra needs
`nested_project_location=False` for headless-created projects).

**Mode channel registrations found:** `RIM_JavaLoader` registered by
FUN_40277028 (`UsbRegisterChannel` with limits {0x100, 0x10, 0, 1, 0x800,
0x800, 1}); `RIM_JVMDebug` by FUN_4021d980 ({0x100,0x10,0,1,0x700,0x700,1}).
Both invoked from **`FUN_4019ff7c` = `JvmOSReset(type, reason)`** — the OS
reset orchestrator: re-registers ALL USB channels (~15 registration calls),
distinguishes reset classes via `param_1` (0 vs non-zero) and reason codes
(0x73 = MMU error → `FUN_4019ddb8` error path). Reset executor path
FUN_402266e0 handles backlight/domains bookkeeping around resets.

**No static callers of JvmOSReset in the image** (reached from the Java layer
via the JNI/native-method bridge, or by computed dispatch) — the trigger
chain from a JL/SB command to a bootrom-class reset passes through the JVM
tier (apps image, record regions). ARM-BL scans into Thumb regions give
false positives — use Ghidra xrefs only.

**Session-bottom state:** every layer decoded and saved; the one open
question (the exact reboot-into-flash trigger) is bounded to: (a) JVM-tier
native method tables in the record-region apps image, or (b) the OSBL
persistent-flag semantics we already partially mapped (flags 0x19/0x1a).
All tooling restored and proven: pyghidra-venv Ghidra, r2, pyusb stack,
bb_jl channel, live device on desk (9900, 7.0.0.585).

## Part 22 — SFI tail = third image (JVM/kernel services); JvmSafeBootMode

**Record-region extraction** (`bb9900-day/regions/*.bin`): regions are raw
ARM code/data (r4d starts with ARM at base), but contain NO Java/module
strings — the apps live in the flash FS as .cod, not in these images.
Cross-image u32 scans for `JvmOSReset` (0x4019ff7c/d): zero hits in all
regions AND the tail — the JVM-tier caller is computed/indirect.

**SFI tail (17,545,164 B after the record stream) = the third image**:
header `FFFFFFFFFFFFFFFF` + ASCII `RIMOS-ECC-SHA512`, moderate entropy
(6.3–6.8 = uncompressed code), contains the JVM bridge and kernel services
(`JVM_CALL(jvmCardDetected …)` trace family, `/services/jvm`, NFC stack).
This is the JVM-tier analysis target for the reboot-into-flash trigger:
import at its load base (~0x4ce00000 per prior third-image mapping) and
hunt the native-method tables.

**`JvmSafeBootMode`** (string @ initial-image 0x1cdb28 → VA 0x401cdb28,
referenced from `FUN_401cd1e8`) — a JVM VM property registered in the VM
constructor (`VM_Init0`/`VM_HIF`/`VM_HOK` trace strings; VM struct setup at
FUN_401cd1e8). Boot-mode property family confirmed on the JVM side; the
flash-boot variant should live beside it in the property table.

**Other finds:** `boot_elf_loader`/`boot_sec_elf_loader` +
`_factory` variants (strings @ initial image 0x1837b0-0x1837ec);
"Reload Software" @ tail 0x5012e5; `JvmVMemHostileChecks` VM property.

**Third image analyzed** (project `thirdimg`, base 0x4ce00000, **54,217
functions** — largest program in the workspace). Services framework mapped
by name: `/services/jvm` (3 copies), `/services/nfc`, `/services/input`,
`/services/windowmanager`. No direct string xrefs (table-driven references
— the firmware's consistent pattern); trigger hunt continues from the
service-registry tables. "Reload Software" string is in the SFI record
stream (file 0x5012e5), not the tail.

**Base correction (corrects a prior-session assumption):** the third image
loads at **`0x46000000`**, NOT `0x4ce00000` — 218 K internal pointer hits
cluster at 0x46 (peaks 0x460/0x462/0x463 MB), none at 0x4c. Re-analyzed at
0x46000000 (`thirdimg`, 54,280 fns). Service-name strings resolve as TRACE
arguments (e.g. "Opening /services/nfc channel" pool-refs are inside
assert/trace macro sites at 0x460455ca/0x4604f16c/0x46050984/0x460571ba →
assert printer FUN_4605c33a with source-line numbers) — the image is
correctly based; the service-registry itself is table-driven beyond string
xrefs. Continuation: resolve the service table structs via the trace-line
numbers (FUN_4605c33a's line args map to source files) or via the JVM
bridge message format (`bridge connection ... to jvm` family), then walk to
the JVM service command handlers and the flash-reboot command.

## Part 23 — javaloader.exe symbols: the complete RIM loader API map

**javaloader.exe (BBSAK, 161 KB, 2009-era) carries full function symbols**
(Ghidra project `jloader`, 39 channel-user functions named). The complete
RIM JavaLoader wire API, from RIM's own linked code:

- loaderConnect / loaderDisconnect (0x8d) / FUN_00404320
- 0x6d loaderGetModuleHandles; 0x82 loaderGetModuleGroupHandles (= the
  live 184-byte table!) & loaderReplaceModuleGroup; loaderGetModuleSiblingHandles
- loaderDeleteModule / loaderDeleteAllModules / loaderDeletePersistentStore
- 0x68 = file/data transfer chunk (send + receive paths); 0x7a = transfer
  ABORT (context-gated — bare 0x7a → device error 0x71 "wrong context")
- header byte 1 / 0x11 on the transfer open block = final-chunk flag
- **loaderDebugMode = 0x70, psize 1, payload bool** (CLI `-u`?; payload
  `param!=0`) — the "SET_UNKNOWN1" of session 25
- **loaderResetToFactory = 0x91 psize 0** (confirms exclusion)
- **loaderRecoverFlash = 0x89, psize 4, payload BIG-ENDIAN u32**
  (serializer FUN_0040b2c0: >>24,>>16,>>8,>>0); CLI verb takes a numeric
  arg passed straight through (`_strtol`) — semantics device-side.
  Live bare 0x89 → ack 0500080000040000 (unsupported) = psize-gated;
  the param'd form is the REAL command.
- **loaderForcePendingUpdates = 0x95, psize 2** — above the probed range
- loaderGetEventLogSize/Entry, loaderClearEventLog, loaderGetDeviceInfo,
  loaderGetOSMetrics, loaderGetBootromMetrics, loaderGetModuleInfo/
  Dependencies, loaderSetTime, loaderActivateWAFs/Deactivate, loaderSave/
  LoadModule(+JAD), loaderScreenDump, loaderNvStoreDump, loaderJavaDump,
  loaderLogStackTraces, loaderPutModuleGroup, loaderPurgeOTASLStream,
  loaderSetOTASLState, loaderSupportsHotSwap, loaderSetNoResetMode
  (CLI `-x` sets it true — the no-reset knob, finally located)

**Frame format (definitive, host side):**
`[cmd u8][unk u8][psize u16 LE][payload psize bytes]` sent via channel
object vtable+0x34 (send) / +0x2c (recv) / +0x18 (lock) — DAT_0042867c =
channel singleton.

**Next:** (1) live `0x89` + BE-u32 params (candidate u32s: 0,1,2 from CLI
-D digit? actually strtol-free-form) — THE download-mode entry candidate;
(2) device-side 0x89 handler in native2 (dispatcher anchored via metrics
reads at BootROM-shared 0x400001xx — candidates FUN_403f0ca4 (display cfg,
no), FUN_402df934 TBD); (3) 0x95 param'd.

## Part 24 — Live parameterized 0x89/0x95 + the handshake decoded

**The bb_jl channel open IS the javaloader open, now fully named:** select
mode → open socket → HELLO → `0x70`+1 byte `\x00` = **loaderDebugMode(false)**
(the "SET_UNKNOWN1" step). Our live channel has been speaking RIM's exact
sequence all along.

**Live 0x89 loaderRecoverFlash matrix (booted 7.0.0.585, socket 5):**
- psize 0 (bare): ack `05000800 0004 0000` (unsupported) — from gap sweep
- BE-u32 0x00000000: NO reply (ignored)
- BE-u32 0x00000001: ack `05000800 6400 0000` — status **0x64**, no action
- BE-u32 0x00000002: ack 0x64, no action
- BE-u32 0x00000003: NO reply (ignored)
- BE-u32 0xFFFFFFFF: ack 0x64, no action
- PID stayed 0x8004 through all — **the command is real, param'd, and
  declines to act on a healthy OS** (status 0x64 ≈ "nothing to recover").
  Hypothesis: 0x89 is the engineering recovery entry used when the OS is
  already flash-broken; the u32 may be a recovery stage/reason and the
  device gates on internal state.

**Live 0x95 loaderForcePendingUpdates (psize 2):** `00 00` payload → first
send ack `05000800 0004 0000` (unsupported — framing mismatch), second send
returned `00000800 0b05 0100` — an 0x0b-tagged packet (SB-layer async/event
or state message; 0x0b not previously seen on this channel). Needs retest
with javaloader-exact framing (its psize=2 payload content still to be
decoded from the binary — the two payload bytes were visible as
`auStack_7fc[0..1]` setup but values unconfirmed).

**Static (this stretch):** JL service singleton at 0x4781435c via accessor
FUN_4027701c (ARM MOVimm+MOVT idiom — the "computed addressing" mystery
solved: constants split across ARM mov/movt, invisible to u32 pool scans);
9 accessor callers = channel plumbing methods only. JvmOSReset fan-out
(~17 subsystem re-inits) all take the binary reset type; the three reset
machines (FUN_402247a4, FUN_401a9aec, FUN_402266e0 bodies) are empty stubs
in the initial image = runtime-patched / live in record regions — the
watchdog/PMIC reset hardware path is outside the initial image. JL
dispatcher table not in thirdimg by pattern (stride-6 hit at 0x46422590
was Thumb code false positive).

**Next:** (1) decode javaloader's 0x95 payload bytes + resend exact;
(2) 0x89 u32 semantics — device-side handler still unfound, consider
record-region images (r49/r4a) as the JL dispatcher home; (3) the 0x0b
reply deserves a dedicated listen (async channel messages on socket 5?).

**CORRECTION (async-capture session):** `05 00 08 00 | 64 00 | XX 00`
replies are **status 0x64 = SUCCESS/OK** (it also appears on successful
HELLO), with a varying u16 field — NOT a "declined" code. Re-reading the
0x89 matrix: **0x89 with BE-u32 1/2/0xFFFFFFFF EXECUTED SUCCESSFULLY**
(internal action, no visible mode change on a healthy OS); values 0/3 are
invalid (no reply). The 0x95 psize-2 query also returns 0x64 = success.

**Async channel surface (socket-0 broadcasts + pushed data):**
- `[0000][0008][0b][05 01 00]` — SB cmd 0x0b notification
- `[0000][000c][13][05 01 00 06 00 00 00]` — SB cmd 0x13 notification
- `0500c602 + ~350 ascending u16 module IDs` — the module directory
  PUSHED asynchronously after a 0x6d (dir) request; the channel
  multiplexes replies and unsolicited data on the IN endpoint
- `05 00 08 00 64 00 c2 00`-style replies queue/desync — read_response
  timing assumptions need a drain/retry discipline per command

**0x89(1) + broadcast reset — EXECUTED LIVE, NEGATIVE for flash entry:**
0x89(1) acked `05 00 08 00 64 00 02 00` (ACK + seq counter — the trailing
u16 is a SEQUENCE number, not status: observed 0, 2, 0x28, 0xc2 across a
session), then SB_RESET(0x03→0x00FF) was sent. Phone stayed 0x8004 during
a 75 s watch, then the channel threw USB I/O errors and pyusb lost the
device while ioreg still showed 0x8004 — **the reboot was DELAYED ~1–2 min
and the user observed a normal boot** ("normal boot again"). No 0x8008/
0x800A transit observed. Conclusion: 0x89 param 1 does not arm a
flash-state boot flag on a healthy OS; the delayed reset timing (vs the
usual ~30 s immediate SB_RESET) suggests 0x89 did change SOMETHING in the
reset path scheduling. Values 2 / 0xFFFFFFFF remain untested in the
reset-combo.

**Async packet identities resolved (from bb_jl constants):**
`SB_CLOSE_SOCKET = 0x0B` and `SB_SEQUENCE_HANDSHAKE = 0x13` — the socket-0
broadcasts were close/seq-handshake notifications, not new commands.

**Record-region dispatcher hunt (r49):** r49 analyzed (17,013 fns,
ARM-mode code — 19,227 push/pop markers; Thumb cmp scan found nothing
because the region is ARM). One ARM cmp-cluster at file 0xad3a48
(VA 0x49ad3a48): chain over r1 = 0x6e/0x70/0x66/0x65/0x67/0x61/0x69/0x64/
0x75/0x6f/0x78/0xe9/0xe4/0xf5/0xef/0xf8 — mixed ASCII + UTF-8-lead-byte
values = a codec/format parser, NOT the JL dispatcher. Branch targets
exceed the region (live in other records). r4a (16.1 MB, the big kernel
region) import running — the JL dispatcher is expected there.

**MODULE EXTRACTION OVER JL — WORKING (live proven):** the prior-session
tool `bb_jl_read.py` (path fixed to local) pulls modules: `0x80
SET_COD_FILENAME(name)` → id (data push, BE-u16), `0x7e SAVE_MODULE(id)`
→ size (BE-u32), `0x68` chunk loop → COD bytes (`0x6e` data packets,
`0x64` end). **net_rim_os: id 0x06e9, size 89,884 — 22,440 B saved before
stall** (`/tmp/net_rim_os.cod`; robust loop with 6 s timeouts + stall
retries was written but the boot's mode-lock hit first).
`net_rim_vm` name → error 0x69 (not a module name on this build).
**Reply format now clean:** JL replies = `[05 00][u16 len][payload]`;
acks = payload `64 00 <seq u16>` (0x64=ACK marker, trailing = SEQUENCE);
errors = payload `69 00 00 00` (0x69 = error, e.g. bad handle/name) or
`00 04 00 00` (0x0004 = unsupported/psize). Directory 0x6d → all 1020
handles in one 0x6e packet (BE-u16 array); a second async handle-table
push (~350 pairs) follows.

**Mode-lock rule (confirmed ×2):** ONE JavaLoader session per phone boot;
second select-mode → SB 0x09 rejected; broadcast SB_RESET from the locked
state still reboots the phone (~30–60 s) and frees the lock. Batch all
module pulls per boot.

**Static dispatcher verdict (final):** no JL command dispatcher
exists as native code clusters in native2/thirdimg/r49/r4a — every
cmp-cluster candidate decoded as data (pointer tables, sine-wave tables,
X.509 name formatter, codec parser). CONCLUSION: the JL command handlers
are served from the JVM tier — inside a .cod module in the 1020-module
filesystem. The 0x89 handler is Java-level. Next session: reboot → batch
module pull (candidates: the JL/USB service module — enumerate names via
0x7d with proper two-phase reads, or try net_rim_* loader/usb candidates)
→ decompile COD (Java bytecode + possibly native libs) → 0x89 handler
semantics → the flash-reboot trigger.

**BATCH MODULE PULL — DONE (live):** after a reset cycle (mode-lock freed
by reboot; boot-stall episode + battery pull — battery FULL, stall was
software not brown-out), one fresh session pulled:
- **net_rim_os: id 0x06e9, 87,844/89,884 B** (98%)
- **net_rim_cldc: id 0x2c44, 72,492/72,492 B (COMPLETE)**
saved to `bb9900-day/cods/`. Read protocol proven: `0x80 name→id`,
`0x7e id→size`, `0x68` loop (`0x6e` data, `0x64` end); errors: `0x69` =
no such module (net_rim_bb_loader_api, net_rim_usb are not module names),
`0x0004` on net_rim_ssync (name TOO LONG? — different error class than
0x69, worth noting).

**COD analysis status:** CODs are v6 (`dec0ffff` magic), NOT plain
strings (high-entropy sections; no zlib streams; u16-prefix name scan
empty). coddec (george-hopkins mirror, compiled OK with jdk javac — 254
sources, no gradle needed) parses the header ("VERSION = 6", class refs
@0x4b50) then dies on OS7 field-def layout ("yay" exceptions) — output
unusable. cod2jar (waltermin/bb-tools, Rust) is the right tool for OS7
but REQUIRES `.debug` files (ship in simulator installs).

**Simulator lead REVIVED:** archive.lunar-project.org
`/BlackBerry OS/Simulators/Generic Simulators/OS7 Simulators.zip` EXISTS
(the prior session's dead download) — downloading now; also `Mac Debug/`
folder has Debug zips (6.0-era so far: 9800/9780/9670). If OS7 sims
include a 99xx Debug folder → .debug files → cod2jar full decompile of
our live-pulled CODs → the JL server classes (0x89 handler is Java).

**JL SERVER FOUND — it is the JVM native peer (`Jvm.dll`), not Java.**
The 9900 simulator (7.1.0.318, 719 MB OS7 Simulators.zip downloaded OK)
ships 1,785 CODs + **4,910 `.debug` files** + the simulator DLLs. String
hunt: no "javaloader" in any Java module/debug file — but **Jvm.dll
contains the full JL command trace family**: `%sRECOVER_FLASH length=%u`,
`%sFORCE_PENDING_UPDATES`, `%sDEBUG_MODE on=%d`, `%sPUT_MODULE
reset=%d length=%u moduleFlags=0x%08x`, `%sGET_GROUP_HANDLE(S)`,
`%sLOG_STACK_TRACES`, `%sJAVADIAG_DUMP`, `%sNVSTORE_DUMP`,
`%sSCREEN_DUMP displayId=%d`, `%sDELETE_GROUP/PUT_GROUP/GET_GROUP`,
`%sBORK '%s'` (BORK = engineering snapshot; "not allowed on secure
device; use javaloader or escreens"), BootRomM/BootRomV metrics fields.
The u32 of 0x89 is labeled **length** — and nearby strings ("Corrupt
filesystem. About to attempt recovery", "Failed to recover dictionary",
"Recovery successful (number = error code") suggest RECOVER_FLASH
repairs the module/dictionary STORE — a flash-FS repair command
(healthy-OS no-op explained), not directly a download-mode entry.
**BUT the dispatcher around it holds every handler — importing Jvm.dll
(x86, fast to read) to decompile the full command switch and hunt the
reboot-to-flash path among all handlers.**

cod2jar pipeline proven meanwhile: simulator net_rim_os.cod → JAR (888
classes, 96.7% of 8,150 methods) → VineFlower → 887 readable .java
files (USBTransport etc.). This is the module-analysis toolchain for
any future Java-side work.

**THE COMPLETE JL DISPATCHER — DECOMPILED (Jvm.dll FUN_1011fef0, the
protocol state machine).** Definitive command table (case byte = wire
command; reply codes in parens): 0x66 baud; 0x69/0x7b DELETE_MODULE
force/handle; 0x6a delete-all ("reset! delete all modules" — sets
reset-needed); 0x6b delete persistent store; **0x6d GET_MODULE_HANDLES**;
0x6e/0x7d GET_(SIBLING_)MODULE_INFO handle; 0x6f GET_MODULE_DEPENDENCIES;
**0x70 DEBUG_MODE on=bool**; 0x71 GET_DEVICE_INFO; **0x72
CLOSE_AND_RESET** (cleanest host-driven reboot); 0x73/0x74 eventlog
size/entry; 0x78 GET_OS_METRICS; **0x79 GET_BOOTROM_METRICS**; 0x7c
SET_TIME; **0x7e GET_MODULE handle** (the "SAVE_MODULE" read); 0x7f
GET_MODULE_SIBLING_HANDLES; **0x80 GET_MODULE_HANDLE name** (the
"SET_COD_FILENAME"); 0x81 SET_RADIO_STATE; **0x82 GET_GROUP_HANDLES**;
0x83 GET_GROUP_HANDLE name; 0x84-0x86 GET/PUT/DELETE_GROUP; 0x87
SCREEN_DUMP displayId; 0x88 CLEAR_EVENT_LOG; **0x89 RECOVER_FLASH**;
0x8a PUT_OTASL_STREAM; 0x8b PURGE_OTASL_STREAM; 0x8c SET_OTASL_STATE
(reset-flagging); **0x8d CLOSE** (reply 0x64 clean / 0x78
"reset required" after module ops); 0x8e LOG_STACK_TRACES; 0x8f/0x90
ACTIVATE/DEACTIVATE_WAFS; 0x91.. (factory reset etc. follow in switch);
0x68 = the data-chunk transfer inside ops (matches live).

**0x89 RECOVER_FLASH verdict (CASE CLOSED):** psize 4 required; the BE
u32 "length" is ONLY TRACE-PRINTED, never used; param_1==0 (no session
context) → error 0x76; action = FUN_1007f5b0() → stack-range check, then
FUN_1007f3c0() corruption check; if corruption found → FUN_1009a7a0 +
FUN_100920a0(1) repair path (return 0); healthy store → return 1 →
reply 0x64. Our live 0x64 acks = the check RAN and found NOTHING TO
REPAIR. It is a flash-store/dictionary repair command, NOT a
download-mode entry. (Also explains values: 0/3 "no reply" = our
framing, not semantics.)

**STRATEGIC CONCLUSION (session-defining):** the JL channel has NO
reboot-to-bootrom/flash command — the OS tier contains no such entry.
Download-mode entry must be reached from: (1) the OSBL persistent
flags (0x19/0x1a door — static OSBL analysis), (2) the BootROM USB
session while the device is IN bootrom (F007 family — chicken/egg:
needs entry first, or hardware timing), (3) battery-pull/boot-transit
timing with the correct opener (the counter-lengthened 1→8 s window;
prior 35-opener campaign covered JL/brm/SLIP forms — silent), or
(4) exploit route (COD parse-before-verify lead). JL protocol REVERSE
ENGINEERING IS COMPLETE as a surface: every command named, framed, and
the close/reset semantics decoded (0x78 = reboot-required code,
CLOSE_AND_RESET = the clean reboot).

## Part 25 — Door 1: the boot-failure counter mechanism mapped

**The persistent-table counter (static, initial image):**
- TLV getter entry = `init+0x4c5da` (prior notes' 0x4004c5c6 was a function
  interior). Subsystem is callback-invoked (table at `0x40002224+`, entry
  `0x4004c5c7` at slot `0x40002248`); NO BL callers exist anywhere — call-graph
  scans for it will always come up empty.
- Transformer `init+0x27f60` case-tree decodes the counter:
  - `get_TLV(0x1b)` present → span-based size path
  - else `get_TLV(0x19)` = **counter base**, `get_TLV(0x1a)` = **current count**
    (missing either → assert via `init+0x2c4a8` with encoded file/line ids
    `0x155c09xx`)
  - `threshold = **(u32*)0x46613748` (runtime pointer, third-image region;
    static content there is uninitialized — value set by earlier boot code)
  - `if (count >= threshold) { trace(0x155c093f); threshold--; }` — the
    counter CLAMPS at N (trace id 0x155c093f fires at clamp)
  - result `(count - base) * **(u32*)0x46613734` = byte-size of the counter
    log region (multiplier also a runtime pointer)
- Sister transformers `init+0x28262`/`init+0x2860c` repeat the 0x19/0x1a
  pattern; `init+0x548a0` area = table SERIALIZER (writes type byte 0x19,
  builds entries, "incorrect data check" CRC text) — not the decision.

**Still open in door 1:** (a) the DECISION function — the boot callback
that reads the clamped count and branches "download-or-continue"; next
entry = decompile the bridge function at `init+0xa9fc` (push {r4-r7,lr})
which walks the 8-entry callback list populated at runtime 0x46605200;
(b) the VALUE of N (threshold) — runtime-set, needs either the setter
code (static) or a live read of the threshold target.

**Live corroboration:** battery-pull ticks lengthen the boot transit
1 s → 8 s (observed repeatedly) — the counter is consulted at every boot
on this unit. If N is small (2–5), repeated battery-pulls during the
progress bar = the deterministic, no-exploit download-mode entry.

**Tool notes:** Thumb-BL scanner bug fixed (S-bit at bit 24 was dropped —
all backward branches misdecoded); Ghidra ArmDisassembleCommand needs
`(AddressSet, null, boolean)` + TaskMonitor.DUMMY; CreateFunctionCmd needs
a SourceType overload — r2 remains faster for targeted reads.

**Part 25 addendum — the bridge decision path located:** the bridge
(`init+0xa9fc`, descriptor walk → validation) ends with:
`bl 0x4005bf38(r0=0)` → **conditional dispatch thunk family** reading the
runtime interface table `**(0x46613758)+0xc → [+0x3c]/[+0x40]/[+0x48]`
— installed hooks; nonzero hook = jump to it, else return -1. The
download-mode decision is one of these hooks (invoked just before the
final handoffs `blx 0x400048f0` / `blx 0x40004940` — the 0x4000492c
trampoline region the notes already tied to the download path).
Descriptor source block at `0x40000150` = OS identity ("ec_agent",
"RIM BlackBerry Device", version 0x07001204, record ptrs 0x49acf000/230,
init+0x188ccc, init+0x2fa0). **Next static step:** find the installer
that populates the hook table from these descriptors (in the bridge's
descriptor-processing loop at init+0xcaa90-0xcab40), decompile the
[+0x3c] hook = the counter-vs-N decision, and extract N.

## Part 26 — Door 1: the boot-state handshake machine (ARM, init+0x95xx)

The 8 boot callbacks are RECORD-INITIALIZED: record @0x466051f0 (156 B)
fills 0x46605200-0x4660521c = {init+0x40bc, +0x4f70, +0x4b8c, +0x4c28,
+0x4fe0, +0x40d8, +0x4e28, +0xd980} plus a SECOND interface table
0x4660523c-0x46605288 (20 entries, init+0x6988.. veneer farm →
implementations at init+0x6dxx-0x74xx). Nearby records also initialize
0x466051b0 (12 ptrs) and the identity/metric blocks ("RIM BlackBerry
Device", "07 0000 SHA1/SHA256" selectors, RAM-test magics 0x0123456789abcdef...).

**The inter-stage state machine (init+0x95d0-0x96c0, ARM):**
- `init+0x95d0` get-or-init: state byte @ `0x4660532c`; if !=1, sets
  action-ptr default `0xfffe7fe2` and state=1.
- `init+0x95f8` SET(0/1/2/3): writes a MAGIC PAIR through the action
  pointer @ `0x4660532c+4`:
  state 0 → 0 ; **state 1 → 0x12345678 / 0x9abcdef0** ; state 2 →
  0x01928374 / 0x7faebdc7 ; state 3 → 0xfcde8462 / 0x0f1e2d3c
- `init+0x9688` VERIFY: reads the pair back, compares → classification.
- cb[5] (init+0x40d0 veneer): `bl init+0x95d0; bl init+0x9688; strb
  result → 0x46605194` — **boot-state detect + store**.
- cb[0] (init+0x40bc): maps an input byte (1→state 2, else→state 3) —
  the classifier feeding the setter.

**Interpretation:** stage-to-stage handshake mailbox — each boot stage
leaves a magic marker; the next stage verifies and stores a state code
at `0x46605194`. The download-or-continue consumer reads THAT state;
its code is among the second-table implementations (init+0x6dxx-0x74xx
via the veneer farm) or the bridge's conditional thunks. Magic pairs
also appear in record @0x466055f0 (RAM-test table) — same constant
family, different use.

**Next:** decompile init+0x6dxx implementations (the 20-slot interface);
find the reader of state @0x46605194 that branches to the USB download
PID (0x8008 family) — that is the download-mode decision; N and the
counter tie in via the transformer (part 25) feeding this state machine.

## Part 27 — Door 1: service slots, boot-mode names, osbl module block

**Service-slot architecture (init+0x7exx-0x84xx ARM):** each service =
an 8-byte slot in a table starting `0x466052fc` (slots at +8n), with a
4-helper quad per slot spaced 0xD4 (check @[+4]!=0, call-via-BLX @[+4],
set state byte). Mapped slots: 0x466052fc, 0x46605304, 0x4660530c;
installers arrive from records (0x4660529d: {0x40007777,0x400077a0};
0x466052e8: {0x400073b4,0x400072a4,0x40007318}) — service methods are
trace-wrapped (trace iface @0x466051dc, line numbers 0x3xx/0x4xx).
Boot orchestration: cb[4]-region fn @init+0x4ff4 walks check/call pairs
per service; cb[6] @init+0x4e3c = second orchestrator (ctx 0x4661dbf8,
calls init+0x9878/0x9fc8/0x99c0/0xfd58/0xf60c/0x10a5c then init+0x141c4);
cb[2] = HW bringup (FUN_40013ab4, 40+ subsystem inits, board-rev branch
at FUN_40021ee0, GPIO 0x2b bit2 toggle on success).

**Boot-mode name block (init+0x18374x):** `osbl_dload` / `osbl_hash` /
`osbl_auth` / `crc.c` + assertions, then `boot_elf_loader` /
`boot_elf_loader_factory` (0x401837b0/0x401837c0). The state machine's
action pointer (record @0x46605334) = **0x401837f4** — the magic state
codes are written INTO this block's tail. These are the OSBL's
download/hash/auth/elf-loader component names (shared source with the
loader binary from session-1 analysis).

**Xref wall:** no literal-pool, BL, or MOVT references to these strings
in the initial image (the 0x400f8364 "xrefs" are coincidental u32s in a
compressed-data region). Consumers use computed addressing or live in
other components. NOT dead ends — the strings + record-initialized
tables prove the mechanisms; the consumer code needs the
record/third-image components fully cross-indexed (the remaining static
task).

**Consolidated door-1 model:** counter (TLV 0x19/0x1a, threshold N via
runtime ptr) → state machine (0x4660532c byte + magic pair at
0x46605330→0x401837f4) → service slots + boot-mode names → download-or-
continue consumer (unlocated; among init+0x6dxx-0x74xx implementations
or third-image components).

**Part 27 addendum:** cb[6] allocates a 0x3c-byte struct typed 0x89
(allocator init+0x9c34) and fills it from property requests via the
CONFIG service vtable @ `*0x4660538c` (request IDs 0x9, 0xb via
init+0xfe78/0xff64 — tagged/tagless vtable dispatch at [+0x24]/[+0x2c]).
The config-bundle consumer chain continues at init+0x10a5c (cb[6]'s
last init call).

**Correction (user, live):** the raw broadcast SB_RESET from a bare
interface claim does NOTHING when the phone sits in full-screen desktop
(PC↔BlackBerry) mode — not delayed, simply ignored (cycler cycle 0:
sent=True, no restart, phone stayed up into desktop mode; subsequent
cycles failed on stale claims). All previously verified resets ran from
an established JL session (mode-select + socket + HELLO). Rule: **to
restart the phone remotely, open a real JL session first; raw EP
writes in desktop mode are dropped.** Also revised: the "delayed
reset" reading of earlier episodes is wrong at least for this case —
when a reset appears not to land, it did not land.

**Desktop-mode hang — cause + fix (live confirmed):** an unclean JL
session teardown (batch-pull crash left the socket open mid-transfer)
parked the phone's UI in the full-screen PC↔BlackBerry desktop state
across reboots; the user cannot exit it manually. **Fix (verified):
re-open a JL session and send the clean close — JL_GOODBYE (0x8d, ack
0500080064000000) → SB_CLOSE_SOCKET on the socket (reply
000008000c050002) → broadcast SB_CLOSE_SOCKET (reply
00000a000dff00030100).** Phone returns to home screen immediately.
RULE: every JL session ends with this three-packet close, no exceptions.

**Boot-cycler verdict — approach retired (user-confirmed harm):** the
host-side interrupt cycler (vdmkenny_boot_cycler.py) caused the
full-progress-bar hang: its fresh-enumeration step (pyusb d.reset())
fires USB PORT RESETS at the phone during late boot, and a port reset
while the JVM brings up its USB service wedges the boot (two hang
episodes coincide exactly with cycler activity). Session resets mostly
dropped anyway (7+ silent drops vs the few early landings); the one
"tick" it recorded was actually the user's battery pull (off-bus
verification cannot distinguish cause). RULES: (1) never d.reset() or
session-probe a mid-boot enumeration — act only on a settled device;
(2) the reliable counter tick = battery pull at progress bar (user
hands) or organic stall/watchdog; (3) host role = passive PID watch +
latency measurement + flash-state capture only. Boot-to-enumeration
latency so far: 27s -> 62s (counter footprint, lengthening confirmed
across two organic cycles).

**Counter route CLOSED (empirical, definitive):** pull campaign results —
boot-to-enumeration latency 33s -> 62s after first tick, then FLAT 60-63s
plateau across 10+ consecutive early pulls AND very-late pulls (never
past the plateau; never any flash PID). Cold boots show NO 0x0001 transit
at all (0.15s poller; straight to 0x8004) — the transit was a
reset-commanded phenomenon only. Combined: (a) the counter clamps
(count cannot reach the force level via failed boots — matches the
transformer clamp of part 25), and (b) the lengthened boot time is OS
caution, not a download listener — no USB-visible window exists to
handshake into (and 0x8008/A/B never appear). The "N failures force
download mode" note from the OSBL map must be conditional (manufacturing
build? different counter?) — extraction of the real semantics stays a
static task (parts 25-27 map). Opener battery retired un-fired
(vdmkenny_window_openers.py kept for reset-transit contexts).
LIVE ENTRY ROUTES NOW: none without exploit or new information.
Exploit line (COD parse-before-verify) = the remaining live door,
toolchain ready (cod2jar + vineflower + simulator corpus).

## Part 28 — Exploit line: PUT_MODULE path mapped (Jvm.dll, static)

**Install flow (all decompiled, Jvm.dll):** PUT_MODULE = cmd 0x94
(psize 4 = declared total; flags bit 0x10→2; reset byte) →
`FUN_1011e360` receive loop (0x68 chunks, offset accumulation bounded
by declared total; 0x7a abort) → first chunk parses header via
`FUN_1004d430`→thunk→`FUN_1006e750` (fastcall): validation = ONLY
{len>0x2f, magic 0xDEC0FFFF @ +0, dword @+0xC > 0x2fffffff, u16 @+0x26
4-aligned, u16 @+0x28 4-aligned} → `module_create FUN_1004d250`:
A = alloc(u16@+0x26 + 0x2c), B = alloc((total − hdrsize) + 8), fixed
C = alloc(0x58); chunk_append `FUN_1004e1a0` routes by offset into
A/B with per-branch bounds (negative B size → alloc rejects >0xffff →
clean fail). **Shallow header overflow = NOT present (design covers
the split).** The bug surface is the FINALIZE: `FUN_10054a40` — deep
module parse (class defs/offsets/tables) on the assembled A+B buffer,
signature check AFTER it (session-25's parse-before-verify). Result
codes {0/1 ok, 2/3/5/9/0xb/0xc rejects}. NEXT: decompile 10054a40 +
its parse children — that's the vulnerability class location.

**Part 28 addendum — finalize audit (Jvm.dll):** finalize = parse
walker FUN_100756e0 (SEH-wrapped, engine = FUN_100d0ee0) → field
extractors (FUN_1004e2e0→20B stack, FUN_1004e3f0→32B stack, stream-
helper-bounded TBD) → name via FUN_1004e590(dst128, maxlen 0x80):
`if ((int)local_4 < param_4) memcpy(dst, src, local_4); dst[local_4]=0`
— **SIGNED length compare on a parsed u32**: hostile name-length
0xFFFFFFxx passes as negative → ~4GB copy → crash (matches live App
Error 104 on junk modules). Signature chain runs AFTER (0x33/RBA/CTPC
+ 3rd-party policy; trace "no sig from 0x33 or RBA or CTPC...").
NEXT: craft structurally-valid module with hostile name-table length
— COD format reference = bb-tools/cod2jar Rust source (complete
parser). Then live PUT_MODULE crash test → controlled overflow.

**COD header layout CONFIRMED (bb-cod crate, from RIM Codfile.java):**
+0x00 i32 magic 0xFFFFC0DE · +0x0C i32 timestamp (= the parser's
>0x2fffffff check) · +0x1C data_section_ptr · +0x20 module_info_ptr ·
+0x24 u16 version (>=74) · **+0x26 u16 code_size · +0x28 u16 data_size**
(= the two 4-alignment checks) · +0x2A u16 flags (&0x37) · header len
0x2C; then code segment [0x2C, 0x2C+code_size), data segment follows.
Names = NUL-terminated token identifiers in the data-section pool
(bb-cod names.rs: 0xFF-escape literals + char tokens; NO length
fields). **Consequence: get_name_128's memcpy length is DERIVED from
the decoded identifier (bounded by pool decode), not a raw hostile u32
— the signed-compare candidate is WEAKENED.** Remaining audit targets:
the deep parse engine FUN_100d0ee0 (walker core) + the stream-extractor
copies (FUN_1005cc20/FUN_1005d850) + the device-side name accessor
FUN_1006e8b0. Crafting base: any valid small .cod (simulator corpus)
+ targeted field mutation, delivered via the proven PUT_MODULE path.

**Exploit-line audit state (handoff):** parse machinery located but core
not yet reached — walker (FUN_100756e0) → constructor FUN_100d0ee0
(parser-object init: segment ptrs via callbacks at obj+0xd/0xe, ranges
at +0x11..0x15) → step2 FUN_100deda0 → FUN_1007feb0 = setjmp-style
context save (SEH plumbing). The real parse = the parser object's
methods (vtable dispatch on the constructed object) — systematic pass
needed: decompile the constructor's callback targets (param_8 chain,
the obj+0xd pointer) and the stream-extractor copies
(FUN_1005cc20/FUN_1005d850) — those hold the bounds decisions on
attacker data. Assets ready: bb-cod Rust source = full format
reference; simulator corpus = valid CODs for mutation base; PUT_MODULE
delivery proven; App Error 104 = recoverable crash oracle. The
signature chain (0x33/RBA/CTPC) runs strictly after the deep parse —
the bug window is real; finding the unbounded copy is the remaining
static task.

## Part 29 — Live PUT_MODULE probes: pipeline proven, stage codes live

**Install pipeline WORKS (fresh session):** open = `0x67 unknown=1 psize4
BE-u32 length` (ACKs) → 0x68 chunks → finalize reply. Read-phase + put
in one session POISONS the channel (all opens 0x0004) — separate
sessions per phase. Alt open `0x94` also ACKs.

**Synthetic-module results (miniput, fresh boot):** P1-P4/P6 → reply
`0x68` = "invalid code file header" (the 5 decoded checks are
necessary but NOT sufficient — real 7.0 parser validates more);
P5 code_size=0xFFF0 → `0x6a` = "create failed" (header PASSED, alloc
cap FUN_10079a10 rejects >0xFFFF — statically predicted, now
confirmed live); P7 52-byte minimal → CHUNK TIMEOUT (parser hang or
slow path on near-empty module — interesting, needs fresh-boot retest).

**Wedge rules (device JL service):** (1) mid-put timeout wedges the put
state machine — subsequent opens noreply; (2) the 0x7a abort clears to
a degraded mode replying `0x71` (unknown) to new opens; (3) read-state
wedges per-module (net_rim_os 0x7e dead after an aborted read, other
modules fine); (4) wedges persist across sessions — ONLY a fresh boot
clears them. (5) App Error 104 can appear AT BOOT in the
counter-elevated state (user-observed) — such boots are not clean
either; the counter-reset model needs refinement.

**Next:** fresh boot → REAL-module PUT first (expect signature-stage
finalize codes = full-pipeline validation) → then the mutation ladder
on the valid base (that reaches the deep parser). Never let a put time
out mid-flight.

**Real-module PUT: THE 4-CHUNK WALL.** Genuine cldc upload (0x7F8-byte
chunks): chunks 1-4 ACKed normally (8160 bytes), chunk 5 -> timeout.
Subsequent opens wedged (known rules). Exactly 4 x 0x7F8 = 8160B —
round; suspects: (a) device-side receive window ~8KB requiring
flow-control we are not doing (an interleaved read or explicit
window-reopen), (b) chunk-size sensitivity (retry with 0x400/0x100
chunks to see if the wall is byte-based or count-based: if 16 x 0x400
also stalls at 8160B -> window; if it carries further -> count), (c)
slow ACK after fill (extend post-chunk-4 wait before declaring
timeout). NOT a content reject: genuine bytes, and the stall is at a
buffer boundary, not a parse point. Next fresh boot: wall
characterization first (chunk-size sweep), then the real-module full
put with corrected pacing -> signature-stage verdict -> mutation
ladder.

**Wall sweep + real header decode:** 0x400 chunks stalled at 6,144B
(6th chunk) vs 8,160B (5th) with 0x7F8 — NOT byte- or count-constant;
not any header field. Remaining suspects: processing-latency (device
outrun) or USB-level unacked-write pressure. NEXT DISCRIMINATOR: 0.5-1s
inter-chunk gaps + 30s patience at stall before declaring timeout; if
slow pacing completes 72KB -> latency wall (fix = pacing); if it still
stalls ~1s in -> deeper protocol element missing (compare against
Loader.exe's install loop in the blackberry-host project).
**REAL cldc header fields:** code_size=0xCC80, data_size=0x4B40,
version=78, **data_ptr=modinfo_ptr=0xFFFFFFFF (sentinels — layout
computed by parser, not stored!)** — mutation design must use -1
convention / valid small offsets, not finite-wild values. flags=69.
Session-25's successful install was 1,128B = 1 chunk (never crossed
any wall); their MODIFIED module got finalize 0x6F (signature reject)
= the verdict we still chase for a full-size module.

## Part 30 — CMM verdict court fully decoded + the three signer keys

**FUN_10054a40 (CMM install verdict):** after full upload, switch on
FUN_10054a40(...) → case 1 = INSTALL OK + "reset! codfile
overwritten"; 2/3 = 0x6f (sig reject); 5 = 0x6d; 9 = 0x73; 0xb = 0x70;
0xc = 0x72; default 0x68. Reject string: "no sig from 0x33 or RBA or
CTPC and 3rd party app install not allowed".

**Accept chain (FUN_100574a0):** module type must be 8; policy read
FUN_1005a500(h, 0x18, 0x74, &f) requires (f & 8); then three
verifiers FUN_10052ad0(ctx, mod, KEYID, pubkey, 0x80):
- KEYID 0x33  → pubkey @Jvm.dll 0x104b6c90 (sha256 80a66afd..)
- KEYID "RBA" (0x414252) → 0x104b6eb0 (7e7bd0d4..)
- KEYID "CTPC" (0x43505443) → 0x104b6da0 (ae6f68ae..)
FUN_10057450 = 3rd-party fallback: same policy 0x18/0x74; if unset,
FUN_10058720(h,1,&f) → bit 1 = allow-3rd-party-install (IT policy!).

**0x0004 mystery SOLVED (put_module line 37):** reply (0,4) = "chunk
size + accumulated > declared total" — overflow guard, not an install
gate. Mid-put SILENCE = channel recv returned 0 = framing-level
desync: my two-USB-transfer chunks (jlcmd 8B + jldata) work ~4-5
frames then the device channel drops. Loader.exe sends header+payload
as ONE channel frame. Fix = single SB frame per chunk
(jlcmd(0x68,psize=len)+payload in one USB write) — sweep3 armed.
**Boot state:** elevated boots now throw App Error 104 at startup
(JVM halted at dialog; USB alive, SB silent) — needs Continue click or
pull; auto-retry loop armed to fire sweeps when JVM returns.

**Correction (user, live):** the JVMDebug malformed-SB crash does NOT
restart the phone — it disables the USB interface for the rest of the
boot (PID off, no re-enumeration; phone keeps running). USB-reset
(libusb reset_device) revives the SB layer on a wedged-but-alive stack
but does NOT clear the JVM-side mode table. Mode arbiter is PER-MODE:
JVMDebug select is granted while JavaLoader holds its lock. Select on
a locked mode returns 09ff + the holder's name ("JavaLoader"). The
clean remote restart from a live JL session is 0x72 CLOSE_AND_RESET
(still untested live); battery pull remains the only proven full
restart from a dead-USB state.

## Part 31 — THE WALL FALLS: full-pipeline harness proven

**WALL SOLVED — IN-pipe backpressure.** Device interleaves ~2 async
packets (0x13/0x0b) per chunk; read-after-write host pattern lets EP_IN
fill; device channel thread blocks on send; put stalls after 4-5
chunks (count varies with async timing — matches all observations).
FIX: dedicated background reader thread draining EP_IN continuously.
With it: full 72,492B upload, ALL chunks acked, repeatable.
Single-frame chunks (header+payload one SB frame): NOT understood by
7.0.0.585 (0 acks) — two-frame jlcmd+jldata is correct.

**VERDICT TIMING DECODED:** final chunk gets NO ack — the verdict
reply takes its place. Genuine module => verdict 0x64 (accept,
IDENTICAL to chunk ack — the "silent finalize" mystery: the accept WAS
the last ack). Mutated => distinct code at same position.

**SIGNATURE PATH LIVE:** interior code flip (0x602c) => 0x6f; data
flip (0xcdac) => 0x6f. Both sections signature-covered. Header wild
dataptr => 0x68 at header check (sentinels enforced).

**INDUSTRIAL METHOD ONLINE:** mutate -> upload -> verdict code.
0x64-on-mutation = bypass; hang/reset = corruption primitive.
Next ladder: header-adjacent size/flag fields, alloc-boundary sizes,
parse-relevant structures (the static parser-underflow sites from
session 1), one put per boot (wedge rules).

**Ladder 1 (fuzzer v3):** T0 accept (reproducible). codesize-0/-4 =>
0x6a at chunk 1 (alloc guard, early). codesize-0x1FB0 (valid+aligned)
=> 0x68 at chunk 36: FULL upload then LATE header-consistency reject —
two-pass validation confirmed (door alloc check + finalize consistency
check). modinfo->header 0x2C => 0x68 at chunk 36 (modinfo validated at
finalize). modinfo->code (put #4) => open noreply = multi-put-per-boot
limit ~2-3 complete puts before open degradation; harness auto-stops.
Next: remaining header cases + SELF-CONSISTENT layout shifts
(code smaller/data bigger, total constant) = heap-grooming probes;
one put per boot for anything past #2.

## Part 32 — BootROM door opened; 507 caused; F-frame transport hunt

**CAUSE OF 507 (honest):** the codesize-1fb0 ladder mutation allocated
A=code_size+0x2C (8,108B) but the full 72,492B still appended into it —
the overflow class fired destructively; module store damaged; genuine
reinstall accepted but store already corrupted. Recovery requires
flash-tier reload (below). Phone stable at 507; nothing further lost.

**BOOTROM CONTROL TIER SOLVED (0x0001, battery-out+USB):**
SetMode(1) -> 0x08+channel table; GetPasswordInfo -> size-8 = no
password (0x10 accept); ReadyForDataTransfer 0x13 must be READ;
startSend 16B (Sachesi) -> info burst (must DRAIN fully — IN
backpressure rule holds at EVERY tier); cmd 0x0B LoadTransferredData
-> 0x0C SUCCESS (twice). With no data transferred, 0x0B = plain boot
(-> no-battery screen 0x0004; battery-in -> 507).
**F-frame transport (F007 lead + F009/F004/F00A/F005): NOT served at
any reachable tier:** raw accepted-ignored at 0x0001; SLIP-led bytes
WEDGE the endpoint permanently (per enumeration); 0x0004 loader state
accepts-ignores; JL channel classifies F007 ChannelPacket as 0x71
unknown. Sachesi/bb-usbdl both END before the data phase (their
loader paths never implemented) — no open-source ground truth for the
wire form.
**Loader.exe RTTI map found:** RIM_CFP::Bootrom::vftable @0x93bbdc,
RIM_CFP::CFP, RAMBootImage (FUN_005e3030 ctor), Notifier, MemoryMap,
MemoryConfigTable, HWVAdapter<OS/RamImageMetrics>... The upload's send
= object(this+4)->vtable+0x14; slot dump misaligned — needs proper
vtable read. BBCFPCOM.dll (factory lib, day-1 partial decode: F007
14B + SLIP) imported into Ghidra project 'bbcfpcom' — its Bootrom
class send is the remaining decode target.
**PIDs seen tonight: 0x100E (transient post-drain), 0x0004 (post-0x0B
stable loader-ish state, dead-battery screen with no battery),
0x8004.** One-shot-per-enumeration rule holds at bootrom tier.

## Part 33 — BBCFPCOM full decode: RTAS = session-1 wire format (synthesis)

**USER CORRECTION (binding): session-1 static was underused.** Tonight
re-derived SLIP/frame layouts/endpoint behavior that session 1 and
cfp_host already contained. Corpus-first from here on.

**THREE frame formats, mapped:**
1. RTAS/BootImage USB tier — FUN_10039090 (BBCFPCOM host) builds
   [u16 total=len+8][u8 cmd][u8 b][payload][u32 crc] = EXACTLY session-1
   device-side decode @40018fcc = cfp_host.Frame (correct all along).
   Handshake FUN_10030eb0: +0x28 rate config (0,0,0xe / slow variant),
   then rtas_send/recv loop; reply TAG = frame byte 2:
   0x1f timeout-retry, 0x0f host CRC, 0x2E device security failure,
   0x2D no-RTAS-driver, 0xB5 bugdisp log, 0xD0 CONNECTED,
   0xC8 flash-id data (cmd 0xB1 GET_FLASH_ID post-connect),
   0x15+04 = not-supported. rtas_recv: total self-check, CRC over
   total-2, strip 8.
2. Serial-COM sendrecv tier ([crc][total][seq u16][cmd u16][fields]):
   F001 metrics / F002 / F006 password / F008 nuke / F004 upload —
   COM-port world (SerialDriver = real CreateFile/PurgeComm port);
   NOT served on USB (ep-matrix: all forms dead both endpoints).
3. Loader.exe 2015 private upload layout — separate again.
**The USB RAM-image recovery path = tier 1**: cfp_host.Frame +
RTAS handshake + (F009/F004/F00A/F005 equivalents, RTAS-framed —
command numbers per FUN_1002d4e0's 0xf004 loop semantics but in
format-1 frames; exact RTAS upload command set pending decode of
the RAMBootImage upload on the RTAS path — FUN_10030eb0's caller).
**Static-only phase (user directive): phone unplugged, USB
privileges revoked until everything decodable is decoded and
reimplemented.**

## Part 34 — Static phase complete: full stack synthesis + exploit audit

**PROTOCOL STACK (all tiers corpus-decoded, reimplemented in
tools/vdmkenny_rtas_host.py, self-tested):**
- T1 control @0x0001: SetMode/pwd/ready/startSend/0x0B (LIVE-PROVEN)
- T2 upload: F-frames [crc][total=0x14+data][seq u16][cmd u16][fields]
  (FUN_1002d4e0 verbatim); rate-set pre-step (+0x28(5,0,0xe)); chunk
  0x100; retry status -0x7ffffff9
- T3 RTAS post-image: [u16 total][u8 cmd][u8 seq][payload][u32 crc]
  (= session-1 40018fcc device decode); tags 0xD0/0xC8/0xB1...;
  post-connect metrics interrogation with version gates 0x20000/
  0x30005/0x30002 (FUN_100198c0) — the secure-flavor read chain
- T4 OSBL flash: FD/C0/E5/F1/F2/F6 (session 1, cfp_host)
**ORCHESTRATION (FUN_1001a8d0):** rate-set -> image upload ->
RTAS handshake (confirms image RUNNING) -> metrics interrogation.
Image runs FROM the upload (no separate execute cmd on this path —
F005-execute belongs to the Loader.exe variant).
**Wire-form open question (single live test):** F-frames raw vs SLIP
vs SB-wrapped at 0x0001 — with rate-set pre-step never yet sent.
**EXPLOIT AUDIT (corpus-synthesized):**
1. FD path = CRC-ONLY (session 1, static-proven): flash mode accepts
   unsigned images. Reachable via the recovery path itself.
2. OSBL policy getter +0x1c: one-instruction zero-patch = permanent
   unsigned acceptance; writable via FD once in flash mode.
3. Secure flavor = metrics word read post-connect; host-side checks
   skippable by own tooling (no device-side enforcement on FD path).
4. JL COD parser: two-pass validation mapped; overflow class PROVEN
   LIVE (size-mutation corrupted the module store = the 507);
   heap-grooming ladder queued (fuzzer v3 harness works).
5. Bootrom control tier: fully speakable, no auth (no password set).
6. Session-1 parser-underflow sites (0x2c80-0x2d60 window, byte-
   identical 9900/9930): unaudited against the new tier knowledge —
   next static target.

## Part 35 — Static phase closed: wire form resolved + security model

**WIRE FORM RESOLVED (static synthesis):** 0x0B = "load the data
transferred BEFORE me" — the flow is startSend config -> RAW IMAGE
BYTES streamed on EP 0x02 -> 0x0B commit -> 0x0C -> image runs.
Empty-load 0x0C success already live-proven (device booted its
fallback). F-frames/SLIP belong to the COM/serial tiers only.
Live sequence documented in vdmkenny_rtas_host.py.
**Security model (BBCFPCOM wave 4-5):**
- image_validate (FUN_10023ac0) = ADDRESS-RANGE CHECK ONLY: load addr
  must fall in one of two device-permitted ranges (4 getters). No
  signature at this layer (BootROM-side verify = session-1 L3
  question, unchanged).
- device class (metrics > 0x3000b -> this+0xd8): 2 = EDW image flavor,
  3 = BRL (orchestrator string branches "EDW ramimage"/"BRL ramimage").
- image_getter: metrics > 0x3000e -> descriptor table @this+0xe8,
  entries [id u16][ptr u32][flag u8].
- SecurityStuff class = thin stubs (crypto lives in BbDevMgr
  HCRYPTKEY path, part 20).
- metrics gates: 0x20000/0x30005/0x30002/0x3000b/0x3000e — the
  versioned feature ladder; the 1382400-bps rate class with cabling
  warnings on the prepare path.
**Remaining static targets (documented, not blocking):** session-1
loader-parser underflow window 0x2c80-0x2d60 audit; T3 info-command
exact bytes (family mapped, encodings trivial from here).

## Part 36 — Underflow audit complete + static phase truly closed

**THE UNDERFLOW (verified in decompile, window fn 0x40002af8):**
stored-component parser (persistent table type 0x24, runs during F4/F5
flash commands): trailer length checks upper bound 0x690 + truncation
to 0x230 but NEVER rejects 0..3; line 0x40002d50 unconditionally does
len-4 before the CRC32 update at 0x40002d58 => lengths 0..3 wrap to
0xFFFFFFFC..0xFFFFFFFF = unbounded memory over-read from the stack
trailer outward through loader RAM. Entry route: unauthenticated
persistent write (E8/F-commands, session 1) of a type-0x24 entry with
len<=3, then any F4/F5. Live impact unproven (needs loader session);
defensive fix = reject len<4. THE concrete exploit candidate of the
session-1 flag — now audited to the byte.
**All prior open static items closed:** T3 commands (D9 GET_MEMCFG-
TABLE/tag C9, B1 GET_FLASH_ID/tag C8, F001 metrics via F-frames with
success pattern cmd-echo+0xF000/6/0x80000000); +0x28 rate-set family
(connect machine config); prepare/usb_recv/rate_calc read; range
getters = device-supplied table (stride 0x2c, +0x1c, queried at
connect); Bootrom class = methods fully mapped via functions.
**COMPLETE LIVE SEQUENCE (for when USB returns):** 0x0001: SetMode(1)
-> pwd -> ready -> startSend -> info -> DRAIN -> raw image stream ->
0x0B -> 0x0C; alt path at 0x8004: RIM Bypass socket-8 ChannelPackets
(F001 etc.). Then RTAS (0xD0) -> metrics -> MCT/flash-id -> FD flash
(E5 backup first). Exploit queue: E8->type24-len0..3->F4/F5 underflow.

## Part 31 — Static decode wave (USB held): host stack, formats, VSM

Offline phase per user mandate. Decoded and folded into the
protocol reference: loaderclient (RPC client) ↔ Loader.exe-2012
(RPC server, 39,041 fns, reset = connectTimeoutProc vtable+0x14
dispatch); RimUsb ioctl surface (0x222048 = password/channel
claim, 'RIMp' pool tag; 0x22204e guarded by 0x55aa1230); CE.dll =
shared crypto layer; deviceupdate = IDevice; DMP = property layer;
RimSerial = serial-only confirmation. Formats: 55-loader library
extracted from Loader.exe (9900/9930 byte-matches); SFI tail =
3 triple-signed sections (OSEH ECC-512 / OSEL ECC-256 / RIMOSSA1
RSA-SHA1) with embedded ELF cluster; COD sig trailer = {u16 type,
u16 len, KEYID, RSA-1024 128B}, f5 = unfilled slots. Security:
accept chain decompiled — E-C CLOSED not exploitable (positive
verification only). OSS: CODExtract cross-validates header;
2026 gist = on-device file:// JAD installs. Carrier branding end-
to-end: ALX conditionals → theme CODs → VSM blobs (vendor-ID TLV
0x0001, PNG boot logos, splash text TLVs 0x0010/0110/0210) —
2,236 VSMs + 2026 VSMToolkit acquired from archive.org
(mfi-multi-loader-2.0.1.3); full MML package downloading for
RIM_MFGAUX.dll. Commits: 4956f43…ce84e84.
