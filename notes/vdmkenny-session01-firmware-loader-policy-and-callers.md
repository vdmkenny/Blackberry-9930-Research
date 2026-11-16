# vdmkenny session 1 — firmware handoff research

**Status:** a stored-component parser length underflow is confirmed in the matching
9900 RAM loader. The command path is traced; control of the malformed stored input
and on-device impact remain unproved. No signature bypass is established.
The supplier of the native PBL policy buffer is still unknown.

Scope: offline 9900 releases 7.1.0.342/7.1.0.1033, 9930 7.0.0.374, and the
matching 9900/9930 RAM loaders extracted from July 2012 AppLoader. No device trace.

## Hermes continuation — 2026-11-04, part 14 (final decode: cmds 0x0e / 0x10)

- **cmd 0x0e = protocol reboot** (`40005954`): status-0 ACK, optional
  TX-drain for transport mode 2, then branches to the reset routine
  `0x40003f40` (same one the password-failure path uses). Clean device
  reset without battery pull — useful between ladder flashes.
- **cmd 0x10 = region-registry dump** (`40005cf8`): gated IDENTICALLY to
  the memory read (session flag + `b8000958` fuse bit via 400178fc).
  Iterates the runtime registry (count `400171e0`/`400173b8`, IDs, u32
  pairs via `400173e8`/`40017410`, name strings via `40017438`/`40017460`),
  streams everything framed with 0x7e. This is the registry the 0x12
  range-check consults — one packet answers "which regions are registered,
  with what ranges and names" (gate 3), IF the fuse bit allows.
- Net effect: the b8000958 bit is THE master key for the download-mode
  information commands (0x10 registry dump AND 0x12 memory read). Its
  value on a retail 9930 is the single most interesting byte on the
  device. Device-day probe order: 0x0b(ff×8) → 0x10 (registry) →
  0x12 (small read) — all before any flashing.
- Download-loop command map is now COMPLETE: 0-4 (sub-dispatch; 1=RAM
  write 24-bit), 5=auth+exec, 6-10 transport ops, 0xb=password, 0xe=reboot,
  0xf=RAM write 32-bit, 0x10=registry dump, 0x12=memory read, 0x14, 0x3a.



- **OSBL download-loop full command map (9900 .342, `40005ef4` loop):**
  0–4 sub-dispatched (1 = RAM write 24-bit @40006400), 5 = auth+execute,
  6–10 transport-mode ops, **0xb = password gate** (8-byte compare; table
  ptr at 0x400064cc → 0x400f7740; **static table = all-FF** in the image;
  runtime writer unknown), 0xe/0x10 = handlers (40005954/40005cf8, not yet
  decoded), 0xf = RAM write 32-bit (400065a0), **0x12 = MEMORY READ**
  (`400059bc`: addr u32 @pkt+1, len u16 @pkt+5; echoes + streams words;
  response code 0x13), 0x14 (40005b54), 0x3a (40005988).
- **Memory-read (0x12) has THREE runtime gates:** (1) session flag
  (`*DAT_400064bc`, set by 0xb password success); (2) hardware bit
  `b8000958 & 1 == 0` (400178fc) — hypothesized secure-boot fuse shadow:
  bit SET on fused retail units blocks the read; (3) [addr,addr+len) within
  a RUNTIME-registered region table (0x34-byte entries; count cell
  0x46605580 + entries 0x467557dc are ZERO-FILL at boot — who registers
  regions, and whether 0xfffe0000 (BootROM) is ever among them, is unknown).
  All three probes are one-packet tests on device day.
- **Dumper payload L5 built** (`experiments/9930-7.0.0.374-L5-bootrom-dumper.sfi`):
  72-byte ARM payload (clang-assembled, disassembly-verified) embedded in the
  third-image entry record at +0x2000; entry word → `B +0x2000`. Payload:
  copy 128KB 0xfffe0000→0x01000000, marker "VMK1" @0x01010000, then
  `ldr r0,=0x400061a8; bx 0x400e77fc` — re-enters the resident OSBL download
  loop via the boot trampoline (9930 dispatch = two instructions, recovered
  from 0x40004d38). Exfil chain: L4 policy-zero + cmd5 unsigned upload
  (custom exfil stage reads low RAM). Total diff vs stock: 75 bytes.
- **9930 download re-entry addresses:** native download method `0x400061a8`,
  trampoline `0x400e77fc`, dispatch fn `0x40004d38` (loads method literal,
  BLs trampoline, then 400062ac).
- Storage write op (op 5 of dispatcher `40052f42`→`40052d6e` switch, impl
  `4002acaa`: validated block, 5-retry driver loop) mapped as fallback;
  full 14-op table documented (ops 0–0xd).
- Device-day runbook addition: probe cmd 0x12 gates (b8000958 value,
  password ff×8 acceptance, region table contents) BEFORE flashing anything —
  if the read works, the BootROM is dumpable without any modification.

## Hermes continuation — 2026-11-04, part 12 (simulator fake-metrics — deferred)

- Simulator verdict: **the core boot-chain questions are untestable in Fledge**
  (no BootROM, no fuses, no secure boot, no SFI flash). Supporting value only.
- `fledge9900.dll` implements a software FAKE BootromMetrics API — proving
  by construction that the real thing is a mask-ROM/fuse artifact the sim
  simply invents. The three relevant names (`RimGetBootromMetricsBinary`,
  `GetBootromMetricsPtr`, `RimIsDeviceCapable`) are NOT PE exports (1,754
  checked) — they live in RIM's custom plugin-API registration table
  (length/id-prefixed name lists in .rdata, wired via LiveImportAPI.dll).
  Reversing that table format is possible but deferred: the engineering-
  flavor encoding we want (metrics+0x7c value) is faster captured from a
  REAL BootROM hello on device day (one capture during first connection).
- Ghidra ops notes: headless REJECTS project locations containing
  dot-prefixed path elements (~/.hermes...) — put scratch projects under
  the work dir; -scriptPath under ~/.hermes is fine.
- Sim assets banked for later: 4,910 .debug symbol files (RIM debug format,
  UTF-16 module names — parseable symbol source for the apps-OS audit),
  fledge.dat (ZIP) with etc/profile/handheld/9900.conf (RIM's own hardware
  API inventory — Linux-port reference), x86 OlympiaWebKit/Jvm builds
  (Rosetta stone for ARM structure layouts).

## Hermes continuation — 2026-11-04, part 11 (fuse-value interception analysis)

- Premise: if the secure flavor is an OTP/QFPROM fuse (immutable), attack the
  READERS, not the fuse. Three consumers, three different surfaces:
  1. **BootROM verifying the uploaded loader** (mask ROM): untouchable — but
     sidestepped by uploading the stock signed RAM loader unmodified; all our
     modifications happen after it runs (FD path verifies nothing).
  2. **Host copy** (`metrics+0x7c`, PC RAM): fully controllable — own tool
     (no checks) or 1-byte Loader.exe patch / embedded-loader patch. Silences
     host-side checks only.
  3. **OSBL policy getter** (9930: `0x40008404`, loads ptr `0x45d32e20`,
     reads `+0x1c`; zero → skip ALL download-mode signature verification):
     the getter is CODE IN THE OSBL IMAGE, which lives in FLASH — writable
     via the unlocked loader FD path. **One-instruction patch (return zero)
     = permanent unsigned-image acceptance in OSBL download mode.**
     Blocked only if the BootROM verifies the OSBL image at reset — the
     exact question experiment L3 answers.
- Live-RAM variant (policy word at `0x4663xxxx`/struct `0x45d32e20` during
  an OSBL session): current write primitives don't reach (OSBL RAM-write
  commands cap at 0x01ffe000). Would need an OSBL-session memory-corruption
  bug — queued-cancellation flaw is the standing candidate. Fallback route.
- Convergence: all routes (host switches, custom images, policy-getter
  patch) reduce to the single L3 question: does the BootROM verify stage 1?
- Trace status: loader B1/B4 info handlers are geometry getters (12ea4 =
  block-size global read, 12e88 = sector count) — NOT the secure flavor.
  So the metrics the host checks likely originate from the BootROM hello
  handshake (pre-loader), consistent with a fuse-derived flavor. Host-side
  parser trace (who writes metrics+0x7c) pending.

## Hermes continuation — 2026-11-04, part 10 (host verify-skip switches — the "engineering sample" question)

- **Two independent bypass switches in Loader-2012.exe** (both in
  `FUN_005b06b0`, the OS-load decision function):
  1. **Device-metrics gate:** the entire OS-signature block runs only if
     `host_device_metrics_is_secure()` (getter `0x59c710`:
     `metrics.version > 0x20000 && metrics.word_7c == 0`) is true. A device
     reporting a non-secure flavor (engineering/manufacturing state) is
     flashed with NO signature check at all — silently.
  2. **Caller flag:** inside the gate, a boolean parameter (decompiler:
     `unaff_retaddr`, an un-recovered register arg) selects
     "Verifying OS Signature." vs "Skipping OS Signature verification as
     requested be caller." (literal @ `0x9401b8`). Origin of the flag
     (CLI/config) not yet traced.
- **Strategic reading:** if the DEVICE reports engineering/non-secure
  metrics, stock RIM tools accept custom payloads uncomplainingly. Three
  concrete routes to that state:
  - **A.** one-byte patch of Loader.exe's branch (host side);
  - **B.** patch the RAM-loader image EMBEDDED in Loader.exe (host rows at
    `0x9d0fd0/0x9d0fa0`, gzip images) so the uploaded loader reports
    non-secure metrics — stock tool then trusts its own patched loader;
  - **C.** find the on-device SOURCE of the secure flavor. If it is a
    persistent-table item (like 2814/2823, which the loader can write
    unauthenticated via F-commands/E8), the phone itself can be flipped
    to "engineering sample" persistently — and if the OSBL auth policy
    (9930: `[0x45d32e20]+0x1c`) derives from the same state, the
    download-mode signature check would return success unconditionally
    (the policy-zero path) — a potential full chain.
- Open trace: which device-side code produces the metrics word the host
  reads (loader info commands B1/B4 → `12ea4/12e88`, or the BootROM hello),
  and whether its secure bit comes from a persistent item, a register, or
  an OTP fuse.

## Hermes continuation — 2026-11-04, part 9 (BootROM upload protocol + host verify-skip)

- **BootROM upload handshake decoded from Loader-2012.exe**
  (`host_cfp_upload_verify_execute_ram` @ 0x5d9b00, previously named). Packet
  format: `[u32 total_len][u32 crc][u16 cmd][u16 seq][fields]`, CRC32
  (reflected, complemented) over cmd+seq+fields only. Commands:
  - `0xF009` setup (secure mode): len 0x14, fields {u32 base, u32 total_len}
  - `0xF004` data chunk: len 0x14+chunk, fields {u32 addr, u32 chunk_len, data}
  - `0xF00A` verify (secure): len 0x0c, no fields
  - `0xF005` execute: len 0x10, fields {u32 base}
  u16 sequence counter increments per command (object+0xe). Chunk size from
  device query (`5d96d0`). Response buffer 0x80c, 10 s timeout. Device status
  `0x8000000a` = BootROM CRC/RSA verification failure. Retry-flag path on
  `-0x7ffffff9`.
- **Host tool extended + self-tested:** `vdmkenny_cfp_host.py` now has the
  BootROM layer (`brm_*` builders); built sizes/CRC match the decompiled host
  values exactly (0x14/0x80c/0x0c/0x10). Both protocol layers (BootROM upload
  + loader CFP) are now implementable from one file.
- **Host-side OS-signature verification is conditional, not mandatory**
  (from `FUN_005b06b0`): the verify block only runs when
  `host_device_metrics_is_secure()` is true AND device conditions hold; and
  even then a **caller flag skips it entirely** — string literal: "Skipping
  OS Signature verification as requested be caller." (RIM typo). So RIM's own
  tool can flash unsigned OS images under caller control / non-secure
  metrics; our custom host tool skips host checks by construction either way.
- Device-day flashing is therefore unblocked on all three layers: BootROM
  upload (protocol known), loader commands (protocol known), host checks
  (skippable or bypassed).

## Hermes continuation — 2026-11-04, part 8 (experiment ladder)

- **Graded experiment images built** (`work/experiments/`, all verified
  minimal-diff against stock .374):
  - **L1** second-image entry (`0x49210000` first word, the 9930's
    second-image code base — same vector-branch style as third image) →
    branch-to-self. 3 bytes. Tests the ~15.5MB second image.
  - **L2** third-image entry (`0x4c600000`) → branch-to-self. 3 bytes.
    Tests the ~5.4MB+ transfer-target image.
  - **L3** initial-image data byte: platform string "5.0.0.552"→"5.0.0.553"
    at file 0x2a8. 1 byte. **Tests stage 1 itself** — if the phone boots
    normally, the BootROM does not even fully hash its own first stage.
  - Plus the 9900 entry-hang image from part 7.
  Run order on device day: L3 → L2 → L1 (boldest first is wrong; start
  least invasive? No — start with the MOST informative given rollback
  cost: L2 (our key question), then L3 scope probe, then L1). Flash each,
  reboot, observe: hang-no-USB = executed; normal boot = not even read;
  download-mode enumeration = rejected/detected.
- Note: OS version string "7.0.0.374" appears nowhere in the SFI (About
  screen value comes from elsewhere); platform string only in initial
  image (L3 target). "9930" strings in records are device-ID tables —
  not safe display markers.

## Hermes continuation — 2026-11-04, part 7 (SFI rebuild pipeline + experiment images)

- **New tool `tools/vdmkenny_sfi_rebuild.py`:** standalone SFI parser/rebuilder.
  Parses [20B header][initial image][outer record stream][tail] with per-record
  padding preserved; byte-identical round-trip PROVEN on all three specimens
  (.342: stream@0x68038c/5,637 records; .1033: stream@0x1931b38→full stream
  5,63x; .374: stream@0x620344/5,743 records — matches prior-session ground
  truth). Same-length payload patching by destination address verified: a
  single byte patch produces exactly one file-byte diff at the predicted
  offset. Validator lessons: zero-fill records legitimately span up to ~16MB
  (0xf88700 seen); copy records are page-sized; dest=0/ln=0 reject fast.
- **Both normal-boot transfer entries are patchable copy records:**
  9900 `0x4ce00000` and 9930 `0x4c600000` each start a 16,368-byte copy
  record; stock entry words are vector-style short branches
  (9930: `EA000005` → 0x4c60001c; 9900: `EA000006` → 0x4ce00020).
- **Experiment images generated** (`work/experiments/`):
  `9900-7.1.0.342-entry-hang.sfi`, `9930-7.0.0.374-entry-hang.sfi` —
  entry word replaced by `EAFFFFFE` (branch-to-self), 3 file bytes changed
  each. Discriminator on device: flash + reboot → hang with NO download-mode
  enumeration = our instruction executed (BootROM does not verify the third
  image) = code execution. Device enumerates in download mode (or boots
  normally) = verification/rejection elsewhere.
- Remaining offline items (ranked): BootROM upload-protocol decode from
  Loader.exe (f009/f004/f00a/f005 handshake — completes host-tool transport);
  BootROM-dumper payload (needs device-day USB endpoint knowledge);
  apps-OS/browser attack-surface audit (long track).



- **9930 7.0.0.374 boot chain re-verified statically (byte-pattern + scan):**
  digest/RSA verifier at `0x4000a768` with **exactly one direct caller**
  (`0x400043f0`); policy getter `0x40008404` (7.0 style: loads struct ptr
  from literal `0x45d32e20`, reads +0x1c — same policy-field offset);
  `pbl_copy_shared_state` twin at `0x400084f8`; normal-boot transfer =
  `ldr r0,[0x40004958]` → **0x4c600000** → `b 0x400e77fc` (trampoline,
  B at `0x4000488c`); download transfer site `0x40004d50` (BL). SFI
  structure identical to 9900 (record stream + 3 manifest clusters at
  file 0x343bf24/0x34bb3e0/0x449a158). **All 9900 boot-chain conclusions
  carry to the 9930.**
- **Loader wire protocol decoded (framing):** frame =
  `[u16 LE total][u8 cmd][u8 seq][payload][u32 LE CRC32]`, total = 8+payload,
  CRC32 (reflected edb88320, init ffffffff, final complement) over
  header+payload. Evidence: send path `40018fcc` constructs exactly this;
  handlers index +0/+2/+3/+4. Documented in
  `notes/vdmkenny-session01-host-protocol.md` with a full command table.
- **Host tool skeleton written:** `tools/vdmkenny_cfp_host.py` — frame
  pack/unpack with CRC, builders for FD/C0/EE/DC/E5/F1/F2/F6/F3/F4/F5/E4/
  E6/EB/DA/AF/B3/E0/E8/EF, USB transport placeholder (device pending),
  loopback self-test passing. Payload layouts flagged TODO for device
  confirmation.

## Hermes continuation — 2026-11-04, part 5 (9930 carry-over confirmed)

- User acquiring a 9930 soon. Byte-diff of the two matching RAM loaders
  (`loader-9900-2012.bin` vs `loader-9930-2012.bin`, both 176,688 bytes):
  **76.32% identical; 5,778 diff regions totaling 23.68%, overwhelmingly
  1–2 byte deltas at regular intervals** (HWID/radio constants in literal
  pools and pointer tables — 07001204 vs 05001204 family). **The
  underflow window 0x2c80–0x2d60 is byte-identical** → the parser bug and
  the entire host-controlled loader command surface (F1/F2/F6, FD/C0,
  F4/F5) carry to the 9930 unchanged.
- 9930 caveats: native/OSBL analysis was on 9900 OS 7.1.0.342/.1033; the
  9930 SFI is 7.0.0.374 (older branch) — re-verify the boot chain
  (bridge/trampoline/transfer target/no-verifier) there before relying on
  it. Boot-image family for 9930: MFI-40576-029 (+ NVD-40295-015).
- Device-experiment checklist when the 9930 arrives:
  1) inventory via loader info commands (B1/B4/D8 etc.);
  2) full flash backup first (E5 reads over all permitted ranges);
  3) one-flash experiment: single modified byte in a non-OSBL component,
     flash via AppLoader, reboot, observe;
  4) if it boots: escalate to a code-bearing modification; if not, the
     BootROM hashes more → pivot to BootROM dump via a loader bug.

## Hermes continuation — 2026-11-04, part 4 (simulator closed as firmware lead)

- **Official RIM simulator 7.1.0.318 for 9900 acquired and extracted** (NSIS,
  6,755 files, 448MB; extracted to Hermes scratch `sim9900-x/`). It is **x86-only**:
  fledge.exe/fledge9900.dll emulator, x86 Jvm.dll, x86 OlympiaWebKit*.dll —
  `NFC_java_9900.elf` is also a PE32 despite its extension (hash differs from the
  SFI's ARM NFC component). **No ARM firmware, no BootROM material.** Closed as a
  firmware/boot lead. Residual value: 4,910 .debug files + full .cod app set
  (OS-internals research for a possible runtime/browser track) and fledge.dat
  (emulated peripheral layout).
- Download lessons recorded: archive server rate-limits repeated CD fetches and
  kills long range requests; OS7 Simulators.zip is a streaming zip (zero local
  sizes + data descriptors) — extraction must use CD-declared sizes.

## Hermes continuation — 2026-11-04, part 3 (MFI boot-image specimen decoded)

- **Subagent hunt results:** MFI-42383 (9900 full flash) itself is not freely
  downloadable (Cloudflare/paid/account walls; best lead: mediafiretrend.com index
  of a live MediaFire mirror of MFI-42383-016, 51MB). Version map recovered:
  9900 full flash = MFI-42383 (-010..-017, -021) + NVD-42382; 9900 boot images =
  MFI-40572/-40573 (-001..-028); 9930 = MFI-40576-029 + NVD-40295-015; a 2014
  device dump shows OS 7.0.0.579 shipped with MFI-42383-016/SFI-40740-042.
- **Acquired specimen is a BOOT IMAGE, not full flash:** overlay self-identifies
  MFI-40572-025. It came wrapped in a CFP container inside 9900mfi.exe:
  `0x97C5D59C` ×3 magic + image magic `0x59ab797d` (same first word as the old
  MFI-21968!) + version `0x00010008` + fields {0x10, 0x18, 1, 1, 0x0332ebd0} +
  zlib stream (78 9c) at +0x28 → 53.7MB image.
- **Boot image header:** {u32 2 (version), u32 0x02adfb0c (→ MFI descriptor
  block), u32 0x050001ca (flags), then ARM vector table from +0x0c
  (entry branch ea000009 at +0xc, ldr-pc vectors, tag-family word d7a82d1f at
  +0x2c)}. MFI descriptor block @0x2adfb0c: {0x368, 0, 0xf81a91c2 (CRC?),
  FF pad, 1, "MFI-40572-025"}. Self-describing manufacturing flash format.
- **Negative:** the 40-byte (0x28) BbBootSignedImageHeader does NOT occur in the
  flash-format image (vdmkenny_download_image_scan.py: no conventional-total
  match, no DER cert shape) — same as the SFIs. Conclusion: the 0x28 header is a
  RAM-download-protocol artifact constructed by the host; the on-flash integrity
  format is the OSEH/RIMOS-ECC manifest cluster.
- OS7 simulator download: streaming-zip complication diagnosed (zero local
  sizes + data descriptors); ~31% of the 9900 exe member held; resumable
  chunked download of the remaining ~164MB running (`sim9900-rest.bin`).

## Hermes continuation — 2026-11-04, part 2 (boot chain resolved statically)

- **Normal-boot chain fully traced (9900 .342):** startup bridge `400ca9e8` (Thumb)
  copies component metadata (0x40000150 → 0x49ad00e0 descriptors), runs the 8-entry
  callback list at `0x46605200` (hw init, boot-failure counters via persistent flags
  0x19/0x1a — N failures force download mode, clock/power, persistent-table init,
  interfaces, download-or-continue), then `FUN_400346ca` (runtime flag 400159d8,
  writes 0x49/0xad marker words) and finally `4000492c`:
  `ldr r0,[0x40004a04]; b 0x400e5838` — the SAME trampoline as the download path
  (cache op, SCTLR.M clear, BX entry). **Transfer target = 0x4ce00000**, statically
  initialized by copy records.
- **Third image region discovered: 0x4ce00000, ~16.9 MB** (1,071 records in
  0x4c000000–0x4e000000). Alongside second component 0x49ad0000 (21.5MB). One of
  these is the apps OS, the other the modem/AMSS image.
- **No init-record applier and NO verifier exist anywhere in the OSBL boot path.**
  The outer stream (5,637 records, 38MB) must be applied by the **BootROM** before
  jumping to the OSBL. Consequence: the BootROM is the SINGLE verification point of
  the whole chain; the OSBL verifies nothing at normal boot. The `0x49ad00d4 ==
  0x49ad0000` magic-wait of `secondary_native_startup` is statically pre-satisfied.
- **BootROM model (inferred, untestable offline):** reads flash image (MFI/SFI
  format: record stream + RIMOS-ECC manifests), applies records to RAM, verifies
  [something], jumps to OSBL at 0x40000000. Whether it hashes the whole image or
  only the first stage decides whether modified second/third components boot.
  Two earlier decompiles of "4000492c/400346ca" that showed a fake trampoline were
  artifacts of creating functions over non-code — corrected via raw listing
  (`4000492c: ldr r0,[0x40004a04]; b 400e5838` is real).
- **Persistent-table subsystem in native OSBL mapped:** TLV getter `4004c5c6`,
  table accessors `4004c4ca/4004c51c/4004c786`, table write `4004ca24` (CRC),
  layout transformers `40027f4c/40028262/4002860c/400287d4/40028f84/4002a278/
  4002a2e0/4002b838` (native twins of loader F1/F2/F6), recovery initializer
  `40029d88` (`osbl_recover_persistent_table_from_components`). NONE of these
  contain signature verification.
- **MFI specimen acquired (subagent):** `host-download/mfi-42383/` — RAR contains
  `9900mfi.exe` (28MB, 2011-10) with a 53.6MB overlay image (`MFI-40572-025` —
  note: 40572, not 42383). Overlay structure: ARM code at offset 0 (entry area,
  `mov r0,#0xd3`), component-store magic at 0x2a394/0x32dfe94, manifest clusters
  (RIMOS-ECC-SHA512/SHA256/RIMOSSA1 + OSEH/OSEL 0x88 + record tag 1f2dc8d7 +
  version 0x10001 + same constant CRC fields fd0ba6b5/0e1cb7c6 as the SFI .342
  trailer — structure byte-identical, signature bodies differ) at 0x2adf8c0 and
  0x332e988, followed by "MFI-40572-025" version record. OSEH 64-byte blobs are
  NOT plain SHA-512/SHA-256 of the OS span or components (tested) → consistent
  with ECC signatures over digests (RIM key needed to verify).
- **End-goal consequence (current best model):** persistence via the RAM loader's
  CRC-only FD path is statically unblocked (host controls layout F1/F2/F6 + bytes
  FD + no OSBL verification); the ONLY thing that can reject modified non-OSBL
  components is the BootROM's own check. Decisive next step requires a device or
  a BootROM dump. The MFI overlay (real flash-format specimen) enables building
  a correctly-formed experimental image offline.
- OS7 simulator (7.1.0.318, official RIM) located; ranged download of the 240MB
  member restarted (first attempt died silently).

## Hermes continuation — 2026-11-04, part 1 (loader command surface, SFI manifests)

End goal restated: bypass strict firmware verification or otherwise reach persistent
custom code (Linux). Findings so far, concise:

- **Loader underflow reachability chain statically CLOSED.** Host commands alone
  control every prerequisite: F2 (`40000870`) reshapes the persistent-table
  intervals 1b/24/1c (rewrites table, self-recomputed CRC, no auth); F1 (`40000c7c`)
  and F6 (`40000e7c`) convert layout 19/1a ↔ 1b/24/1c, also unauthenticated table
  writes; FD writes arbitrary bytes into any permitted range — the range check
  (`4001dacc`→`4001da14`) validates against the SAME ranges built from those TLVs,
  including type24; C0 readback is byte-equality only. F4/F5 trigger the parser when
  catalog state ≠ 1. No signature check anywhere in the chain.
- **SFI file structure decoded.** Outer init-record stream ends file `0x3137714`;
  then a signed-manifest cluster: `RIMOS-ECC-SHA512`/`RIMOS-ECC-SHA256`/`RIMOSSA1`
  tags + `OSEH`/`OSEL` 0x88-byte structures + record tag `1f2dc8d7` size `b4`
  version `10001` (same trailer format as the RAM loader). Then a component
  directory: magic `5770a1a9`, name+size records (NFC_java.elf size 591,260
  verified), ELF payloads follow, each with its own manifest cluster
  (`0x31c7f28`, `0x41f2ca0`).
- **CRITICAL negative:** ZERO code references to OSEH/OSEL or RIMOS-ECC tags in
  the entire native firmware (OSBL + 21MB second component). The SFI signed
  manifests are NOT consumed by OSBL or OS. Only host tooling (or the BootROM,
  unobservable) can verify them.
- **RSA verifier has exactly ONE caller** (`40004400` boot_authenticate_image,
  reached only from download command 5 via `4000412c`). No boot-time signature
  verification of the second native component exists in SFI code.
  `secondary_native_startup` (`49ad002c`) runs zero checks: waits for magic
  `49ad00d4==0x49ad0000`, applies init streams phase10/20.
- **If the BootROM verifies only the OSBL initial image** (likely, since nothing
  else in the chain does), persistent custom code = flash a modified second
  component via the RAM loader's CRC-only FD path. Untestable without a device
  or BootROM dump.
- **Native OSBL has its own stored-component parser** `FUN_40029d88` (magic
  `5770a1a9` literal `4002a06c`, compared at `40029e4c`), fed by persistent-table
  loader `4004c51c` (magic `92be564a` literals `4004c7e0`/`4004cad8`, also
  `4004c4ca`, `4004c786`). It is NOT byte-identical to the loader parser —
  the underflow must be re-audited there. Boot-time caller and any hash checks
  on the installed components: under investigation.
- Negative: `pbl_copy_shared_state` caller still absent (re-confirmed);
  `osbl_publish_loader_headers` / `secure_elf_load_hash_segment_candidate`
  have no static callers (indirect invocation only).
- Simulator lead: official `BlackBerry Simulator_7.1.0.318_9900.exe` (240MB)
  located at Lunar Project archive (OS7 Simulators.zip member); ranged download
  in progress. MFI-42383 hunt delegated in background.
- New Ghidra names applied: `ramloader_dispatch_handoff_commands` (`4000287c`),
  `ramloader_dispatch_component_queries` comment updated (F1/F2/F6 semantics).
  Naming pass for F1/F2/F6 cores pending.


## Latest discoveries: programming and exit trust boundaries

- **Concrete defensive finding:** parser `40002af8` accepts trailer lengths 0–3
  on its version >= `0x10002` path, then subtracts 4 at `40002d50` before CRC.
  The unsigned length wraps to `0xfffffffc`–`0xffffffff`, causing an excessive read.
  Final CRC/tag checks occur later. Reject lengths below 4 before this arithmetic.
- **Reachability:** component queries F4/F5 → `400031f0` → `40002eb4` → parser.
  Source is stored components in persistent-table type `24`, not the query packet
  itself. A cold/invalidated cache and a malformed stored header are prerequisites.
- **Programming checks separated:** storage range checks, CRC-32 and readback
  equality are mapped. They do not establish image authenticity or its absence
  elsewhere in the boot chain. Command-specific ingress length checks remain open.
- **Real cross-binary connection:** loader exit updates item `2823`, a `0x488`-byte
  image catalog. Native `4002b3c4` reads the same eight-entry layout for diagnostic
  output; this is not the missing boot-policy consumer.
- **Exit boundary:** EF requests completion; optional catalog update, transport
  cleanup and CPU/storage shutdown precede bridge-register changes and GPIO mode0.
  Default pin29 maps to bank1/bit13 at `abd00400`; final code spins at `4001683c`.
  Board reset/power behavior and the subsequent boot stage are not observed.
- Saved **36 loader and 4 native annotations**, catalog/header/write-state types,
  provisional register names and corrected indirect-call continuations in Ghidra.

## Open leads, in priority order

1. **Parser input provenance and containment:** determine who can alter type24
   storage, what authenticates it before queries, and whether transport state
   permits the relevant query. Static underflow is not yet an exploit demonstration.
2. **Actual caller of `pbl_copy_shared_state`:** recover incoming r0 and origins
   of source+4 (services) and source+0x1c (policy). Recovered exit code supplies neither.
3. **Post-shutdown boot stage and persistent-record consumers:** find a boot-time
   consumer beyond diagnostics; resolve active transport cleanup callback targets.
4. **Cancellation lifetime:** establish a nonempty queued group and a writer or
   allocation between release and the subsequent queue-link read. Still unproved.
5. **Other retained leads:** metadata setup reachability, runtime service targets,
   and a caller reaching the ELF getter equality/off-by-one condition.

## Dead ends and limits

- Native item2823 reader is diagnostic. Generic flag helpers mention item2814,
  but their observed wrappers select item2019; this does not identify PBL policy.
- Readback comparator's bad decode was ARM→Thumb interworking. Cleanup's apparent
  tail jump was four indirect calls with explicit LR continuations, not a boot jump.
- Loader `400085a4` is an SD callback, unrelated to the same-address PBL initializer.
  Loader+2eb0 is a signature-tag constant; its preceding value is not a record size.
- The host's secure flag comes from device metrics, with no established connection
  to native `46634264`. RIM loader signatures are structurally present, unvalidated;
  these loaders are not established native 40-byte signed-header specimens.
- Queued cancellation reads after callback release, but known CDC callbacks allocate
  before release; free preserves the link. Normal completion/free-chain advances
  or snapshots links first, and abort state4 rejects rearm. No in-window reuse found.
- Normal enable/disable guards weaken duplicate-registration hypotheses. Bounded TX
  wait is not command5's unbounded ACK wait; prime timeout suggests a stall, not bypass.
- Startup aliases, static zero-fill, reconstructed components, raw pointer/branch
  matches and service-slot-zero error callbacks did not supply the policy buffer.
  Container operation8020 was resolved as final copy, not a new handoff mechanism.

## Confirmed foundations

- Matching host rows07001204/05001204 expand to distinct 176,688-byte loaders.
  Static size initialization → decompression → ID/type/variant selection → CFP
  upload/verify/execute is mapped; base and length satisfy host DWORD alignment.
- Native `pbl_copy_shared_state` copies `0x58` bytes from r0 to `0x46634248`. Policy `0x46634264`
  comes from source+0x1c; runtime source and service-table targets remain unresolved.
- Native default authentication precedes successful entry transfer. The selected
  boundary functions match across the two 9900 releases; no bypass was shown.

| Boundary | 342 | 1033 |
|---|---|---|
| Shared-state copy | 400085a4 | 400085d0 |
| Default authentication | 40004400 | 4000442c |
| Digest/RSA verifier | 4000a8c8 | 4000a8f4 |
| Prepare/transfer to entry | 400e6c8c | 400e728c |

## Part 15 — Device day 1: live JavaLoader session (2026-11-16)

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

## Part 18 — Download-mode campaign: verdict and consolidation (device day 1 close)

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

**Static dispatcher verdict (final for tonight):** no JL command dispatcher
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

## Evidence and saved work

[Detailed evidence and reproduction](../recon/vdmkenny-session01-evidence.md)
contains specimen hashes, instruction/stack evidence, prerequisites and older leads.
Names are in session TSVs under `recon/`; hash-guarded Ghidra helpers are under
`tools/ghidra/`. Local exports and contribution patch are refreshed separately.
No remote publication is implied.
