# vdmkenny session 1 — 9900/9930 firmware, loader policy, and getter callers

Dates: 2026-11-03–04. Contributor series: **vdmkenny session 1**.

Offline firmware architecture/interoperability research. No device was connected.
All function names below are analyst-assigned descriptions unless stated otherwise.
No signature bypass or attacker-reachable memory-safety defect is established.

## Defensive programming/reboot review — 2026-11-04

**Outcome:** a concrete unchecked length subtraction was found in the matched
9900 loader's stored-component parser. Its component-query caller chain is
confirmed statically. Attacker control over the stored header, the relevant
transport state, and device impact are not established. Separately, the policy
handoff remains unresolved: the exit route ends in hardware shutdown/spin, and
the shared persistent-record consumer found in native firmware is diagnostic.
Specimens are the exact loader SHA `d86593b3...0b2c5` and native .342 SHA
`81eb66ae...47699` identified in full in the acquisition/specimen sections.

### Stored-component trailer underflow

Entry chain: main command loop → `40003264` cases F4/F5 → `400031f0` →
`40002eb4` → `40002af8`. The initializer runs when `40002ed8` reports catalog
state other than1; ready state is stored at `400465c0+8`. This is a stored-input
parser, **not** a direct interpretation of F4/F5 query bytes as a component header.

The parser gets a storage interval from persistent-table TLV type24, then reads
components through `400029e4` → `400128d8`. Component magic is `5770a1a9`.
For major version1 and a header length of34 hex, it copies the header into its
stack frame. The version-dependent trailer length is header+30, available for
versions >=10002 hex. Older versions substitute230 hex and do not take this
particular underflow path. Relevant stack locations after the prologue:

| Location | Observed use |
|---|---|
| sp+1c | Component header start |
| sp+20 / +24 / +28 | Version / header byte count / payload byte count |
| sp+4c | Header+30 trailer byte count |
| sp+50..27f | Reserved trailer window,230 hex bytes |
| sp+27c | Expected trailing CRC word |
| sp+280 | Whether to perform later trailer-tag comparisons |

Instruction evidence, checked against the exact specimen:

- `40002c80..88`: load trailer length, reject only values above690 hex here.
- `40002c8c..a8`: lengths above230 retain only the last230 bytes; shorter
  lengths right-align the read pointer in the stack window.
- `40002cac..b4`: `cmp r4,#4; movls r0,#0; bls ...` only clears the later
  tag-check flag. It does **not** reject lengths0–3.
- `40002d3c`: storage-cursor read. Length0 succeeds without reading in029e4.
- `40002d50`: `sub r2,r4,#4`; `40002d58`: call CRC32 update01148.
- `40002d60..68`: compare final CRC **after** that read; tag checks follow later.

Equivalent arithmetic, omitting unrelated parsing:

```c
uint32_t n = header.trailer_bytes; // modern version path
if (n > 0x690) return FAILURE;
if (n > 0x230) {
    payload_bytes += n - 0x230;
    n = 0x230;
}
uint8_t *tail = stack_trailer + (0x230 - n);
bool check_tags = n > 4;
if (!read_storage_cursor(n, &cursor, tail)) return FAILURE;
crc = crc32_update(crc, tail, n - 4, NULL); // missing n >= 4
// CRC equality and optional tag comparisons occur only afterwards.
```

Unsigned subtraction maps lengths0,1,2,3 to `fffffffc`, `fffffffd`,
`fffffffe`, `ffffffff`. The source is a small stack window; this requests a read
far beyond that window. Actual fault, stall, or other behavior depends on the
device memory map. This is a **confirmed static memory-safety defect with
unresolved malicious-input reachability**, not a demonstrated signature bypass
or code-execution primitive. No triggering image or device request was generated.

Defensive repair: reject trailer lengths below4 before pointer adjustment,
storage reads, or subtraction; validate version-specific header/trailer schemas
and require each CRC span to fit its backing buffer. A CRC comparison after the
unsafe read cannot provide that protection. Source-control prerequisites remain:
who can write the type24 storage interval, which earlier stage authenticates
those bytes, and whether component queries are available in that state.

### Programming verification and persistent metadata

Storage commands dispatch at132c4. FD buffers programming data; the C0
completion path with flag40 flushes via131a8/130f8 and verifies through1323c.
The write path is12a64 →12574 →14a18 →15450 →07668 →094f0; the matching
read path is126bc →125c0 →14c20 →139f0 →0763c →0919c. Geometry, ranges,
and storage return codes are checked, but those checks are not signature checks.
The frame/command minimum-length proof remains incomplete; it is not being
promoted into another reachable defect merely from handler-level arithmetic.

Readback1323c reads a block into41100000 and compares it with staging40071e00
for the buffered byte count. The comparator at25da4 is an ARM veneer to Thumb
25dac; the initial incomplete ARM decode was corrected. CRC helpers01128,
01148,0125c initialize/update/complement; **all256 table entries at26fc0 match
reflected polynomialedb88320**. Image-metadata check1122c and range-table check
1db2c use this CRC. They establish consistency, not provenance or authenticity.
This does not prove that later boot stages omit signature verification.

Range builder1db2c obtains records from persistent table magic92be564a, validates
its type9 CRC, and collects type1c/22/1b/1f/24/20/21 and19/1a intervals.
Image loader110d0 selects type19, fallback1b (or1f on the alternate path), reads
blocks into41100000, and translates declared pointers with12030. Metadata reader
112ec supplies image kind and extent information to catalog updater11de0.
The record's producer and trust must be assessed separately from its CRC.

### Exit and cross-binary boundary

Command EF dispatches through table word40010f5c to40010fec: sends responseC7
and sets the finish flag atsp+c. At40011030, a set flag leads to optional11de0
catalog update, transport close18b3c, storage close12ef8, CPU maintenance16ec8
(mask1f, operations3 then1), and shutdown167f8.

Catalog11de0 reads/writes persistent **item2823, size488 hex**, at4007096c.
Layout: two header words plus eight90-hex-byte entries. Each entry contains a
kind byte and up to16 start/length extent pairs. Updater checks existing count
<=8, removes a same-kind entry, shifts the remaining entries, and inserts the
new programmed-image metadata. Native .342 function4002b3c4 reads the same item
and layout, checks entry/extent counts, and prints them. Its caller40052d6e
operation11 confirms a diagnostic route. **This is a real shared record, but
not a discovered boot-policy consumer.**

Loader commandE8 with payload word8 sets bit4 of persistent item2814 through
01a84. Native generic flag helpers35cf4/35d6e also support2814, but their
observed wrappers35770/3596e pass namespace0, selecting item2019 instead.
Those matches do not establish a policy handoff or a native consumer of bit4.

Transport cleanup1a64c calls active table slots+14,+48,+10,+18. Explicit LR
construction proves return continuations; Ghidra call-flow overrides now retain
all four calls and the final return. Initial pointer400302e0 selects sentinel
400302f8, which skips callbacks; active transport selection/targets are still
open. Apparent tail jumps in the earlier decompilation were not boot handoffs.

If cleanup returns, the final shutdown sequence is:

```c
close_storage(0);
bridge_write8(0x1c, bridge_read8(0x1c) | 8);
bridge_write8(0x28, bridge_read8(0x28) & ~4u);
gpio_apply_mode(shutdown_pin, 0);
for (;;) {} // 4001683c
```

Observed bridge addresses: commandad900008, read-dataad900010,
statusad900014, controlad90001c. Read polls status bit4; write waits while bit1
is set. Logical indices1c/28 are bridge transaction addresses, not direct CPU
register offsets. GPIO map16bf0 and mask16c60 give static default pin29 →bank1,
mask2000 hex; mode0 clears that mask inabd00400. Runtime override of the pin
and board-level reset/power semantics are not proved. Names are provisional and
memory blocks are uninitialized/volatile; no live register values are invented.
No direct transfer to native PBL entry occurs in this reviewed final sequence.

### Saved work and next evidence

`VdmkennySession1Programming.java` verifies specimen/mapping, the subtraction and
branch opcodes, the full CRC table, and catalog size. Saved36 loader and4 native
function annotations, header/catalog/write-state structures, provisional MMIO
labels, and corrected call continuations. Local reports:
`loader-programming-reboot.txt` and `native-persistent-record-boundary.txt`.
Snapshots and concise session note are refreshed with the contribution patch.

Priority is the stored-component parser's input provenance and earlier/later
authentication boundaries, followed by the post-shutdown stage and actual PBL
source-buffer supplier. Existing queued-cancellation and memory-reuse prerequisites
are unchanged; this pass does not supply a relevant queued case.

## Matching host/RAM-loader acquisition and policy follow-up — 2026-11-04

**Result:** the .1033 installer already acquired contains a useful AppLoader.
Recovered two hardware-ID-selected RAM loaders and traced the host's static size
initialization, decompression, selection, and upload/verify/execute path. This
closes the matching RIM-loader acquisition gap, **not** the missing native
PBL policy supplier or the native 40-byte signed-header specimen gap.

### Provenance and bounded extraction

The existing Wind .1033 package (installer SHA-256
`4f68dd201def6f3f5c648ce166e7e0e5ff713c79f55f97cb777b8aafa8b85adb`)
contains `Data1.cab`. Static cabinet extraction yielded
`Loader.exe.24CE78C0_7BB7_4BB7_83E3_BB689AA09A22`, locally named
`Loader-2012.exe`: **11,077,720 bytes**, PE timestamp 2012-07-03,
SHA-256 `ffca522a350d84891f452943bad1a100e6757a8ff98d151387fc158925fbb018`.
No extracted executable was run in this pass. The host was imported as PE32 x86
at image base 400000. Its .data mapping is file625a00 → VAa27000.

The [bb10mt extraction source](https://github.com/bb10root/bb10mt/blob/main/uextractloaders.pas)
suggested the 48-byte row/gzip layout; its program was not executed. Our bounded,
hash-guarded helper independently extracts only the two reviewed entries,
checks gzip completion/CRC, caps decompression at8MiB, checks exact payload
hashes, and compares consumed input length with the host initializer constants.
It refuses to overwrite different output data. Reproduce with:

```sh
python3 tools/vdmkenny_extract_host_loaders.py /path/to/Loader-2012.exe /path/to/extracted
```

| Model | HW ID | Row file / VA | Gzip file / VA | Compressed → expanded |
|---|---|---|---|---|
| 9900 | 07001204 | 9d0fd0 / dd25d0 | 986ae8 / d880e8 | 93,623 → 176,688 |
| 9930 | 05001204 | 9d0fa0 / dd25a0 | 90d9e0 / d0efe0 | 93,629 → 176,688 |

Payload SHA-256:

- 9900: `d86593b3e984b6dc730ff5edf12d0422910182f7ac3189385ae74695aaf0b2c5`
- 9930: `408f1d780653928616c5f281a130ade264629b44e0c9b609638b9ec1b6c02938`

Both rows have type10 and variant2. Table starts dd1a60, count172 at dd1a54.
The alternate9900 type3 row atdd3860 has no image pointer. This prevents an
unqualified claim that every device state must select the embedded type10 image.
Both images contain labels `RIMOS-ECC-SHA512` at2b000,
`RIMOS-ECC-SHA256` at2b0bc and `RIMOSSA1` at2b178. Bounded final trailer:
tagd7c82d1f at2b228, declaredsizeb4, version10001, body2b170.
This is **record presence**, not verification of any signature or trust chain.

### Host source-buffer and selection chain

| Function | Confirmed role |
|---|---|
| 925300 | Static size initialization; function pointer appears at92d940 |
| 5b05b0 → 5afe70 → 5b8400 | Construct CFP object with table/count and initialize library |
| 5b7b50 | Expand nonnull/nonempty gzip entries, replacing row+10/+14 with buffer/length |
| 5a1dc0 → 5b8500 | Feed device metrics into default image selection |
| 5b7cb0 → 5b7740 → 5b76c0 | Choose type, match IDs with prioritized fallbacks, filter variant |
| 5ae1c0 → 5b7f90 | Retrieve selected expanded image and metadata |
| 5ac860 → 5d9b00 | Check image and upload/verify/execute through CFP |

The on-disk row size fields are zero, **not empty-loader evidence**. Correctly
aligned x86 decoding of925300 shows925566 copying[d25da0]=16dbd into9930
rowdd25b4 and925572 copying[d880e4]=16db7 into9900 rowdd25e4. Those values
exactly equal the independently consumed gzip lengths. Starting disassembly at
925560 instead of the proper925300 entry produces spurious ADD semantics;
that intermediate read-only decode was discarded, not saved as a finding.

Library constructor5b8400 calls5b7b50, which inflates into80000-byte scratch,
allocates/copies `total_out`, and rewrites each row pointer and size. Selection
5b7cb0 normally tries type1 (unless its secure flag), then2,10,3. Function5b7740
uses row+0 hardwareID, +4 secondaryID, +8 type, and5b76c0 checks +c variant;
not every fallback is an exact hardware-ID match. Names for other row words
remain positional because their full meaning is not established.

**Host policy provenance:** getter59c710 returns the boolean low byte
`metrics.version > 0x20000 && metrics.word_7c == 0`. Hardware ID getter59c740
reads metrics+c after validity checks; secondaryID getter59c7e0 uses metrics+bc
or an older-version sentinelff000000. Caller5a1dc0 supplies these to5b8500.
This follows the host flag to its input record; the device-side producer of that
record, and any relationship to native policy46634264, remain untraced.

Secure-image checking in5ac860 invokes5bddf0, rejects unsigned/insecure-variant
images, and checks image compatibility via5a3060. Upload5d9b00 requires base
and length divisible by4. It builds commandsf009 setup (secure mode),f004 data,
f00a verify (secure mode), thenf005 execute with the image base. The verification
error8000000a is logged as BootROM CRC/RSA failure. Protocol fallback/retry
branches exist; they do not prove the device accepts an unauthenticated image.
The BootROM verifier itself is still outside these recovered artifacts.

### Loader startup and handoff limits

9900 is imported **without a 20-byte SFI prefix**, at40000000. First words:
`ea000002 d7d32d1f 40000000 40026f38`; 9930 differs in the fourth word,
`40026f30`. The executable entry is the first word's branch target40000010,
not the fourth word. These are not interpreted as native40-byte headers.

Startup at40000010 sets CPSR=d3 andSP=4002ff44, requires base40000000,
and overwrites incomingr0 immediately. It calls the Thumb table-builder through
40026e7c → BX40017d8d, configures CP15, initializes data, then enters
40010bcc's command loop. The table-builder's decompiled indirect exit is a
shared `pop ...; pop {r3}; bx r3` return at400175dc..e0, not evidence of an
external service callback. Startup MMU reconstruction:

```c
// 40026910: architectural register writes, not peripheral MMIO guesses.
SCTLR = 0x00450278;
TTBR0 = 0x40120000 | 0x18;
DACR = 0xfffffff7;
invalidate_unified_tlb();
FCSE_PID = 0;
// 40026950
SCTLR |= 1;
// 40000060
for (uint32_t i = 0; i < 0x568 / 4; ++i)
    ((uint32_t *)0x4002ff48)[i] = ((const uint32_t *)0x40029f48)[i];
for (uint32_t *p = (uint32_t *)0x400304c0; p != (uint32_t *)0x4011d730; ++p)
    *p = 0;
```

Ghidra contains a568-byte reconstructed data-copy block, with provenance, and
an uninitialized BSS block describing the zeroing range. Neither is a live
memory capture. Table builder uses main table40120000 and subordinate
tables4011e000. Function4001616c selects record40030224+28/+54 and stores
4002ffc0; this is a platform-value selection, not established authentication
policy. Shutdown400167f8 performs hardware/storage cleanup and then spins;
no branch into nativePBL initialization was demonstrated there.

**Dead ends / limitations:** matching raw address400085a4 is an SD-memory
callback in this loader, not the earlier SFI initializer. No literal46634248
or46634264 occurs in the extracted9900 image, but absence of literals does not
exclude computed addresses or an indirect handoff. Raw RSA tag at2eb0 has an
out-of-bounds preceding size and is a code constant, not another valid trailer.
The earlier MFI-21968 remains a mismatched old specimen. Archived Desktop
Software7.1 was acquired but adds no analyzed evidence yet; no simulator runtime
evidence is claimed. Firmware/loader similarity is not proof of identical policy.

### Queue/reuse status and saved work

This acquisition pass supplies **no new relevant queued-cancellation case**.
The prior post-release queue-link read remains conditional on a nonempty queued
group. Reviewed CDC callbacks allocate scratch before release, invoke the native
handler before release, then free chain/scratch without a subsequent allocation
before returning. Free preserves+2c. Reuse still needs a writer or allocation in
the exact release-to-link-read interval; later reuse alone cannot demonstrate it.
Do not promote the lifetime concern to a reachable signature bypass.

Saved using `VdmkennySession1HostLoader.java`: 21 host functions plus row types,
10 loader functions plus startup mapping, and two cross-artifact342 comments.
Exact specimen hashes/mappings are guarded. Host library decompilation has
incorrect no-return cleanup/type inferences; saved instruction listings retain
the authoritative control-flow evidence. Reports, acquisition manifest and
portable Ghidra exports are host-local; binaries are excluded from the repo patch.

Next: follow the recovered loader's component programming/reboot interface into
the stage that starts native firmware, and trace the producer of host device
metrics. Separately establish concrete native queue depth and in-window reuse.

## Specimens and comparison limits

| Specimen | Native SFI | Bytes | SHA-256 |
|---|---|---:|---|
| 9900, applications 7.1.0.342 / platform 5.1.0.276, Wind package | `rim0x07001204.sfi` | 69,152,480 | `81eb66ae9199d9d32022b100c41e2a22764e9010f8e4067b2cd6055d52647699` |
| 9900, applications 7.1.0.1033 / platform 5.1.0.692, Wind package | `rim0x07001204.sfi` | 69,105,188 | `e1850f74cdac1fc410be4293c25a08e1cd856f6e2b4918c9fe06fb1ab68f734f` |
| 9930, applications 7.0.0.374 / platform 5.0.0.552, generic archive package | `rim0x05001204.sfi` | 71,934,872 | `e744dfe017641c7398786f28733b30ce91349ad1212282801229cbf2a32cfa9f` |

Source: [Lunar Project's generic firmware archive](https://archive.lunar-project.org/BlackBerry%20OS/Firmwares/Generic%20Firmwares/).
The installer versions were read from the archived filenames and extracted packages;
these hashes identify our local specimens, not independently authenticated vendor hashes.
The original 9900/9930 release mismatch prevents attributing every difference
to the model. The later comparison below uses two releases for the same 9900 model.

Aligned file windows `[0x62d8,0x7eac)` (9900) and `[0x622c,0x7e00)` (9930)
contain **7,025 identical bytes out of 7,124 (98.61%)**. The windows include code
and nearby data. This is evidence of shared loader implementation, not a
whole-firmware similarity score or proof of identical security behavior.

## Correct initial load mapping

For the initial loaded span of these specimens:

```text
runtime address = 0x40000000 + SFI file offset - 0x14
```

The 20-byte SFI file header precedes loadable bytes. This mapping makes the
startup self-location check and stored function pointers consistent. A raw file
import that retains the header must start at **0x3fffffec**, or strip the header
and map the payload at 0x40000000. This statement does not apply to every later
component in the multi-image SFI.

Sessions 28 and 30 use a different flat address convention. Do not mix their
addresses with the runtime addresses here. Their 9930 7.1.0.1066 specimen was
not available locally and is not being silently relabeled as this 9900 build.

## Resolving the indirect hash/authentication tables

Two native-data initialization records expose tables previously absent from a
flat boot-code import:

| File record offset | Destination | Payload length | Operation | Payload file offset |
|---|---|---:|---|---|
| 0x680396 | 0x4660519c | 8 | 0x20 | 0x6803a2 |
| 0x6803b6 | 0x466051b0 | 52 | 0x20 | 0x6803c2 |
| 0x680402 | 0x466051f0 | 156 | 0x20 | 0x68040e |

These are recovered static initialization payloads, not live RAM captures.

| Table | Runtime address | Relevant resolution |
|---|---|---|
| Default download methods | 0x4660519c | slot +0 → 0x40004de4; slot +4 → 0x40004de0 |
| Hash methods | 0x466051b4 | slot +0x10 → 0x400042d4 |
| Authentication methods | 0x466051c8 | slot +4 → 0x40004400 |
| Base ELF loader methods | 0x4660523c | field getters at slots +0x18…+0x34 |

At **0x400042d4**, the complete function is `mov r0,#0x14; bx lr`.
It returns a 20-byte digest size. The secure ELF loader uses this result to
advance hash-entry pointers. The corresponding indirect call described as
verification in sessions 28/30 should not, by itself, be treated as a signature
verification call. Mapping the authentication table separately yields the
following concrete path.

## Authentication path and policy provenance

All addresses in this section belong to the **9900 7.1.0.342** specimen.

```text
0x4000412c  boot_authenticate_image_get_entry
  -> authentication method table, slot +4
0x40004400  boot_authenticate_image
  -> 0x400084b0 pbl_get_authentication_policy
       -> *(uint32_t *)0x46634264
  -> 0x40004340 boot_authenticate_certificate_chain
       -> 0x4000a630 certificate_chain_parse_verify_and_anchor
       -> 0x4000a288 certificate_rsa_signature_check
  -> 0x4000a8c8 image_digest_rsa_signature_check
```

When the policy accessor returns zero, the image-authentication method returns
success without entering its certificate/signature branch. A nonzero policy
enters that branch and uses the PBL trust-data accessors. This alone does not
show that the image controls the policy or that this retained loader path is
the production reset-time secure-boot boundary.

**What initializes the storage:** a load-data record starting at SFI file
offset **0x68f91a** has destination **0x46631b80**, length **0x4000**, and
operation **0x21**. Its span includes the whole policy state. The record is
consistent with the zero-fill records elsewhere in the same initialization
stream. This establishes an initialization-recipe candidate for the storage,
not the handoff that establishes its eventual runtime value. A later pass
identified the whole-state copy initializer described below.

**What the code search established:**

- The complete SFI contains the exact state-base word `0x46634248` once, at
  file 0x8688/runtime 0x40008674, and no exact `0x46634264` literal.
- The first pass found twelve decoded references, all readers/dispatchers.
  **That list was incomplete.** A raw PC-relative-load scan exposed seventeen
  ARM references, including the previously undecoded copy initializer at
  0x400085a4. The load at 0x400085b8 supplies the destination for a whole-state
  copy. This corrects the earlier absence-of-writer observation.
- A scan for ARM/Thumb `MOVT #0x4663` across the complete SFI found no validated
  address-construction sequence for this state. Two ARM-pattern matches are
  bytes in `RecvDSMChain` strings, not evidence of instructions.
- Startup Thumb targets reached from the initial entry were decoded and saved
  in Ghidra. This removes an initial import gap but did not identify the policy
  writer. The startup code also branches through fixed address `0xfffe6a0c`.
  A later initialization-record pass recovered its code from the SFI and
  resolved its indirect callback, as documented below. The earlier description
  of this address as unavailable external code is superseded.

**Still unresolved:** the copy initializer's caller, its input, whether that input
comes from an earlier trusted boot stage, and whether a production boot path
actually reaches this method with zero policy. Do not equate the static
zero-fill recipe with an available bypass. Literal/address-construction scans
also do not exclude writes through aliases or bulk copies.

### Confirmed PBL state-copy initializer

**0x400085a4**, named `pbl_copy_shared_state`, has this reconstructed contract:

```c
// Structural pseudocode; source is the incoming ARM r0.
uint32_t pbl_copy_shared_state(const BbPblSharedState *source)
{
    if (source == NULL)
        return 0;
    copy_bytes_forward_word_aligned((void *)0x46634248, source, 0x58);
    return 1;
}
```

The copy call at **0x400085bc** passes destination in r0, source in r1, and
length 0x58 in r2. The target at **0x400e3ba0** was decoded and confirmed as a
forward byte-counted copy using word groups and smaller tails. For this length,
the transfers cover 32 + 32 + 16 + 8 bytes. It is not assigned a conventional
`memcpy` return contract, overlap guarantee, or arbitrary-alignment guarantee.

Thus `*(uint32_t *)0x46634264` is overwritten by the word at **source+0x1c**.
The same operation copies service pointers, root-trust metadata, and hardware-ID
fields. It checks source for null; its caller must supply the structure's
meaning and provenance. This is evidence of a writer implementation, not
evidence that an untrusted caller can invoke it.

| State offset | Runtime address | Observed use |
|---|---|---|
| +0x04 | 0x4663424c | Service-table pointer used for indirect callbacks |
| +0x08 | 0x46634250 | Pointer returned by an accessor; boot-information consumer |
| +0x18 | 0x46634260 | Pointer returned by one accessor and dereferenced by another |
| +0x1c | 0x46634264 | Authentication policy |
| +0x28 | 0x46634270 | Root-trust data pointer |
| +0x2c | 0x46634274 | Root-trust data length |
| +0x30 | 0x46634278 | Root-trust format |
| +0x40 | 0x46634288 | 64-bit hardware ID, loaded with LDRD |
| +0x48 | 0x46634290 | Another pointer-valued accessor; object meaning unresolved |

In the initializer's stack frame, `STMDB sp!, {r4,lr}` reserves eight bytes:
saved r4 is at current SP+0 and the return address at SP+4. No stack arguments
are consumed. The copy helper has its own separate eight-byte saved-register
frame. These are stack slots, not image-header fields.

The bounded raw ARM/Thumb direct-branch scan over SFI offsets
**[0x14,0x188ccc)** found no candidate targeting 0x400085a4. An exact 32-bit
pointer search over the entire SFI also found no stored 0x400085a4. The newly
decoded Ghidra listing has no incoming code reference to that entry. None of
these checks excludes a computed call, another mapped component, an external
stage, or a runtime-patched interface. The initializer's caller remains the
next missing link; calling this routine unused would exceed the evidence.

The structure and field offsets are saved in Ghidra as `BbPblSharedState` and
in `tools/firmware-layouts/vdmkenny-session01-pbl.h`. These addresses identify
RAM state, not UART, timer, or interrupt-controller registers. Peripheral
names have not been attached to unrelated MMIO addresses without supporting
evidence.

### Source-buffer follow-up: indirect references and recovered startup code

**Result:** the supplier of `pbl_copy_shared_state`'s source buffer is still
unidentified. This pass resolved another startup indirect call and expanded
the address/table searches; it did not manufacture a caller from a raw match.

The entry and every halfword address through **[0x400085a4,0x400085c8)** have
no incoming reference in the inspected Ghidra program. A whole-SFI search for
each ARM-aligned entry/interior address, both even and with bit zero set,
found no exact stored pointer. The raw initial-image scan was extended to
file offsets **[0x14,0x680384)**, ending at the initialization-stream marker.
It checks ARM B/BL/BLX and Thumb BL/BLX encodings, PC-relative address construction,
MOVW low halves, and word-relative pointer candidates. The span includes data;
raw matches are not automatically instructions.

No branch, ADR, or word-relative candidate targeted the initializer range.
Two raw MOVW patterns supplied low halves 0x85c7 and 0x85b5, at file offsets
0x1307f0 and 0x5d3070. Neither constructs the initializer's low half 0x85a4;
the first also encodes destination register PC, and its address has no decoded
instruction/function in the inspected Ghidra listing. Neither is promoted to
a caller. Arbitrary multi-instruction arithmetic and runtime-written tables
are not exhaustively excluded by these checks.

The initialization records have aligned destination/length/operation fields
and variable padding; the preceding `ffff` in earlier examples is not a
universal two-byte record header. Parsing the leading **2,172 FF-padded records**
from address-fields file offset 0x68038c recovers additional payloads. This
bounded parser stops at **0x691694**, where the padding convention changes;
it is not a complete SFI parser. Searches of those recovered copy payloads
found no absolute or word-relative pointer into the initializer range.

Three recovered records close the earlier high-address startup gap:

| Address-fields file offset | Destination | Length | Operation | Payload offset |
|---|---|---:|---|---|
| 0x690c00 | 0xfffe6100 | 0x8f4 | 0x20 | 0x690c0a |
| 0x691500 | 0xfffe69f4 | 0x18 | 0x21 | zero-fill recipe |
| 0x69150c | 0xfffe6a0c | 0x17c | 0x20 | 0x691516 |

These are SFI-supplied code/data records, not a captured boot ROM. The two code
payloads are now mapped and decoded in Ghidra. The mutable saved-state area is
mapped as uninitialized analysis storage with its recipe documented.

```text
0x400000f4 loads r0 = 0xfffe6101 from literal 0x40000140
0x400000f8 calls 0x40000148
  -> 0x40000148 jumps through literal 0x4000014c to 0xfffe6a0c
  -> 0xfffe6a0c startup_call_with_temporary_mode_stacks
     -> BLX r0 at 0xfffe6a80
     -> Thumb 0xfffe6100 startup_high_address_hardware_setup
```

The wrapper saves CPSR and banked FIQ/IRQ/ABT/UND/SVC stack pointers, selects
temporary stacks, invokes the supplied callback, then restores the stack
pointers and CPSR control field. For this concrete caller, r0 is a **code
pointer**, not an identified PBL state-buffer pointer.

The selected Thumb callback programs/polls register groups at A860xxxx and
A870xxxx and invokes local helper 0xfffe61da. Its two ARM veneers resolve
through stored literals:

| Veneer | Literal pointer | Resolved Thumb target | Observed call context |
|---|---|---|---|
| 0xfffe69b4 | 0x400159d9 at 0xfffe69b8 | 0x400159d8 | Runtime-flag helper |
| 0xfffe69bc | 0x400144fd at 0xfffe69c0 | 0x400144fc | Arguments (3,1,0,0), then (3,2,0,0) |

The platform-operation dispatcher at 0x400144fc was decoded to confirm those
argument-controlled paths. Its entire transitive call graph has not been
exhaustively proved. None of the resolved edges above identifies a call to
`pbl_copy_shared_state` or the origin of its r0 argument.

The other inspected indirect-dispatch candidates are now explicit:

- OSBL initialization list **0x46605200**, called with context **0x4661db94**:
  eight recovered callbacks followed by null; no PBL initializer entry.
- First-download list **0x466051f0**: targets 0x40004ee4, 0x40004f60, and
  0x40004f30, followed by null; no PBL initializer entry. The first initializes
  a different state object at 0x46605344.
- Default download interface slot zero: already resolved to 0x40004de4, then
  the native command loop. Its setup does not establish a source-buffer handoff.
- PBL service-table calls obtain their table from **state+4**. The table's
  runtime contents are not known. Assigning one of those slots to the state
  initializer would be speculation, and would not establish the source's trust.

The pre-list helper at **0x40016436** was also decoded: it writes zero to
AB800300/304/308/30c/314 and AB800354/358/35c/360/368. It does not build the PBL
source structure in that routine. Function names, callback-list data types,
the resolved high-address targets, and these scope limits are saved in Ghidra.

### Hardware-register arithmetic in the startup callback

The nearby callback at **0x40004b8c** is named
`osbl_initialize_hardware_and_callbacks`, consistent with its `osbl_hw_init.c`
source-name string. Its directly observed register operations are:

```c
// MMIO32 denotes a volatile 32-bit access. Peripheral identities remain unknown.
MMIO32(0xa0000000) = 1;
// Several hardware-setup helper calls occur here.
MMIO32(0xab8000ec) = 0x0d;
MMIO32(0xa0000004) = MMIO32(0xa0000004) | 0x80;
MMIO32(0xa0000000) = (MMIO32(0xa0000000) & ~0x0cU) | 0x04;
```

The first address expression is formed as r4=0xa0000000,
r1=r4+0x0b800000, then `[r1+0xec]`. The final expression replaces bits [3:2]
with binary 01 while preserving the other read-back bits. These instructions
do not establish UART, timer, or interrupt-controller identities. The callback
saves r4/r5/r6/LR at current SP+0/+4/+8/+12, respectively; its input context
is retained in r5 and forwarded to a subsequent callback list.

## Program-header getter boundary and indirect callers

The layout reconstructed in `tools/firmware-layouts/vdmkenny-session01-loader.h`
has an inline table of **0x44c (1,100)** ELF32 program headers:

```text
ctx+0x0028  ELF header, size 0x34
ctx+0x005c  program_headers[0x44c], entries of size 0x20
ctx+0x89dc  read_segment_callback
ctx+0x89e0  secure-loader backend
ctx+0x89e4  secure-loader flags
ctx+0x89e8  hash-segment header pointer
ctx+0x89ec  secure-loader error status
ctx+0x89f0  hash-entry pointer array
```

`elf_get_program_header_word` at **0x40006c0c** rejects `index > e_phnum`, then
reads `ctx + 0x5c + index*0x20 + field_index*4`. Equality is accepted. At the
maximum permitted count, equality reaches the callback and derived-state words
after the allocated table. For smaller counts it crosses the populated logical
array but may remain inside the reserved array capacity.

The eight wrappers at **0x40006c84…0x40006cbc**, spaced eight bytes apart, set
the field number then tail-branch to the shared getter. Recovered vtable slots
**+0x18…+0x34** reference them. The recovered references to those wrapper
entries establish table exposure; they do not establish an untrusted caller.
Slot +0x14 is a different method, `elf_get_header_pointer` at 0x40006bc0,
which returns the ELF header at ctx+0x28. The shared field-word accessor itself
is reached by the eight wrappers, not by slot +0x14.

The concrete loader-interface paths traced so far are:

| Consumer | Methods used | Index consequence |
|---|---|---|
| `osbl_copy_program_headers_to_boot_info`, 0x400082d0 | +0x10 obtains count; +0x38 obtains the whole table; copies count*0x20 bytes | Does not call the weak field getters |
| `secure_elf_load_hash_segment_candidate`, 0x40007164 | +8 searches for a matching segment; +0 loads the selected segment | Search at 0x40006b2c iterates below count; load method at 0x40006988 rejects index>=count |

The search returns `0xfffffffe` on no match; its caller checks that sentinel
before loading. Some error-handler callbacks are indirect, so their no-return
behavior should be independently confirmed when auditing failure paths.

**Result:** the getter has a confirmed weak boundary check; the inspected
loader consumers do not demonstrate a route to it with index==count.
Reachability through other indirect consumers remains open. A complete
call-graph proof must resolve object provenance and index ranges, not simply
match a vtable offset shared by unrelated interfaces.

## Focused continuation: a concrete download authentication caller

The authentication wrapper is now connected to an actual native download-command
dispatcher. Raw branch candidates were checked against decoded instructions;
the raw scan alone was not treated as a call graph. This closes the earlier
gap between the authentication implementation and a command consumer.

The recovered **default-interface** path is:

```text
0x400ca9e8  runtime_osbl_startup_bridge (Thumb)
  -- BLX at 0x400cab40 --> 0x400048dc osbl_initialize_and_run_callbacks
  -> callback list at 0x46605200, context 0x4661db94
     -> 0x40004fe0 osbl_initialize_boot_interfaces
        -> if absent, register default download interface at 0x40004160
     -> 0x400040d8 osbl_maybe_enter_download (conditional)
        -> 0x40004068 osbl_dispatch_download_interface
           -> registered interface slot 0
           -> default table 0x4660519c: 0x40004de4
              -> 0x40006254 native_download_initialize_and_loop
                 -- tail branch at 0x400062a8 --> 0x40005ef4
                    native_download_command_loop
                    -- call at 0x40006080 --> 0x4000412c
                       boot_authenticate_image_get_entry
```

The static table comes from the additional initialization record listed above.
Registration at 0x40004160 builds the object at 0x466051a4 and installs its
methods pointer to 0x4660519c. Registration is conditional on no earlier
implementation being present. The conditional boot/download entry and physical
transport availability have not been demonstrated on a device.

In command 5, the dispatcher checks frame length and session state, derives an
image-header pointer from the frame, and calls the authentication wrapper.
A zero result takes an error response. A nonzero result reaches the Thumb
routine **0x400e6c8c**, which preserves the entry in r7, calls preparation
functions, then executes `BX r7` at **0x400e6c9a**. Consequently, authentication
is on this statically recovered path to image execution. Whether its policy
requires signatures still depends on the unresolved PBL state.

The session-state bytes at **0x46605235** are a different object from the PBL
authentication-policy word at **0x46634264**. Download initialization writes
session bytes +1, +2, and +3; a separate command controls the session gate.
Those operations are not evidence of a write to the signing policy. The
inspected interface/setup callbacks did not establish a call to the newly
identified state-copy initializer.

The Thumb startup bridge copies selected fields between structures reached
through **0x40000028** and **0x49ad0028**. The static pointer values are
**0x40000150** and **0x49ad00e0**, respectively. The descriptors at SFI offsets
**0x164** and **0x1cb519e** contain `ec_agent`, build-date/time strings, and
`RIM BlackBerry Device`. These observations support component-metadata
synchronization, not a demonstrated PBL-policy handoff. Runtime replacement
of those pointer slots has not been excluded. The source/trust boundary of
the policy remains unresolved; the download call
chain does not demonstrate the production reset-time secure-boot boundary.

### Getter follow-up

An additional concrete caller, **0x40004fa8**
(`osbl_publish_loader_headers`), reads the loader object from context+0x0c and
tail-calls **0x400082d0** at **0x40004fdc**. This extends the known whole-table
consumer path; it still uses the count and complete-array methods, not the weak
field getters. Rechecking the getter entry references did not establish a new
caller supplying index==count. This is a bounded negative finding, not proof
that all indirect consumers in the firmware are safe.

The new functions, corrected Thumb decoding, recovered download method table,
and confidence limits are saved in Ghidra. The continuation remains part of
**vdmkenny session 1**, not a new upstream session number.

## Later-release comparison and remaining-component inspection

**Outcome:** the 7.1.0.1033 comparison does not supply the missing caller or
source buffer. The relevant authentication routines retain the same behavior.
The only new raw initializer-pointer match was rejected after correctly mapped
Thumb decoding. This is additional negative evidence, not proof that the
initializer is unused or that runtime policy can be changed.

The additional package is
`9900M_PBr7.1.0_rel2807_PL5.1.0.692_A7.1.0.1033_Wind.exe`, obtained from
[the archived Wind release directory](https://archive.lunar-project.org/BlackBerry%20OS/Firmwares/Generic%20Firmwares/BlackBerry%C2%AE%20Bold%E2%84%A2%209900%20Smartphone/BlackBerry%20Handheld%20Software%20v7.1.0.2807%20%28Multilanguage%29/).
Installer SHA-256:
`4f68dd201def6f3f5c648ce166e7e0e5ff713c79f55f97cb777b8aafa8b85adb`.
The MSI was recovered through a separate research Wine prefix, then the SFI
and platform metadata were extracted from its cabinet. No device was connected.

### Authentication comparison

| Routine | 7.1.0.342 address | 7.1.0.1033 address | Verified comparison |
|---|---|---|---|
| Entry-returning authentication wrapper | 0x4000412c | 0x40004158 | All 52 bytes identical |
| Image-authentication method | 0x40004400 | 0x4000442c | All 156 bytes identical |
| Policy getter | 0x400084b0 | 0x400084dc | All 12 bytes identical |
| Whole-state copy initializer | 0x400085a4 | 0x400085d0 | 34/36 bytes identical; difference is the copy-helper BL displacement |

Ghidra decoding confirms that the later initializer still copies **0x58 bytes**
to **0x46634248** and that policy remains at **0x46634264**. Its copy helper is
now **0x400e4198**, compared with **0x400e3ba0** in 7.1.0.342. Both helpers were
decoded as forward copies. The image-authentication method retains its
zero-policy success branch and nonzero-policy authentication branch.

Raw ARM branch and Thumb BL/BLX scans of each initial image, bounded by its
initialization-stream marker, produced no direct candidate to the respective
initializer. Neither reviewed Ghidra program has an incoming reference to its
initializer entry. These checks do not resolve arbitrary computed calls.

The later SFI contains one exact `0x400085d0` byte sequence, at file
**0x13f8391**. Its load record maps it to **0x4dd38f83**. Ghidra establishes
that it crosses three Thumb instructions in a function at **0x4dd38f6c**:

```text
4dd38f82  03 d0    beq  0x4dd38f8c
4dd38f84  85 00    lsls r5,r0,#2
4dd38f86  40 1c    adds r0,r0,#1
             d0 85 00 40  -> apparent little-endian 0x400085d0
```

That routine collects enabled entries from 32 records, stride 0x5c and flag
offset 0x11. It is named `collect_enabled_entries_candidate_review`; it is
not recorded as a PBL caller. The rejection and the mapped context are saved.

### Reconstructed native components

Continuing past FF-only alignment padding, the supported record walk accepts
both zero and FF padding and recovers **5,636 records** in 7.1.0.342 and
**5,629 records** in 7.1.0.1033 before an unsupported operation. This recovers
the second native component at **0x49ad0000** from many separate load records:

| Release | Adjacent records | Reconstructed bytes | Mapped end, exclusive |
|---|---:|---:|---|
| 7.1.0.342 | 1,346 | 21,589,616 | 0x4af66e70 |
| 7.1.0.1033 | 1,348 | 21,618,288 | 0x4af6de70 |

The reconstructed ranges have no gaps or overlaps in their accepted records.
Operation-0x21 areas are represented by their static zero-fill recipe, not
claimed as live memory contents. The component entry at **0x49ad002c** was
decoded in both programs and named `secondary_native_startup`.

**Mapping correction:** this component is chunked in the SFI. A single
`load_base + file_offset - component_file_start` formula is invalid after a
record boundary. Each copy payload must map to its record's destination.
The raw pointer coincidence above was evaluated using that record-aware mapping.

The earlier supported walk stopped at operation **0x8020** (resolved in the
container-terminal continuation below):

- 7.1.0.342: file 0x3135bf0, declared destination 0x4af66e70, length 0x1b18.
- 7.1.0.1033: file 0x31271bc, declared destination 0x4af6de70, length 0x1de8.

At that stage, this operation's payload semantics had not been established.
The initial reconstruction excluded it. The continuation below resolves the
flag and replaces that incomplete mapping. Neither recovered
second-native range contains the exact initializer pointer or the searched
`boot_pbl`, `pbl_`, or `boot_auth` markers. Absence of these markers is only
triage evidence; it is not a complete indirect-call analysis.

### Embedded ELF inventory

All four embedded ELF components were extracted and their ELF/program-header
bounds checked in **both** releases. They were imported as eight separate
programs under the Ghidra project's `ghidra-import` folder, with SHA-256-checked
review bookmarks and entry labels.

| Container name | 342 size | 1033 size | PT_LOAD virtual address |
|---|---:|---:|---|
| NFC_java.elf | 591,260 | 590,924 | 0x2000 |
| OlympiaWebKit.elf | 5,284,552 | 5,288,648 | 0x2000 |
| OlympiaWebKitLDLL.ldll | 8,053,444 | 8,057,540 | 0x630000 |
| SaaS.elf | 3,613,384 | 3,617,480 | 0x2000 |

These components use their ELF segment mapping rather than the main boot
image's 0x40000000 mapping. Their program-header tables are near their file
ends, so the earlier boot ELF loader's `e_phoff==0x34` assumption must not be
applied to this inventory. No exact initializer pointer or searched PBL marker
was found in these files. Their section inventories provide no conventional
symbol table to resolve a missing caller by name. Ghidra reported an auxiliary
PT_NOTE address warning; this pass does not claim a complete reconstruction of
the RIM module ABI, runtime relocations, or transitive call graph.

Hashes, segment tables, raw candidates, supported-record limits, and function
byte comparisons are reproduced by `tools/vdmkenny_compare_releases.py` and
recorded in the host-local `release-comparison.json` artifact. The remaining
question is still the runtime source of the copied policy, not a newly located
static handoff.

## Container terminal flags and recovered tail — continuation of vdmkenny session 1

This follow-up supersedes the earlier `0x8020` exclusion above. The previous
boundary was a conservative parser limit, not a separate unknown compression
format. The record's last-bit meaning is now supported by decoded firmware,
exact outer stream lengths, and complete reconstruction of a nested stream in
both releases.

### Decoder and flag semantics

The secondary startup wrappers load the stream pointer from descriptor
`0x49ad00e0 + 0xd0` and tail-call a shared Thumb decoder:

| Function | 7.1.0.342 | 7.1.0.1033 |
|---|---|---|
| `secondary_apply_init_phase10` | 0x49d7fd56 | 0x49d8319e |
| `secondary_apply_init_phase20` | 0x49d7fd68 | 0x49d831b0 |
| `apply_initialization_record_stream` | 0x49ee1f84 | 0x49ee6544 |
| Test terminal flag after processing | 0x49ee215c | 0x49ee671c |

The decoder takes `r0 = required_flags`, `r1 = stream_header`. It reads the
stream byte length at header+4 and records starting at header+8. Each plain
record has a ten-byte header: destination `u32`, length `u32`, flags `u16`.
The parser uses the fields as a bitmask, not an enumeration of unrelated opcodes:

- Bit 0 selects zero-fill; clear selects a copy from record+10.
- The required mask must be present in the flags. The wrappers request 0x10
  and 0x20; all records in the inspected nested streams select phase 0x20.
- Bit 0x8000 terminates **after** the record is processed. Thus `0x8020`
  means final ordinary copy and `0x8021` means final zero-fill.
- Bit 0x400 selects a separate compressed-group path. It is independent of
  the terminal bit. Bits 0x100, 0x800, and 0x4000 also affect processing;
  the reconstruction helper deliberately rejects those unimplemented combinations.

For the observed plain subset, the relevant logic is:

```c
flags = read_le16(record + 8);
if ((required_flags & ~flags) == 0) {
    if (flags & 1)
        zero_fill(destination, length);
    else
        copy_bytes(destination, record + 10, length);
}
if (flags & 0x8000)
    return;
offset = align_up(offset + 10 + ((flags & 1) ? 0 : length), 4);
```

This is a simplified reconstruction of the observed subset, not a replacement
for the full decoder's filtering, grouped decompression, and error handling.
The firmware checks for the last flag before computing a next record. Our
host parser additionally requires the aligned terminal end to match the
header's declared boundary; both specimens satisfy that check.

In the decoder's frame after its prologue, SP+0x2c holds the record-stream
base, SP+0x30 the stream length, SP+0x34 the saved required mask, and SP+0x38
the saved header argument. The incoming source for this decoder is therefore
resolved to the component descriptor; this is a different data flow from the
unresolved `pbl_copy_shared_state(source)` argument.

The decoder named here is the secondary component's runtime consumer. We have
not identified the separate consumer that installs the outer container. Applying
the same plain-record interpretation to that container is independently checked
by its length, contiguous destination ranges, and the nested stream reconstruction.

### Why the first tail bytes looked like another record

The secondary component contains its own initialization stream, which is split
across the outer copy records. At the old cuto ff, **eight bytes of a nested
record header were already in the previous outer payload**. The first two
bytes of the final `0x8020` payload complete that header with flags `0x0021`.
They are followed by nested padding and the next nested record. They must not
be interpreted as sibling outer records or aligned using their SFI offsets.

| Verified boundary | 342 | 1033 |
|---|---|---|
| Final outer record file offset | 0x3135bf0 | 0x31271bc |
| Final outer copy destination | 0x4af66e70 | 0x4af6de70 |
| Final outer copy size | 0x1b18 | 0x1de8 |
| Declared outer stream end, file exclusive | 0x3137714 | 0x3128fb0 |
| Outer record count including terminal | 5,637 | 5,630 |
| Complete secondary mapping, exclusive end | 0x4af68988 | 0x4af6fc58 |
| Nested stream marker | 0x4af03a68 | 0x4af0aa68 |
| Nested stream end, exclusive | 0x4af68758 | 0x4af6fa28 |
| Nested record count | 8,752 | 8,780 |

Both nested streams finish with a `0x8021` zero-fill of 0x4000 bytes at
0x49a5b000. The trailing 0x230 bytes after each nested stream are byte-identical
metadata/padding, including tag-shaped values. This pass preserves those bytes;
it does not assign them unverified signature-verification behavior.

### Inspection for the policy handoff

The formerly excluded bytes intersect 525 nested records in 342 and 585 in
1033 (including the header split at the boundary). Respectively, 522 and 582
are zero-fill records. The remaining three are copies whose **87 payload
bytes are identical across both releases**:

| Destination | Size | Observed content |
|---|---|---|
| 0x4ff00000 | 0x51 | Small numeric data block; purpose not established |
| 0x4ff02464 | 4 | Little-endian value 0x55555575 |
| 0x49a3c000 | 2 | `ff ff` |

No nested destination range overlaps the 0x58-byte PBL shared state at
0x46634248. No exact ARM/Thumb initializer address, state-base pointer,
policy-field pointer, or searched PBL marker occurs in either recovered tail.
This removes the specific excluded-tail gap from the investigation; it does
**not** prove absence of a dynamically constructed or indirect policy handoff.
No signature-verification bypass or new reachable vulnerability was established.

The Ghidra projects now contain the completed secondary mapping, the three
small initialized data blocks (explicitly marked static recipes), a
`BbInitRecordFlags` bitmask type, ten-byte `BbPlainInitRecordHeader`,
`BbInitStreamHeader`, the decoder prototype, separate phase wrappers, and
labels/comments at the split header and terminal record. Earlier exploratory
wrapper bodies were corrected so they no longer absorb the shared decoder.
The original PBL initializer comment records the remaining source-buffer gap.

`tools/vdmkenny_sfi_records.py` reproduces bounded parsing and nested-tail
inspection. `tools/vdmkenny_compare_releases.py` now includes these results,
full component hashes, the 87 payload bytes, and trailer hashes in its JSON.
`tools/ghidra/VdmkennySession1ContainerFlags.java` reapplies the new names,
types, data, and provenance comments after `VdmkennySession1ReleaseComparison`.
Both reject unexpected specimens or mismatched mapped bytes. The original
partial reconstruction sizes/hashes above remain historical; the current JSON
records the complete reconstructed components.

The next useful policy evidence remains an actual supplier of the source
buffer passed to `pbl_copy_shared_state`, particularly a caller outside the
mapped OSBL code or a runtime service-table edge. More scanning of this now
accounted-for tail is unlikely to resolve that provenance by itself.

## Runtime service-table trace — vdmkenny session 1 continuation

**Result:** no supplier of `pbl_copy_shared_state(source)` established. The
reviewed service wrappers consume `shared_state+4`; they cannot explain its
initial population by themselves. This is static analysis, not an observed
runtime trace.

### Confirmed service edges and ABI corrections

All five reviewed accessor/wrapper bodies are byte-identical in the two 9900
releases at addresses shifted by +0x2c. Their incoming table remains a runtime
value; no concrete address for any of its callback targets was recovered.

| 342 / 1033 wrapper | Slot | Observed call contract |
|---|---|---|
| 40008450 / 4000847c | getter | Returns state+4 in r0 when nonnull; previously incorrectly typed void |
| 40008478 / 400084a4 | +14 | Restores frame and branches through slot; r0 contains target address, target ABI unresolved |
| 400085f8 / 40008624 | +08 | Eight outgoing words: in0,in1,trust-format,trust-pointer,trust-length,0,0,in2; raw service return preserved |
| 400086a0 / 400086cc | +0c | Eleven forwarded words, provided unsigned arg9 <= 0x200; result normalized to 0/1 |
| 4000872c / 40008758 | +00 | Two callback pointers; wrapper returns 1 after the indirect call |

The slot+0x0c prologue consumes 0x50 bytes: saved r0-r3 begin at SP+0x1c;
original stack arguments begin at SP+0x50. Outgoing arguments 4..10 occupy
SP+0..SP+0x18. The apparent twelfth argument was the adjacent saved r0, not an
additional forwarded argument. The saved Ghidra function-pointer type now
produces the correct eleven-argument call. Slot+8 similarly uses only three
incoming arguments, despite the earlier decompiler's four-argument/void guess.

### Slot zero's caller supplies error callbacks

`osbl_copy_boot_metadata_and_submit_error_callbacks` at 400053d0 / 400053fc
copies three metadata blocks (0x3c, 0x18, 0x14 bytes), redirects context
pointers, then calls the slot-zero wrapper at 40005494 / 400054c0. At that call:

- r0 = 40005368 / 40005394, `osbl_error_callback_direct`: forwards r0-r2 to
  the local error interface stored at 466051dc.
- r1 = 40005374 / 400053a0, `osbl_error_callback_record`: adapts a three-word
  error record into that same interface.

These are code pointers, not the 0x58-byte PBL source buffer. The wrapper reads
an existing service table before submitting them. The target's registration
implementation remains unknown; the descriptive registration meaning is inferred
from these callback arguments. No callback path into the state initializer was found.

No incoming direct branch to the metadata-setup function or literal pointer to
it was found in the specified scan. That does not prove it is dead code or
exclude externally supplied/computed calls. Neither it nor the service wrappers
has been connected to the default download callback path.

### Candidate checks and limits

`vdmkenny_service_audit.py` hash-checks both complete SFIs, scans direct ARM/
Thumb branch encodings in each initial native prefix through its initialization
stream marker, and searches entire SFIs for exact wrapper/initializer pointers.
It also finds 17 ARM literal loads of the shared-state base in each release.
These are bounded pattern checks, not exhaustive alias or indirect-call analysis.

- Both releases contain the expected metadata-setup -> slot-zero wrapper call.
- The only extra raw direct pattern in 1033, 405afa5c -> 4000847c, is
  **deprioritized as an unvalidated coincidence**, not accepted as a caller.
  Its bytes match 342 at 405ab1a0 inside a 0xa1edd-byte unchanged region.
  In 342 the same branch encoding targets 40003bc0, the literal used by the
  veneer at 40003bb4, rather than the service getter. No executable entry
  provenance was established. Ghidra retains the context as data and removes
  the speculative branch cross-reference. This does not prove arbitrary
  runtime execution of the bytes impossible.
- The apparent 342 service+8 pointers at 4a0857ff and 4a085a37 overlap Thumb
  `ldrb.w` and following `cmp` instruction bytes. They are not pointer-table
  entries in the decoded context.
- The apparent 1033 slot-zero pointer at 4d7e4fa7 crosses `ldr`, `lsls`, and
  `adds` instructions; the initializer coincidence at 4dd38f83 was already
  rejected in the prior comparison. Two additional 342 embedded-ELF raw
  service+8 matches remain unvalidated patterns, not accepted callers.
- The static outer zero-fill record still covers the shared state. It neither
  supplies runtime table contents nor proves runtime policy is zero.

Saved in both Ghidra programs: `BbPblServicesObservedPrefix`, callback
function-pointer types, `BbPblErrorRecord`, corrected getter and wrapper
prototypes, callback names, argument-site comments, and the remaining provenance
gap on the state initializer. The fixed-width C layout records the observed
0x18-byte table prefix; it does not claim to describe the full table.

Reproduction: `tools/vdmkenny_service_audit.py <342.sfi> <1033.sfi>`;
`tools/ghidra/VdmkennySession1Services.java <full.sfi> <evidence.txt>` after
prior session helpers. `VdmkennySession1ServiceCandidates.java` records the
1033 candidate context. Host artifacts: `service-table-audit.json`,
`service-table-342.txt`, `service-table-1033.txt`, and
`service-candidates-1033.txt`.

## Metadata reachability and signature-to-execution boundary

**Outcome:** no accepted caller/source-buffer supplier for metadata setup or
`pbl_copy_shared_state`. The native download authentication/transfer boundary is
now typed and traced through its final CPU-state preparation. Coverage does not
establish the BootROM's own verification path or live production-device policy.

### Metadata setup: additional leads closed

The new bounded audit scans each initial native prefix for direct branches,
ARM/Thumb ADR, ARM PC-relative words, and MOVW low-half constructions of
400053d0 (342) / 400053fc (1033). No accepted construction or new caller was
found. In 342, candidates at 4021f6a0 and 4021fa6c pair with MOVT 0x4050:
**both construct 405053d0, not 400053d0**. Both sites are annotated as rejected leads in Ghidra.
No corresponding low-half candidate was found in 1033. This scan does not
exclude arbitrary multi-instruction arithmetic or externally supplied pointers.

The setup routine still reads an existing context and service table before
copying metadata and submitting error callbacks. It has not been connected to
the default callback path or to the shared-state initializer.

### Native download authentication input and checked spans

On the previously decoded command-5 path, packet length/session-state checks
precede decoding the requested header address and calling the authentication
wrapper. This header pointer and the PBL initializer's source pointer are
separate unresolved/provenance questions; no call linking them was found.

The recovered `BbBootSignedImageHeader` is 0x28 bytes:

| Offset | Observed use |
|---|---|
| +00,+04,+08,+10 | Meaning not assigned in this pass; included in header hash |
| +0c | Both payload-start address supplied to verifier and returned entry address |
| +14 | Payload length; must be nonzero on the policy-enabled path |
| +18,+1c | Signature pointer and byte length |
| +20,+24 | Certificate-chain pointer and byte length |

For nonzero policy, `boot_authenticate_image` verifies the chain against the
PBL trust data, obtains a verified certificate context, and passes eleven
word-level arguments to the image verifier. That verifier:

1. Checks signature pointer/length (1..0x200 bytes) and certificate context.
2. Hashes the **entire 0x28-byte header, then the declared payload span**.
3. Mixes the resulting digest with two 8-byte inputs: reversed certificate
   metadata bytes XOR 0x36, then reversed hardware-ID bytes XOR 0x5c, with
   digest operations between stages. This is the observed construction;
   the notes do not label it standard HMAC.
4. Performs RSA arithmetic, block-format checks, and digest comparison before
   returning success. The digest wrapper supports selectors 1/2 with 20/32-byte
   results; invalid selectors return an error.

The typed prototype now identifies header/payload lengths, hardware-ID words,
certificate metadata words, signature pointer/length, and verified certificate.
Decompiler expressions that appear to index before a temporary byte array are
reads from adjacent copied metadata words in the actual stack frame; no
out-of-bounds conclusion is drawn from that rendering.

`boot_authenticate_image_get_entry` returns header+0xc only when the registered
image-auth method returns nonzero. With the default policy-enabled method, the
entry field and bytes starting there participate in the digest. This resolves
the checked-span question at this layer; it does not prove end-to-end memory
range validity, physical-address equivalence, runtime reachability, or policy
provenance. The already documented policy-zero path returns success without
these checks; no control of that policy was established.

### Final handoff and the remaining address-space question

| Site | 342 | 1033 |
|---|---|---|
| Return entry after auth | 4000412c | 40004158 |
| Default image authentication | 40004400 | 4000442c |
| Image digest/RSA verifier | 4000a8c8 | 4000a8f4 |
| Save entry in r7 / prepare / BX r7 | 400e6c8c | 400e728c |
| Translation-control preparation leaf | 400e540c | 400e5a04 |

The transfer routine's 16 instruction bytes match exactly between releases.
Its three literal callbacks resolve to CP15 cache/translation preparation,
not a newly discovered loader or metadata initializer. The reviewed wrappers
and leaves preserve r7 and contain no explicit stores to the payload; their
stack stores preserve registers. This does not exclude changes elsewhere or
concurrent hardware writes.

The last leaf saves CPSR, temporarily masks interrupts, performs cache/TLB
operations, writes **SCTLR=00c56870**, writes a remap-related CP15 register,
then restores CPSR. M[0], C[2], and I[12] are all zero in that constant. The
architectural field meanings are documented in [Arm CMSIS SCTLR documentation](https://arm-software.github.io/CMSIS_5/Core_A/html/group__CMSIS__SCTLR.html).
No peripheral identity is inferred for the additional implementation-specific
register.

**Historical open lead (narrowed by the address-equivalence follow-up below):**
determine the SCTLR/translation table state used during
verification and the physical mapping of the requested header/payload. The
constant written at handoff disables address translation; the prior M bit may
already be clear, or mapping may be identity. Neither was established. Therefore
we have an address-equivalence question, **not a demonstrated aliasing flaw or
signature bypass**. A numeric entry address being authenticated does not alone
settle the translation-state question.

### Static mapping baseline recovered in the same pass

The initial mapping builder at 40015314 / 40015340 consumes twelve 24-byte
records at 400f94f4 / 400f9b14. Descriptor fields are virtual base, physical
base, length, attribute selector, access bits, and domain/disabled selector.
The installer indexes the L1 table using the virtual word and inserts physical
address bits from the second word, confirming their order.

The descriptor bytes match exactly across releases. They include identity
mappings for 00001000..0fffffff, 20000000..2fffffff, and
40000000..4fffffff, plus other device/startup ranges. Two entries are aliases:
c92e6000 -> fffe6000 (0x2000 bytes) and ffff0000 -> 40000000 (0x1000 bytes).
The full twelve-record inventory is in `boot-boundary-audit.json`. Build-table
addresses are 46be4000 (342) and 46be8000 (1033).

OSBL initialization calls the current-table updater for virtual 4fe00000,
length ff000. It reads TTBR0 and uses a callback at 40015088 / 400150b4 that
**only writes descriptor+0xc**, the attribute selector. The range walker
preserves the virtual-to-physical offset when splitting records. This particular
update does not introduce a new address alias.

This narrows the earlier open question: ordinary RAM has a static identity-map
recipe, and the reviewed OSBL update preserves it. The remaining task is to
establish the actual header/entry ranges and live TTBR0/page-table contents at
verification, including later updates. The existence of unrelated startup aliases
is not itself a vulnerability or proof that a signed image executes different bytes.

### Saved/reproducible evidence

- `tools/vdmkenny_boot_boundary_audit.py`: exact-specimen guards, bounded metadata
  address construction, transfer callback/leaf resolution, SCTLR constant/bits.
- `tools/ghidra/VdmkennySession1BootBoundary.java`: both-release names, signed
  header type, eleven-word verifier prototype, digest helpers, transfer callback
  names, and rejected-lead/address-space comments.
- `tools/firmware-layouts/vdmkenny-session01-loader.h`: 0x28-byte native signed
  header with offset assertions; separate from the ELF and SFI representations.
- Host artifacts: `boot-boundary-audit.json`, `boot-boundary-342.txt`, and
  `boot-boundary-1033.txt`. Full mapped Ghidra snapshots refreshed separately.

## Address-equivalence follow-up: pre-download shutdown and CPU hash input

### Result and its scope

The default native-download route **explicitly disables translation before
entering command initialization**, not only after authentication. This changes
the priority of the earlier startup-alias lead. Static control flow supports
matching input/execution addresses for ordinary, aligned entries on this route,
provided translation remains disabled and memory contents/remaps stay stable.
It does not yet prove immutable physical bytes from digest read to first fetch.
No reachable signature bypass or actual mismatching image was demonstrated.

### CPU-state sequence, confirmed in both releases

| Routine | 342 | 1033 |
|---|---|---|
| Install startup table/control | 400f01bc | 400f07bc |
| Clear SCTLR.M | 400f01f0 | 400f07f0 |
| Set SCTLR.M | 400f0200 | 400f0800 |
| Cache/MMU operation dispatcher | 400144fc | 40014528 |
| Reinitialize startup translation/caches | 400e8310 | 400e8910 |
| Default native-download method | 40004de4 | 40004e10 |
| Disable translation and branch | 400e5838 | 400e5e30 |
| Command initialization | 40006254 | 40006280 |

At 400000d0 the initial entry calls the mapping builder. Calls at 400000d4/d8
then install the table and enable translation. The install routine writes
SCTLR `00450278 | 2000 = 00452278`, TTBR0 `46be4018` / `46be8018`,
DACR `fffffff7`, invalidates TLB entries and clears FCSE PID. The following
routine sets M. The install routine does **not** write TTBCR; its inherited
state is not recovered here. Later startup reinitialization repeats installation,
then invokes dispatcher operations 5 and 2 with flags 1f; operation 2 sets M.

The relevant later transition is the default download method. Its literal at
40004e24 / 40004e50 supplies command-initialization address 40006254 /
40006280 to the trampoline. The trampoline:

```c
/* Structural reconstruction; not runnable hardware initialization code. */
entry = r0;                         // retained in r4
MMIO32(0xb8001064) &= 0xfffffffd;    // hardware block identity unresolved
MMIO32(0xb8001068) &= 0xfffffffe;
CPSR_control = 0xd3;
save(r4, r5);                       // temporary 8-byte stack frame
platform_cache_mmu_operation(0x1f, 1, 0x1000, 0);
restore(r4, r5);
SCTLR = SCTLR & ~1u;                // explicit call immediately before branch
branch_exchange(r4);
```

The first mask is produced by arithmetic-shifting `b8001064` right by 29;
the result is `fffffffd`. These are MMIO accesses, but no UART/timer/interrupt
controller identity is assigned without hardware evidence. Dispatcher operation
1 also clears M when flags bit4 is set; the trampoline's second explicit clear
removes ambiguity about the state at its final branch. The ordinary path reaches
command initialization through this branch, rather than relying on the linear
BL following the trampoline call in the original caller.

An old Ghidra function starting at 400e5778 incorrectly absorbed a neighboring
zero-fill routine, literal, and this trampoline. Its copy body is now bounded
at 400e57cb; the literal at 400e5834 is data, and the 88-byte trampoline has
its own function and no-return annotation. The corresponding 1033 offset is
+5f8. This decompiler merge was a dead end for a supposed copy/MMU linkage.

### Header, payload, and saved entry

The reviewed command-5 block decodes its header pointer directly from packet
bytes 1..4 in big-endian order into `[sp+4]`. Authentication is called at
40006080 / 400060ac. Its result replaces the same stack word at
40006088 / 400060b4. After ACK/transport cleanup, 400060b8 / 400060e4 reloads
that saved entry and transfers it. There is no additional header read in that
last command block, nor a software VA-to-PA conversion there.

Within authentication, the header remains a caller-supplied address:

```c
/* Dependencies omitted: certificate verification, IDs and RSA formatting. */
payload = header->payload_and_entry_address; // raw 32-bit value
length  = header->payload_length;
check_image_digest(header, 40, payload, length, ...);
// On success, wrapper re-reads the field; it did not retain a header snapshot:
entry = header->payload_and_entry_address;
```

The payload/length loads occur at 40004484/88 (+2c in 1033). The post-success
entry read is 40004150 / 4000417c. This distinguishes address provenance from
buffer immutability: equality requires the relevant header word to remain stable.
These reviewed bodies do not establish a whole-span address/overlap policy.
The final transfer retains the returned value in r7 and still writes SCTLR
00c56870 before `BX r7`, as previously documented.

### Hash input is read by the CPU

| Routine | 342 | 1033 |
|---|---|---|
| Streaming digest buffer update | 4001bd80 | 4001bda0 |
| Block-processing wrapper | 4001bc38 | 4001bc58 |
| Byte-swap copy of 32-bit words | 4003cd18 | 4003cd8c |
| Feed hash words and wait | 4003d058 | 4003d0cc |

The streaming layer buffers bytes in a 64-byte context area (count at +68)
and forwards full blocks, at most 0x8000 bytes per call. It advances the source
pointer without aligning it down or calling a translation lookup. The block
wrapper reaches the feeder, which byte-loads each four-byte source group through
the byte-swap helper, stages it in a stack word, then writes that word to
**b8300000**. That block's hash role is inferred from the verified call chain.
Status reads at b8300020 poll bit2 before feeding and bit1 for completion;
bit0 is checked for error. No source-pointer DMA descriptor is submitted by
this feeder. It is not proof that unrelated transport DMA is absent.

At feeder entry, seven registers are pushed and 0x14 bytes allocated: relative
to the resulting SP, +0 is the word staging slot and +4..+13 the 16-byte tail
buffer. Length arithmetic is `groups = length >> 4`, `tail = length & 15`,
with `4 * groups` word writes. A generic partial-tail branch exists, but the
reviewed streaming path sends whole 64-byte blocks here; that branch is not
evidence of an image-verification bug. Finalization has not been re-audited in
this pass. The complete feeder and byte-swap bodies match between releases.

### Address agreement versus byte agreement

With M=0 maintained, ordinary CPU source reads and the final instruction fetch
use untranslated addresses. A valid word-aligned ARM entry E therefore has the
same numeric starting address for the hashed payload and first instruction.
This addresses the suspected page-table alias transition on the default route.
It does not establish that all later instructions stay inside the signed span.

For a Thumb interworking address, `BX` derives state from bit0 and starts at
the aligned instruction address, while the digest path preserves the raw word.
That convention must be checked against an actual signed native-download image;
none has been established in this review. The SFI/container headers are not a
substitute for that image format. Architecture reference:
[Arm interworking-address rules](https://support.arm.com/documentation/ddi0406/c/Application-Level-Architecture/The-Instruction-Sets/About-the-instruction-sets/Changing-between-Thumb-state-and-ARM-state?lang=en).

Remaining conditions are concrete: no intervening MMU re-enable or physical
remap, stable header/payload contents, the actual entry alignment convention,
and coherent visibility of the bytes at first fetch. Transport initialization,
receive callbacks, ACK/cleanup and hardware writes are not exhaustively bounded.
The reviewed initialization/cleanup bodies alone provide no whole-runtime proof.

### Other mappings checked and rejected leads

- `mmu_translate_virtual_address` at 400150d8 / 40015104 reconstructs section
  PA as `(descriptor & fff00000) | (VA & fffff)` and page addresses using
  the corresponding 16/12-bit offsets. It is a software lookup, not a writer.
- `mmu_find_virtual_alias_for_physical` at 400151a8 / 400151d4 scans descriptors
  and computes `VA_base + (PA - PA_base)`, preferring a nonidentity match when
  encountered. No reviewed authentication/transfer call uses it.
- `mmu_unmap_current_range` at 40014d50 / 40014d7c sets descriptor+14 to 10;
  the installer emits invalid entries. Equal VA/PA words in this descriptor
  do not mean that it installs a new identity mapping.
- Startup's two aliases and the alternate TTBR initializer at 400e537c are
  not evidence of a remap on the default native-download verification route.
  The earlier attribute-only OSBL update also remains a dead end for aliasing.

Saved in both Ghidra programs with `VdmkennySession1AddressEquivalence.java`:
new names/prototypes, corrected routine boundaries, CPU-state and MMIO comments,
header re-read, command stack flow, and the distinction between verified
addresses and stable contents. `vdmkenny_boot_boundary_audit.py` now checks
the startup/table literals, actual trampoline call/target, explicit M-clear,
command entry save/reload and final branch in both exact specimens. Portable
exports include `address-equivalence-342.txt` and `address-equivalence-1033.txt`.

## Buffer writes, transport callbacks, and signed-image search (342 follow-up)

This pass traces 7.1.0.342 only. The 1033 boundary comparison remains valid at
its earlier scope; the transport implementation has not been independently
matched in that release. No device, live callback table, or DMA trace exists.

### Post-authentication call and write chain

Command 5 saves the returned entry at `[sp+4]` (40006088), sends a status frame
through 400062c4, and, for transport mode 2, calls 400200fc. That routine waits
for TX completion at 4002066c, shuts down at 400208d8, and sets a handoff flag.
The wait polls 40049430 until byte 4660d196 becomes nonzero. The final entry
reload at 400060b8 still uses the saved stack word, not a fresh header read.
Thus this later callback window could affect payload contents, but is not a
second read of the entry from the header. Asynchronous effects during hashing
or before the wrapper's header re-read are not exhaustively bounded.

| Writer / callback | Observed destination and limit |
|---|---|
| 400207b0 byte TX writer | `46bd6000 + state.tx_length`, with pre-write length <1000 |
| 400205c4 TX callback | Only byte `4660d196 = 1` |
| 40020580 RX callback | State count/index, then RX request to `46bce000 + index*4000`, index toggled to 0 or 1 |
| 400205d4 reset callback | State+c,+8,+1,+10 cleared; queues RX to 46bce000 for 4000 bytes |
| 400206c8 pending-RX callback | On event 1, rearms saved index and sets pending index to ff |
| 40044d6c CDC RX completion | In copy mode, `memcpy(request.caller_buffer, request.buffer, request.actual_length)` |
| 4007a4e8 pool free | Writes freed block's first word and bucket head at 467d07b4 |
| Cleanup tail400494bc | Writes 16-bit `fffe7f44 = 1`, using getter 40020168 returning fffe7f38 |

State is 20 bytes at 4660d194: pending index+0, active index+1, TX-complete+2,
unknown+3, CDC handle+4, TX length+8, consumed RX count+c, available RX count+10.
The intended receive spans are **[46bce000,46bd2000)** and
**[46bd2000,46bd6000)**; byte-at-a-time TX stays in **[46bd6000,46bd7000)**.
These are submitted ranges and a specific writer's bound, not proof that all
lower-layer writes remain inside them. In copy mode, RX completion uses actual length at
request+24; its producer and validation against requested length remain open.
The native constructor initially selects borrowed buffers, as detailed below.

The separate bulk writer 40020860 rejects an individual length above 1000, but
its pending-TX case copies to46bd6000+existing_length and submits their sum.
This pass has not proved a combined bound or its caller reachability. Do not
extend the byte-writer bound to this routine. It is not the ACK byte path.

### Indirect edges resolved and still open

- Registration 40049410 (guard466128c0, tail40020610) writes callback slots
  +14=40020580, +1c=400205c4, +0=400205d4, +4=40020608; +8/+c/+10 are zero.
  Constructor 400bd340 allocates a 0xf4-byte context and passes callbacks=handle+68,
  config=handle+bc, flag=handle+4 at 400bd3b4. Consequently the native RX callback
  is installed **directly at handle+7c**, and TX at+84; state+4 holds that same
  handle. The installation-to-completion edge is resolved.
- TX submission 40045428 sets request+14=40044fcc; RX submission 400457cc sets
  it to40044d6c. Both store caller buffer+28, handle+18, requested length+20.
  Unless handle+bc bit0 is set, TX copies into allocated storage and RX copies
  back on completion. The alternate mode borrows the caller buffer directly.
  **Native initialization sets handle+bc=1f, including bit0**, so the observed
  initial configuration selects direct/borrowed buffers. The conditional CPU
  RX copy is not established as active in that configuration. Later mutations
  by setup/runtime code have not been excluded; direct-buffer lower-layer
  receive writes still need bounds and completion/quiescence analysis.
- TX completion dispatches handle+84(single) or+88(multiple); RX dispatches
  +7c(single) or+80(multiple). Both allocate status/length/pointer scratch arrays,
  then free request chains and scratch. Those allocator writes are real writes;
  no overlap with a signed image has been established.
- Request allocation 40081590 allocates 0x5c bytes. Reviewed fields are recorded
  in Ghidra type `BbUsbRequest`; alias versus physical-address semantics at+8
  remain unresolved. Free-chain 4008168c follows+30 and frees owned backing
  storage through 4007b088 before returning request objects to the pool.
- Polling 40048248 uses a runtime context reached through 400fd054 ->4661286c
  ->46612674; context=`[46612674] + port*500`. Count+1e4 and record pointers
  +1e8 select `record+4(record+8)`; if it returns1, `record+c(record+10)` runs.
  These runtime predicate/service targets remain unresolved.
- Event registration 40048e94 stores callback/argument pairs at 467ba72c,
  maximum 15 records. Initialization 40020704 supplies 400206c8 with argument 0.
- Core disable 40082b98 calls 4007dd5c(core,0), then core->ops(+10)[+4](context),
  and writes core+2=4. Configuration processing also calls ops+58, function
  object callbacks, and optionally core+144(core+148,configuration). Actual
  runtime targets and their hardware effects remain open.

### Cleanup tables and rejected overlap leads

Unload 4007b7f8 traverses the list headed at 46616298, calls each nonnull
node->vtable+18, then frees nodes. It also scans 12-byte init/teardown/active
records at 467d07d0 and calls active teardown entries in reverse order.
Applying SFI initialization records yields USB init list 4661627c=[400c1564,0]
and an initially empty non-USB table. The init routine registers `tdi_4x` with
vtable 46619b80=[400c10a4,400c11a4,400c10ac,400c1360,400c1368,400c1370,0].
Its **unload slot+18 is null**. This removes that particular callback lead;
it does not establish the live list's entire contents or resolve core ops.
The vtable's 28 bytes come from SFI file offset 68eb96, within record 68eb30.

Command 1 at 40006400 uses a 24-bit destination; command 0xf at 400065a0 uses a
32-bit destination. Both compare destination+length against 01ffe000 and use
an inclusive byte-copy loop. For **non-wrapping** accepted inputs, their writes
stay below 01ffe000, disjoint from the fixed46bc/46bd buffers. The addition
check alone is not a universal wraparound proof. Command 5 also accepts a 32-bit
header address; these low write ranges do not constrain every possible header
or payload pointer. No signed image overlapping transport storage was found.

### Acquired artifact: rejected as a 9900 signed-download specimen

Public search and archive metadata did not yield a validated signed native
9900 download image. A bounded HTTP-range extraction did acquire an actual
file from [archived MFI MultiLoader 2.0.1.3](https://archive.org/details/mfi-multi-loader-2.0.1.3):

- ZIP member `MML/HHFiles/MFI/MFI-21968-001`; uncompressed size 36,235,612;
  ZIP CRC32=8303353c, validated after extraction.
- SHA256 `b93af51f5390b705e0454561cebd42edc61e7e14713ee782a5e1eab8b8d6c0a5`.
- Header begins words 59ab797d,00010001,2,01e8e5c8,0400002a followed by code.
  It contains a September 19, 2008 build string and a different container layout;
  no 9900 model identification was established. It is retained as a rejected
  comparison specimen, not as a 9900 ramloader.
- The container trailer at 1e8e5c4 and mostly ff trailer material are not proof of
  a valid or absent OEM signature. No cryptographic authentication was performed.
  ZIP CRC and download provenance establish file integrity only.

`tools/vdmkenny_download_image_scan.py` scans every byte for conventional
40-byte little-endian layouts, trying signature lengths 128/256/512, contiguous
payload/signature/certificate addresses, and three possible file-offset schemes.
It records alignment without rejecting unaligned matches. The optional total
size relation at header+10 is a heuristic, not a verifier-derived requirement.

| Specimen | Relaxed arithmetic matches | With conventional total | DER outer-shape leads |
|---|---:|---:|---:|
| 9900 .342 | 34 | 0 | 0 |
| 9900 .1033 | 34 | 0 | 0 |
| 9930 .374 | 33 | 0 | 0 |
| Old MFI-21968-001 | 14 | 1 | 0 |

The old MFI's one total-size match at 1d2aafd consists of small repeated values
(200,200,200,200,300,100,300,100,400,100); none of its three candidate certificate
locations has the expected outer certificate shape. No match was promoted to
a signed image. Compressed, noncontiguous, differently sized, or host-constructed
headers remain outside this heuristic. DER shape alone would not establish
cryptographic validity even if a match existed. Full JSON results are retained
in the portable output as `download-image-layout-scan.json`.

A concrete acquisition lead is **MFI-42383**: a
[posted 9900 device log](https://forum.gsmhosting.com/vbb/f898/chimera-tool-successfully-unlocked-repaired-flashed-phones-please-post-here-1744285-print/index2.html)
associates HWID 07001204 with MFI-42383-017, and a
[historical distributor announcement](https://forum.gsmhosting.com/vbb/f668/gsm-finder-download-tool-news-updates-1477038/)
lists versions 010/012/013/016. These are artifact-identification leads, not direct
retrievals or proof of the native 40-byte header format. Targeted archive search
returned no items. A matching loader artifact or host download capture is still
needed to settle actual header placement and entry alignment.

Saved with `VdmkennySession1BufferWrites.java`: 29 function names/comments,
transport-state and USB-request types, actual-length and post-auth stack-flow
comments. The helper verifies the full 342 SFI hash, mapped prefix, and key
callback/buffer literals. It changes analysis annotations, not firmware bytes.
Run after the prior session helpers with full SFI path and text-export path.
The portable Ghidra export and contribution patch were refreshed; 1033 was not
modified by this follow-up.

## Controller callbacks, receive lengths and shutdown (342 follow-up)

This extends the previous buffer audit; it resolves the default controller
operation and poll targets previously left open. It does not establish every
possible runtime registration, the PBL policy supplier, or a signed-image overlap.
All addresses below are for 7.1.0.342; 1033 was not changed in this pass.

### Registration closes the default indirect edges

Attach 400c11a4 loads 46619b0c from literal 400c1484 and calls registration40081d20.
Registration writes the device to core+c, the operations pointer to core+10,
and the core pointer to controller+4c. The 116-byte table is reconstructed from
copy record 68eb0c (12 bytes at file 68eb16), zero-fill 68eb24 (12 bytes), and the
first 92 bytes of copy record 68eb30 (file 68eb3a). All 29 words were checked before
mapping/typing it in Ghidra as `BbTdiControllerOps`.

| Ops offset | Target | Established role |
|---|---|---|
| +00 | 400c09a4 | Enable controller/register polling |
| +04 | 400bff70 | Flush and disable controller |
| +2c | 400bf74c | Enable endpoint |
| +30 | 400bfa88 | Disable endpoint |
| +34 | 400bfd50 | Cancel endpoint requests |
| +3c | 400bec84 | Queue request |
| +58 | 400c0dd4 | Set controller configuration state |

400bec84 was previously absorbed into the wrapper at 400beec8. The wrapper is
only 28 bytes and supplies the pipe's next request; the queue body occupies
400bec84..400bee83. These boundaries were separated in Ghidra. The set-config
callback itself just writes controller+8=3; its name does not imply a remap or
that it performs all endpoint teardown.

The resolved polling path is:

```text
native wait -> 40049430 -> 40048248
  predicate: 400c07d0(controller), read/ack hardware status
  service:   400d74dc(wrapper)
             -> 4007b548(task, 0, 400c0218, controller)
             -> 400c0218(controller), process pending events
             -> 400be4d4(controller, endpoint), complete requests
             -> request+14(request) = 40044d6c
             -> handle+7c(...) = 40020580
```

Enable 400c09a4 supplies predicate/service literals 400c0cd0=400c07d0 and
400c0ccc=400c0218 to 400d7578. That routine allocates a 12-byte wrapper and
registers it through 400482d0. Crucially, 4007b548 directly calls its function
argument when delay=0; nonzero delay goes to an assertion. **No deferred work
queue is created by this task wrapper in this build.** This weakens the delayed
worker-after-shutdown lead; it is not a claim that all hardware is synchronous.
The service extracts completion bit b as endpoint index `b<16 ? 2*b : 2*b-31`.

### Descriptor construction and length arithmetic

Core RX submission 40080980 sets request.flags bit1. Its common body 400804f4
sets request.status=1 and actual_length=0 before dispatch through ops+3c.
For the native single-request route, 400bec84 calls 400be2b8 with controller,
endpoint, request, direction and two outgoing stack words:
`[sp]=requested_length`, `[sp+4]=request+8 buffer address` at 400bee44.

Builder 400bde0c programs ordinary non-iso receive segments as
`segment=min(remaining_request,0x4000)`. Allocator 400bda04 creates a 28-byte
software descriptor node and a 28-byte hardware descriptor aligned to 0x40:

```c
// Observed construction; names summarize recovered fields.
td->next = 1;
td->token = (segment << 16) | (interrupt_on_complete << 15) | 0x80;
td->page[0] = buffer_address;
for (unsigned i = 1; i < 5; ++i)
    td->page[i] = (td->page[i - 1] & 0xfffff000u) + 0x1000;
node->programmed_bytes = segment;
```

The five page pointers cover a 16 KiB segment even when its first address has a
nonzero page offset. The leaf itself has no independent length rejection; this
bound comes from the reviewed caller. Native buffers 46bce000 and 46bd2000 are
page aligned. This is descriptor layout evidence, not a signed-image sample.

Completion 400be4d4 checks active bit 0x80 and errors 0x68. At400be6f8..400be70c:

```c
uint32_t remaining = read32(td + 4) >> 16;
request->actual_length += node->programmed_bytes - remaining;
```

There is no local `remaining <= programmed_bytes` guard, saturation, or 0x7fff
mask. Under valid hardware state, remaining is within the programmed segment
and the arithmetic stays bounded. An invalid residual could underflow the
unsigned subtraction, but **control of that residual through USB input has not
been established**. It is hardware descriptor state, not a host packet length.
Do not promote this invariant dependency to a reachable vulnerability.

A completed full segment may be restarted at `buffer+actual_length` for
`requested_length-actual_length`; a short segment ends the request. The final
callback is request+14. Native initialization selects borrowed buffers, so the
controller's page addresses target the fixed receive buffers directly; the CDC
completion copy remains conditional and is not initially selected.

The recovered next/token/five-page shape and bit assignments are consistent
with the primary [Linux ChipIdea descriptor definitions](https://raw.githubusercontent.com/torvalds/linux/master/drivers/usb/chipidea/udc.h).
That comparison supports descriptor interpretation, not exact controller revision
or live hardware behavior. Saved types: `BbTdiHardwareDescriptor` and
`BbTdiDescriptorNode` (both 28 bytes).

### Shutdown and cancellation ordering

- Controller disable 400bff70 clears pending software setup/completion masks,
  writes all ones to resource offset 1b4, and waits until its readback is zero.
  It acknowledges completion 1bc and setup 1ac, writes command 140=0 and
  interrupt-enable 148=0, then unregisters the poll wrapper through 400d751c.
  These are concrete stop operations; the whole-controller flush has no timeout.
- Endpoint cancel 400bfd50 calls 400c1690 for active requests and 400c1588 for
  queued requests. Active cancellation first calls 400bfbd0. That routine writes
  the endpoint mask to flush 1b4, polls, then checks endpoint-status 1b8; its outer
  loop continues until that endpoint's active status clears. Inner retries are
  bounded, but the overall wait is not.
- After flushing, active cancellation marks still-active requests status 2,
  clears the queue-head overlay and calls common completion. Queued cancellation
  also marks status 2 and invokes completion callbacks. These callbacks can run
  **during** shutdown. CDC status translation maps cancellation to native status 1;
  native 40020580 stores a pending index instead of immediately resubmitting.
- Configuration 0 traverses function teardown hooks, then 4007d8a4 ->4007d704
  dispatches ops+30 to disable enabled endpoints. Endpoint disable clears enable
  bits and releases its task; it does not itself perform the separate ops+34
  cancellation sequence. Full function-level teardown coverage remains open.
- Poll unregistration 40048318 decrements count, clears the last array slot and
  zeros the supplied record's callbacks. It assumes nonempty, correctly ordered
  removal. Registration 400482d0 appends without a local capacity check. Multiple
  registrations/out-of-order removal need caller-count/order evidence before
  either is treated as a reachable flaw.

Consequently, the earlier suggestion of unbounded runtime controller targets is
narrowed considerably. There is positive static evidence of hardware flush/stop
and synchronous completion. Physical drain, descriptor integrity, and whether
other teardown hooks can alter authenticated storage remain unobserved.

### MMIO interpretation, stubs, and remaining leads

Resource-relative offsets observed: 140 command,144 status,148 interrupt enable,
158 queue-head base,1ac setup status,1b0 endpoint prime,1b4 endpoint flush,
1b8 endpoint status,1bc completion,1c0+4*n endpoint control. These names describe
the observed operations and familiar controller layout; no absolute physical
USB base is claimed. 400485b8/400487e0 resolve a resource port/offset and call
400498d0/40049924. The actual base is loaded from runtime bus records rooted at
4661292c; initial records at467ba9d4 are zero. Static zero-fill is a dead end
for the physical MMIO address.

40048800,400d76b0,400d76b4 return immediately. Presumed barrier/cache API roles
are not evidence of implemented hardware operations. Their absence alone does
not establish a coherency defect on the previously traced MMU/cache-off path.

Two bounded robustness leads remain besides callback registration assumptions:
(1) a stuck flush can prevent shutdown indefinitely; (2) 400be2b8 returns success
even after its finite prime polling retries exhaust. No external trigger or
signature bypass was established. Queued-cancellation list mutation and request
lifetime around callbacks are another useful follow-up; this pass does not
claim a use-after-free or a signed-buffer write.

Saved through `VdmkennySession1Controller.java`: 33 function annotations,
recovered 29-slot operations table, two descriptor types, corrected queue/wrapper
boundaries, length arithmetic and outgoing stack comments. It checks the full 342
specimen hash, mapped prefix, registration literals and every recovered table
word. The portable export is `controller-receive-shutdown-342.txt`.

## Cancellation lifetime, registration order and timeout handling (2026-11-04)

Scope: 9900 7.1.0.342 only. This pass establishes a conditional post-release
request-link read and narrows the registration/timeout leads. It does not show
an externally triggerable exploit, a signed-buffer overwrite, or a signature bypass.

### Native disable reaches the cancellation implementation

Constructor 400bd340 supplies disable 400bd164 through literal 400bd600 to
handle+10. Function registration 400477e4 stores its operations pointer as
handle+8, so the core's function teardown slot+8 resolves to this disable hook.
The native shutdown chain is now concrete:

```text
core configuration0 teardown
  -> 400bd164 usb_obex_disable(handle)
  -> 40047510 usb_cdc_disable_and_abort_pipes(handle)
  -> 400470f8 usb_cdc_abort_all_pipes(handle)
  -> 400801d0 usb_core_abort_pipe(core, pipe)
  -> core.ops+34 = 400bfd50 tdi_cancel_endpoint_requests
     -> 400c1690 active cancellation
     -> 400c1588 queued cancellation
```

400470f8 passes each nonnull handle+34,+24,+2c pipe in that order. 400801d0
retains incoming r1=pipe while replacing r0 with core+c=device; its two-argument
prototype was corrected. 40047124 is a tail retaining r4, not evidence that an
uninitialized register controls cancellation. An inferred Ghidra computed xref
from 4008124c to that interior address was not promoted to a proven caller.

The preceding 400462e4 control-transfer cleanup can call handle+78, but native
registration initializes that slot to zero. The optional disable callback at
handle+6c resolves to 40020608, which returns 0. Neither supplies a demonstrated
native reentrant allocator callback in the initial configuration.

### Concrete post-release queue-link read, with bounded claims

`BbUsbRequest` now distinguishes **queue_next at +2c** (next completion group)
from **next at +30** (next request inside a group). Queued cancellation at 400c1588
contains two instances of this ordering:

```c
// Recovered ordering; cancellation/status accounting omitted.
Request *group = pipe->queue_head;
if (group->completion)
    group->completion(group);       // CDC callback releases group/chain
pipe->queue_head = pipe->queue_head->queue_next; // link read AFTER callback
```

| Queue | Callback | Subsequent link load |
|---|---|---|
| endpoint+38 pending groups |400c15d8|400c15e0 reads group+2c|
| pipe+24 queued groups |400c1648|400c1654 reads group+2c|

Known request callbacks 40044d6c (RX) and 40044fcc (TX) invoke the native handler,
then call 4008168c to release the request chain, then free scratch. They do not
update these outer queue heads. Therefore **if this queued branch is entered
with a CDC request, its link is read after release**. Native teardown reaches
the cancellation routine; it has not been established that it supplies a
nonempty queued group beyond the active request in a relevant boot transition.
That queue-depth condition, and any adversarial reuse of the released block,
remain unresolved. Do not call the static lifetime defect a demonstrated
signature bypass or controllable memory corruption.

Limits that matter:

- Pool free 4007a4e8 writes the released block's first word and a bucket head;
  it leaves +2c intact. Allocator 4007a368 can later reuse and optionally zero
  the block, but the reviewed CDC callbacks perform no allocations **after**
  freeing the request chain. Their final scratch free does not overwrite the
  released request's+2c. No immediate native reuse/clobber was demonstrated.
- Free-chain 4008168c saves request+30 into r4 at 400816b4 before the free call
  at 400816b8. That routine itself avoids reading next from a released node.
- Ordinary single-request completion 400be4d4 advances the pipe queue at
  400bea90..400beaa8 before the final tail callback400beb4c. It does not share
  queued cancellation's callback-before-link-read ordering.
- The native RX/TX callbacks have known, small effects; generic callback
  reentrancy and other request types remain outside this conclusion.

### Abort suppresses requeue, with an already-completed case

400bfd50 sets pipe+22=4 when its request queue is nonempty, before cancellation.
Common submit400804f4 rejects pipe state 4. Request status 2 maps to native status 1
through 40044c9c; 40020580 then records a pending index, without immediate rearm.
However, active cancellation only marks descriptors that remain active. A
transfer completed just before cancellation may still produce native success 0
and attempt to rearm; the same pipe-state 4 guard rejects that submission.
This refines the earlier shorthand that every cancellation produces status 1.

### Registration order: normal path guards weaken the lead

A raw aligned ARM B/BL scan of the exact first 4 MiB agrees with saved Ghidra xrefs:

| Target | Direct source |
|---|---|
|400482d0 append poll record|400d75d8 wrapper registration|
|40048318 remove last record|400d7534 wrapper removal|
|400d7578 register wrapper|400c0ab0 controller enable|
|400d751c unregister wrapper|400c0048 controller disable|

This scan does not cover Thumb, computed calls, other components, or external
boot stages; absence is not a whole-program call proof. In the observed core
path, 40082870 invokes enable only from state 4, first setting state 5. Another
enable in state 5 returns success without registering again. Disable 400bff70
checks controller+48 at 400c0038 and clears it at 400c004c after removal, so
ordinary repeated disable does not repeatedly decrement the callback count.

The low-level append still has no local capacity guard, and removal still clears
the last slot rather than searching for the passed record. Multiple records,
out-of-order removal, failed setup transitions, or alternate entrypoints need
concrete provenance before treating those assumptions as reachable corruption.
The easy repeated-enable/repeated-disable hypothesis is weakened.

### Timeout propagation: availability rather than an established auth path

400be2b8 performs at most 10 prime attempts with at most 100 register reads each.
Both observed clearance and exhaustion reach `mov r0,#0` at 400be3cc. These are
iteration limits, not a measured time duration. A descriptor-build allocation
failure returns an error, but prime polling exhaustion does not.

The native byte sender does not turn this return into completed transmission.
Command 5's 400200fc cleanup invokes **unbounded 4002066c**, which polls until
state+2 is nonzero. If TX never completes, handoff stalls there; prime exhaustion
alone does not skip authentication or grant execution. The final hardware flush
loops can also wait indefinitely. Fault-trigger conditions remain untested.

4002068c is a separate bounded helper: at most `(uint32_t)(argument<<3)` iterations,
with polling and delay argument 0x7d, returning void. Neither saved xrefs nor the
aligned ARM scan found a caller in the reviewed prefix. It is not evidence that
the command 5 wait has a deadline. 4007b4bc is a no-op cancel-task stub; the reviewed
task scheduler is synchronous, so it does not establish a deferred-task race.

Saved with `VdmkennySession1Lifetime.java`: 20 function annotations, corrected
abort/enable prototypes, request queue-link field, callback/free ordering and
prime-timeout instruction comments. The helper validates the full 342 hash,
loaded prefix and key instructions, and exports the bounded branch scan.
Portable evidence: `cancellation-lifetime-342.txt`. 1033 remains unchanged.

## Reproduction and artifacts

- `tools/vdmkenny_sfi_audit.py`: verifies exact specimen hashes, mapping,
  comparison windows, table pointers, and the candidate zero-fill record.
- `tools/vdmkenny_pbl_indirect_audit.py`: reproduces the expanded raw reference
  search and leading initialization-record recovery; emits candidates with limits.
- `tools/vdmkenny_compare_releases.py`: hash-guarded comparison of the two 9900
  releases, supported record reconstruction, ELF extraction, and Ghidra import manifest.
- `tools/firmware-layouts/vdmkenny-session01-loader.h`: C11 layouts with static
  offset/size assertions. Check with `clang -std=c11 -fsyntax-only -x c <file>`.
- `tools/firmware-layouts/vdmkenny-session01-pbl.h`: the 0x58-byte PBL state
  layout, using fixed-width firmware addresses and static offset assertions.
- `recon/vdmkenny-session01-function-names.tsv`: reviewed 9900 function names.
- `recon/vdmkenny-session01-9900-1033-function-names.tsv`: names and review comments
  for the later release, including the rejected pointer candidate.
- `tools/ghidra/VdmkennySession1Types.java`: Ghidra type/prototype reconstruction
  for this already correctly mapped 9900 specimen.
- `tools/ghidra/VdmkennySession1Callers.java`: names/comments for the confirmed
  loader consumers and a focused decompiler/reference export.
- `tools/ghidra/VdmkennySession1DownloadPath.java`: recovered default download
  method table, download/startup names and comments, and focused decompiler export.
- `tools/ghidra/VdmkennySession1PblState.java`: state-copy initializer and helper
  names, `BbPblSharedState` type, typed initializer argument, and provenance comments.
- `tools/ghidra/VdmkennySession1HighStartup.java`: imports the recovered high-address
  payloads, names the resolved startup callbacks, types the known callback lists,
  and saves the expanded source-provenance findings. Run after the other helpers.
- `tools/ghidra/VdmkennySession1ReleaseComparison.java`: takes full SFI path and
  output-text path; verifies the specimen and mapped prefix, reconstructs the
  second component, and saves release-specific names, types, and comparison findings.
- `tools/ghidra/VdmkennySession1ElfInventory.java`: ELF import post-script taking
  the generated `elf-review.tsv`; verifies each program's SHA-256 before adding
  review bookmarks and entry labels.

The first four Java scripts check the SHA-256 of the correctly mapped first
4 MiB and take one output-text path as their script argument. The high-startup
script instead takes **full 9900 SFI path, output-text path**, verifies the full
SFI hash and loaded prefix, and imports only the two specified code payloads.
Run the Python audits as:

```sh
python3 tools/vdmkenny_sfi_audit.py /path/to/9900.sfi --sfi-9930 /path/to/9930.sfi
python3 tools/vdmkenny_pbl_indirect_audit.py /path/to/9900.sfi
python3 tools/vdmkenny_compare_releases.py /path/to/9900-342.sfi /path/to/9900-1033.sfi --extract-dir /path/to/reconstruction
```

The local Ghidra project additionally contains startup decoding and policy
comments. Firmware, installers, generated decompilation, and the binary Ghidra
snapshot are not added to the repository. A host-local portable snapshot is
provided separately for review. No remote commit or publication is implied.

Next useful evidence is a matching signed native-download specimen or a concrete queued
request/reuse case at cancellation. Normal registration guards narrow that lead; unusual
count/order sequences still need provenance. The separate PBL supplier remains open.
