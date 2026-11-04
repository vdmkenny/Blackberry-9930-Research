# vdmkenny session 1 — RAM-loader host protocol (CFP-class, USB)

Derived statically from `loader-9900-2012.bin` (SHA d86593b3…, byte-identical
frraming code in `loader-9930-2012.bin`). No device has validated this yet —
field notes for the first device session. Continuation of Hermes 2026-11-04.

## Frame format (both directions)

```
offset  size  field
0       2     total_len (LE) = 8 + payload_len  (send path: param_3 + 8)
2       1     command byte    (responses echo a response-specific code)
3       1     sequence        (responses echo request byte +3)
4       n     payload         (n = total_len - 8)
4+n     4     CRC32 (LE)      over frame[0 .. 4+n) i.e. header+payload
```

CRC32 = reflected polynomial 0xEDB88320, init 0xFFFFFFFF, final complement
(the loader's standard table at 0x40026fc0; verified in Ghidra:
`ramloader_crc32_init/update/final` = 40001128/40001148/4000125c).

Evidence: send path `40018fcc` (builds exactly this, including CRC over the
first 4 bytes then payload, CRC stored last-4). Request handlers index the
frame directly: `+0` u16 length, `+2` command, `+3` sequence, `+4..` payload.
Receive entry `40018ecc` → transport query `4001a8b4`, buffer at 40018fa0.

## Commands (request byte → handler)

| byte | name (assigned) | payload layout (offsets from +4) | notes |
|---|---|---|---|
| 0xFD | program data | [0:4] block u32, [4:8] offset u32, [8:12] reserved u32, [12:] data | data_len = frame_len − 0x10; range-checked (4001dacc) vs TLV ranges; staged then written on C0 |
| 0xC0 | complete/flush | [0] flags: bit 0x40 = flush+readback-verify | readback = byte compare vs staging (1323c), no signature |
| 0xEE | erase | block/span fields | flushes pending first |
| 0xDC | checksum | [0:4] block, [4:8] count → response CC + CRC32 | reads via range check too |
| 0xE5 | read storage | [0:4] block, [4:8] length | response E9, compressed (400037ac) or raw; capped 0x5000/req |
| 0xF1 | table init 19/1a→intervals | none | 40000c7c; rebuilds ranges |
| 0xF2 | reshape interval | [0] type sel (0→1b,1→24,2→1c), [4:8] new span | 40000870; unauthenticated table rewrite + range rebuild |
| 0xF6 | table init intervals→19/1a | none | 40000e7c |
| 0xF3 | table query | → response F4 (40011b74) | |
| 0xF4 | component count | → F7: [0:4] count, [4:8] status | triggers parser when catalog ≠ ready |
| 0xF5 | component get | [0:4] index → F8: 0x44-byte info | 3140/3190 detail readers |
| 0xE4 | nv query | 40003798 | |
| 0xE6/0xEB | queries | 400039d0/400039e0 | |
| 0xDA/0xAF/0xB3/0xE0 | handoff cmds | 4000287c | DA: 159a4 op; AF: 120d0; B3: metadata 11ba4; E0: 12428(0) |
| 0xE8 | set item2814 bit4 | [0:4]=8 required | 40001a84 |
| 0xB1/0xB4 | device info | 12ea4/12e88 + MMU queries 152b0… | |
| 0xD8 | image metadata | 112ec | |
| 0xEF | exit | sets finish flag → shutdown+spin (400167f8) | device resets on reboot path |
| 0x15/0x2E/… | status replies | response codes from handlers | |

Response codes seen in handlers: F6/F5/F7/F8/F9/E8/E9/EA/EC/CC/CE/D4/DE/CA/
C3/B4/29/2E/6/15 (0x15 = generic error, u32 status payload follows).

## Transport (device side)

Loader USB via the "bridge" interface (registers ad900008/0010/0014/001c,
byte-at-a-time TX at 46bd6000, RX buffers 46bce000/46bd2000 0x4000 each,
CDC request layer 40044d6c). Host-side endpoint discovery: TODO on device
(RIM USB VID 0x0FCA class expected; BootROM download pipe carries over).

## Experiment plan on first device

1. Backup: E5 reads over every permitted range (enumerate via F3/D8/B1).
2. Probe: F4/F5 component queries (benign).
3. One-byte experiment: FD/C0 a single modified byte into a non-OSBL
   component record area, EF, reboot, observe.
4. If boots with marker → BootROM hashes only stage 1 → build code-bearing
   modification. If not → BootROM verifies more; pivot to BootROM dump.
