/* Analyst reconstruction for the exact 9900 7.1.0.342 specimen.
 * Addresses below are firmware addresses, never host pointers.
 * Unknown fields retain their offsets; no MMIO peripheral identity is inferred.
 */
#ifndef VDMKENNY_SESSION01_PBL_H
#define VDMKENNY_SESSION01_PBL_H
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t unknown_00;
    uint32_t service_table_address;       /* +04: indirect callbacks */
    uint32_t boot_info_address;           /* +08: object returned by accessor */
    uint32_t unknown_0c;
    uint32_t unknown_10;
    uint32_t unknown_14;
    uint32_t config_address;              /* +18: pointer, sometimes dereferenced */
    uint32_t authentication_policy;       /* +1c: zero/nonzero authentication branch */
    uint32_t unknown_20;
    uint32_t unknown_24;
    uint32_t root_trust_address;          /* +28 */
    uint32_t root_trust_length;           /* +2c */
    uint32_t root_trust_format;           /* +30 */
    uint32_t unknown_34;
    uint32_t unknown_38;
    uint32_t unknown_3c;
    uint64_t hardware_id;                 /* +40: loaded with LDRD */
    uint32_t unknown_address_48;
    uint32_t unknown_4c;
    uint32_t unknown_50;
    uint32_t unknown_54;
} BbPblSharedState;

#define BB_PBL_STATE_ADDRESS UINT32_C(0x46634248)
#define BB_PBL_POLICY_ADDRESS UINT32_C(0x46634264)
#define BB_PBL_STATE_COPY_ADDRESS UINT32_C(0x400085a4)

/* Observed minimum prefix only. Values are runtime firmware code addresses;
 * the actual table contents have not been recovered from this SFI. */
typedef struct {
    uint32_t submit_error_callbacks;      /* +00: receives two code pointers */
    uint32_t unknown_slot04;
    uint32_t slot08_with_root_trust;      /* +08: eight outgoing words */
    uint32_t slot0c_eleven_arguments;     /* +0c: eleven words, arg9 <= 0x200 */
    uint32_t unknown_slot10;
    uint32_t slot14_target;              /* +14: tail branch, ABI unresolved */
} BbPblServicesObservedPrefix;

typedef struct {
    uint32_t line_or_code;
    uint32_t text_address;
    uint32_t error_code;
} BbPblErrorRecord;

_Static_assert(sizeof(BbPblServicesObservedPrefix) == 0x18, "observed services prefix");
_Static_assert(offsetof(BbPblServicesObservedPrefix, slot0c_eleven_arguments) == 0xc, "slot 0c");
_Static_assert(sizeof(BbPblErrorRecord) == 12, "error callback input");

_Static_assert(sizeof(BbPblSharedState) == 0x58, "PBL state copy size");
_Static_assert(offsetof(BbPblSharedState, service_table_address) == 4, "callbacks");
_Static_assert(offsetof(BbPblSharedState, authentication_policy) == 0x1c, "policy");
_Static_assert(offsetof(BbPblSharedState, root_trust_address) == 0x28, "trust");
_Static_assert(offsetof(BbPblSharedState, hardware_id) == 0x40, "hardware ID");
_Static_assert(offsetof(BbPblSharedState, unknown_address_48) == 0x48, "final known accessor");
#endif
