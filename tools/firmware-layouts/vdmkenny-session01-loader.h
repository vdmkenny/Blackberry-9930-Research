/* Reconstructed 9900 7.1.0.342 layout, 2026-11-03.
 * All addresses are firmware uint32_t values, including callbacks.
 * Names describe static observations; unknown fields retain their offsets.
 */
#ifndef BB9900_LOADER_LAYOUT_H
#define BB9900_LOADER_LAYOUT_H
#include <stdint.h>
#include <stddef.h>

enum { BB_MAX_PROGRAM_HEADERS = 0x44c };

/* Observed native download authentication input; not the SFI container header.
 * Firmware addresses are fixed-width values, not host pointers.
 * Nonzero-policy verification hashes all 0x28 bytes plus the payload span. */
typedef struct {
    uint32_t unknown_00, unknown_04, unknown_08;
    uint32_t payload_and_entry_address;
    uint32_t unknown_10;
    uint32_t payload_length;
    uint32_t signature_address, signature_length;
    uint32_t certificate_chain_address, certificate_chain_length;
} BbBootSignedImageHeader;

_Static_assert(sizeof(BbBootSignedImageHeader) == 0x28, "signed header span");
_Static_assert(offsetof(BbBootSignedImageHeader, payload_and_entry_address) == 0xc, "payload and entry");
_Static_assert(offsetof(BbBootSignedImageHeader, payload_length) == 0x14, "payload length");
_Static_assert(offsetof(BbBootSignedImageHeader, certificate_chain_address) == 0x20, "certificate chain");

typedef struct {
    uint8_t ident[16];
    uint16_t type, machine;
    uint32_t version, entry, program_header_offset, section_header_offset, flags;
    uint16_t header_size, program_header_size, program_header_count;
    uint16_t section_header_size, section_header_count, section_name_index;
} BbElf32Header;

typedef struct {
    uint32_t type, file_offset, virtual_address, physical_address;
    uint32_t file_size, memory_size, flags, alignment;
} BbElf32ProgramHeader;

typedef struct {
    uint32_t metadata, methods, before_segment_load, after_segment_load;
    uint32_t reader_object;
    uint8_t header_loaded, program_headers_loaded, unknown_16[2];
    uint32_t error_status, protected_regions;
    uint32_t header_source_offset, segment_source_offset;
    BbElf32Header header;
    BbElf32ProgramHeader program_headers[BB_MAX_PROGRAM_HEADERS];
    uint32_t read_segment_callback;
} BbElfLoaderCore;

typedef struct {
    BbElfLoaderCore core;
    uint32_t backend;
    uint8_t hash_checks_enabled, hash_header_loaded, hash_table_ready, entry_resolved;
    uint32_t hash_segment_header, secure_error_status;
    uint32_t hash_entry_addresses[BB_MAX_PROGRAM_HEADERS];
    uint32_t unknown_9b20, unknown_9b24;
} BbSecureElfLoader;

/* Vtable words contain 32-bit ARM function addresses. */
typedef struct {
    uint32_t load_segment, load_matching_segments, find_next_matching_segment;
    uint32_t find_segment_containing_address, get_program_header_count;
    uint32_t get_elf_header_pointer, get_segment_type, get_segment_file_offset;
    uint32_t get_segment_virtual_address, get_segment_physical_address;
    uint32_t get_segment_file_size, get_segment_memory_size;
    uint32_t get_segment_flags, get_segment_alignment, get_program_header_table;
    uint32_t get_entry_address, get_error_status;
} BbElfLoaderVtable;

_Static_assert(sizeof(BbElf32Header) == 0x34, "ELF header size");
_Static_assert(sizeof(BbElf32ProgramHeader) == 0x20, "program header size");
_Static_assert(offsetof(BbElfLoaderCore, header) == 0x28, "header offset");
_Static_assert(offsetof(BbElfLoaderCore, program_headers) == 0x5c, "table offset");
_Static_assert(offsetof(BbElfLoaderCore, read_segment_callback) == 0x89dc, "callback offset");
_Static_assert(sizeof(BbElfLoaderCore) == 0x89e0, "core size");
_Static_assert(offsetof(BbSecureElfLoader, backend) == 0x89e0, "backend offset");
_Static_assert(offsetof(BbSecureElfLoader, hash_entry_addresses) == 0x89f0, "hash table offset");
_Static_assert(offsetof(BbSecureElfLoader, unknown_9b20) == 0x9b20, "trailing state offset");
_Static_assert(offsetof(BbElfLoaderVtable, get_segment_type) == 0x18, "getter slot");
_Static_assert(offsetof(BbElfLoaderVtable, get_program_header_table) == 0x38, "table getter slot");
#endif
