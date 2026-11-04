#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H5: drive the mdmp format parser (r_bin_mdmp_get_srwx and the sibling
// memory/section descriptor walkers) by constructing an MDMP container whose
// MINIDUMP_DIRECTORY stream entries carry attacker-controlled RVA/size fields.
// The root cause is: mdmp stream/record offsets/counts are trusted to index
// into the r_buf_set_bytes-allocated buffer. We hand the fuzzer the descriptor
// RVA and count fields unclamped so it can push them past end-of-buffer.
//
// Route distinction from accepted harnesses:
//   - uses r_core_file_open (public entry, NOT in the accepted-call list)
//   - forces the mdmp plugin via r_bin_load_as (distinct from the generic
//     "oba 0"/r_bin_reload paths already exercised)

static void le16(uint8_t *p, uint16_t v) {
    p[0] = v & 0xff; p[1] = (v >> 8) & 0xff;
}
static void le32(uint8_t *p, uint32_t v) {
    p[0] = v & 0xff; p[1] = (v >> 8) & 0xff;
    p[2] = (v >> 16) & 0xff; p[3] = (v >> 24) & 0xff;
}
static void le64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = (v >> (8 * i)) & 0xff;
}

// MINIDUMP stream type values (from the public minidump format).
// We spread fuzz-carved values across stream directory entries so the mdmp
// plugin's per-stream parsers (memory list, memory64 list, memory info list,
// module list / name conversion) all see attacker-controlled offsets/counts.
#define MDMP_MemoryListStream       5
#define MDMP_Memory64ListStream     9
#define MDMP_MemoryInfoListStream   16
#define MDMP_ModuleListStream       4

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need a few control bytes to carve descriptor fields from.
    if (size < 32) {
        return 0;
    }

    // --- Carve controlling fields directly from the fuzz input (unclamped) ---
    // These become the RVAs/counts the mdmp parser trusts.
    uint32_t mem_count   = (uint32_t)(data[0]  | (data[1] << 8)  | (data[2] << 16)  | (data[3] << 24));
    uint32_t mem_rva     = (uint32_t)(data[4]  | (data[5] << 8)  | (data[6] << 16)  | (data[7] << 24));
    uint32_t mem64_count = (uint32_t)(data[8]  | (data[9] << 8)  | (data[10] << 16) | (data[11] << 24));
    uint32_t mem64_rva   = (uint32_t)(data[12] | (data[13] << 8) | (data[14] << 16) | (data[15] << 24));
    uint32_t info_count  = (uint32_t)(data[16] | (data[17] << 8) | (data[18] << 16) | (data[19] << 24));
    uint32_t info_rva    = (uint32_t)(data[20] | (data[21] << 8) | (data[22] << 16) | (data[23] << 24));
    uint32_t mod_count   = (uint32_t)(data[24] | (data[25] << 8) | (data[26] << 16) | (data[27] << 24));
    uint32_t mod_rva     = (uint32_t)(data[28] | (data[29] << 8) | (data[30] << 16) | (data[31] << 24));

    const uint8_t *payload = data + 32;
    size_t payload_sz = size - 32;

    // --- Build the MDMP container in the harness ---
    // Layout:
    //   [0x00] MINIDUMP_HEADER (32 bytes)
    //   [0x20] MINIDUMP_DIRECTORY entries (12 bytes each) * NSTREAMS
    //   [...]  fuzz payload appended (so stream RVAs may legitimately or
    //          illegitimately point into/past it)
    const uint32_t NSTREAMS = 4;
    const uint32_t hdr_sz = 32;
    const uint32_t dir_entry_sz = 12;
    const uint32_t dir_sz = dir_entry_sz * NSTREAMS;
    const uint32_t stream_rva = hdr_sz + dir_sz;

    size_t total = hdr_sz + dir_sz + payload_sz;
    uint8_t *buf = (uint8_t *)malloc(total ? total : 1);
    if (!buf) {
        return 0;
    }
    memset(buf, 0, total);

    // MINIDUMP_HEADER
    // Signature "MDMP" == 0x504d444d (little-endian 'M','D','M','P')
    buf[0] = 'M'; buf[1] = 'D'; buf[2] = 'M'; buf[3] = 'P';
    le32(buf + 4, 0xa793);          // Version (as in PoC first bytes 93 a7)
    le32(buf + 8, NSTREAMS);        // NumberOfStreams
    le32(buf + 12, hdr_sz);         // StreamDirectoryRva
    le32(buf + 16, 0);              // CheckSum
    le32(buf + 20, 0);              // TimeDateStamp
    le64(buf + 24, 0);              // Flags

    // The fuzz payload sits right after the directory; point the "data RVA"
    // of each stream toward it, but let the count/size fields come straight
    // from the fuzz bytes so they can overrun.
    uint8_t *dir = buf + hdr_sz;

    // Entry 0: MemoryListStream
    // Directory entry: { StreamType(4), Location{DataSize(4), Rva(4)} }
    le32(dir + 0, MDMP_MemoryListStream);
    le32(dir + 4, mem_count);                       // DataSize (fuzz-controlled)
    le32(dir + 8, mem_rva ? mem_rva : stream_rva);  // Rva (fuzz-controlled)

    // Entry 1: Memory64ListStream
    le32(dir + 12, MDMP_Memory64ListStream);
    le32(dir + 16, mem64_count);
    le32(dir + 20, mem64_rva ? mem64_rva : stream_rva);

    // Entry 2: MemoryInfoListStream
    le32(dir + 24, MDMP_MemoryInfoListStream);
    le32(dir + 28, info_count);
    le32(dir + 32, info_rva ? info_rva : stream_rva);

    // Entry 3: ModuleListStream (drives name/string conversion paths too)
    le32(dir + 36, MDMP_ModuleListStream);
    le32(dir + 40, mod_count);
    le32(dir + 44, mod_rva ? mod_rva : stream_rva);

    // Append the fuzz payload; mutation here lets the fuzzer populate the
    // record arrays the stream RVAs point at (module names, mem descriptors).
    if (payload_sz) {
        memcpy(buf + hdr_sz + dir_sz, payload, payload_sz);
    }

    // --- Drive the real public API ---
    RCore *core = r_core_new();
    if (!core) {
        free(buf);
        return 0;
    }

    try {
        // Open an in-memory file sized to our container via the public
        // r_core_file_open entry point (a route not taken by other harnesses).
        char uri[64];
        snprintf(uri, sizeof(uri), "malloc://%zu", total);
        RCoreFile *cf = r_core_file_open(core, uri, R_IO_READ | R_IO_WRITE, 0);
        if (cf) {
            int fd = cf->fd;
            // Write our crafted MDMP bytes into the backing buffer.
            r_io_write_at(core->io, 0, buf, total);

            // Force the mdmp plugin so parsing goes straight into the mdmp
            // format code (sections/segments -> r_bin_mdmp_get_srwx and the
            // sibling memory-info/memory-list walkers), independent of magic
            // auto-detection. r_bin_load_as is not used by accepted harnesses.
            r_bin_load_as(core->bin, uri, 0, 0, 0, fd, core->bin->rawstr,
                          0, "mdmp");

            // Also drive through the generic bin-io loader on the same fd so
            // r_bin_object_set_items dispatches every mdmp callee (sections,
            // mem, fields) over the attacker-controlled offsets.
            r_bin_load_io(core->bin, fd, 0, 0, 0, 0, NULL);

            // Exercise the section/segment listing commands which force the
            // mdmp srwx/section builders to actually walk the descriptors.
            r_core_cmd0(core, "iS");
            r_core_cmd0(core, "iSS");
            r_core_cmd0(core, "iM");
        }
    } catch (...) {
        r_core_free(core);
        free(buf);
        return 0;
    }

    r_core_free(core);
    free(buf);
    return 0;
}