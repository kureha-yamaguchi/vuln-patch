#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// H8: cab_read_data sibling. Root cause: a decompress read path that trusts
// container-declared sizes (CFDATA uncompressed/compressed size, folder/file
// sizes) to bound buffer accesses, without validating them against the bytes
// actually available. We build a Microsoft CAB (MSCF) container in-harness,
// enable ONLY the CAB format (a route no accepted harness takes — they use
// support_format_all / support_format_rar5), and drive the fuzzer's bytes into
// the size fields that matter, then read entries + data to reach cab_read_data
// and cab_read_ahead_cfdata.

// Little-endian stores.
static void put16(std::vector<uint8_t>& v, size_t off, uint16_t x) {
    v[off + 0] = (uint8_t)(x & 0xff);
    v[off + 1] = (uint8_t)((x >> 8) & 0xff);
}
static void put32(std::vector<uint8_t>& v, size_t off, uint32_t x) {
    v[off + 0] = (uint8_t)(x & 0xff);
    v[off + 1] = (uint8_t)((x >> 8) & 0xff);
    v[off + 2] = (uint8_t)((x >> 16) & 0xff);
    v[off + 3] = (uint8_t)((x >> 24) & 0xff);
}

static uint32_t rd32(const uint8_t* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint16_t rd16(const uint8_t* p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need enough fuzz bytes to carve the controlling size fields.
    if (size < 24)
        return 0;

    // --- Carve controlling fields from the fuzz input ---
    // These are the fields whose mutual inconsistency drives cab_read_data /
    // cab_read_ahead_cfdata past its buffers. We give libFuzzer the FULL range
    // of each (no clamping to "safe" values).
    uint16_t comp_type   = rd16(data + 0);   // CFFOLDER compression type field
    uint16_t cf_comp     = rd16(data + 2);   // CFDATA compressed (cbData)
    uint16_t cf_uncomp   = rd16(data + 4);   // CFDATA uncompressed (cbUncomp)
    uint32_t file_size   = rd32(data + 6);   // CFFILE declared uncompressed size
    uint32_t file_offset = rd32(data + 10);  // CFFILE offset within folder
    uint16_t folder_off  = rd16(data + 14);  // CFFOLDER coffCabStart offset
    // bytes 16..23 reserved for mixing; remainder is CFDATA payload.

    const uint8_t* payload = data + 16;
    size_t payload_len = size - 16;
    // Cap payload so the harness stays fast.
    if (payload_len > 4096)
        payload_len = 4096;

    // --- Build a Microsoft CAB (MSCF) container ---
    // Layout:
    //   CFHEADER (36 bytes)
    //   CFFOLDER (8 bytes)
    //   CFFILE   (16 bytes + name)
    //   CFDATA   (8 bytes header + payload)
    //
    // We deliberately let cbData / cbUncomp and the CFFILE size disagree with
    // the actual payload bytes present — that's the sibling root-cause trigger.

    std::vector<uint8_t> cab;

    const size_t CFHEADER_SIZE = 36;
    const size_t CFFOLDER_SIZE = 8;

    // Minimal filename (NUL-terminated inside the archive).
    const char* fname = "a";
    size_t fname_len = strlen(fname) + 1;
    const size_t CFFILE_FIXED = 16;
    const size_t CFDATA_HDR = 8;

    size_t off_cfheader = 0;
    size_t off_cffolder = off_cfheader + CFHEADER_SIZE;
    size_t off_cffile   = off_cffolder + CFFOLDER_SIZE;
    size_t off_cfdata   = off_cffile + CFFILE_FIXED + fname_len;

    size_t total = off_cfdata + CFDATA_HDR + payload_len;
    cab.assign(total, 0);

    // ---- CFHEADER ----
    // signature "MSCF"
    cab[0] = 'M'; cab[1] = 'S'; cab[2] = 'C'; cab[3] = 'F';
    put32(cab, 4, 0);                       // reserved1
    put32(cab, 8, (uint32_t)total);         // cbCabinet (total size)
    put32(cab, 12, 0);                      // reserved2
    put32(cab, 16, (uint32_t)off_cffile);   // coffFiles (offset of first CFFILE)
    put32(cab, 20, 0);                      // reserved3
    cab[24] = 3;                            // versionMinor
    cab[25] = 1;                            // versionMajor
    put16(cab, 26, 1);                      // cFolders
    put16(cab, 28, 1);                      // cFiles
    put16(cab, 30, 0);                      // flags (no reserve/prev/next)
    put16(cab, 32, 0x1234);                 // setID
    put16(cab, 34, 0);                      // iCabinet

    // ---- CFFOLDER ----
    // coffCabStart: fuzzer-controlled offset to first CFDATA. The library
    // trusts this to locate CFDATA; we seed it with the real offset but let
    // the fuzzer mutate the folder_off to also probe bad placements.
    uint32_t cab_start = (uint32_t)off_cfdata ^ (uint32_t)folder_off;
    // Keep the seed valid-ish by defaulting to real offset on first bytes==0.
    if (folder_off == 0)
        cab_start = (uint32_t)off_cfdata;
    put32(cab, off_cffolder + 0, cab_start); // coffCabStart
    put16(cab, off_cffolder + 4, 1);         // cCFData (number of CFDATA)
    put16(cab, off_cffolder + 6, comp_type); // typeCompress (fuzzer-controlled)

    // ---- CFFILE ----
    // cbFile (declared uncompressed size) and uoffFolderStart (offset within
    // the decompressed folder) both come straight from the fuzzer. The read
    // path uses these to bound how many bytes it hands out of the folder data.
    put32(cab, off_cffile + 0, file_size);   // cbFile
    put32(cab, off_cffile + 4, file_offset); // uoffFolderStart
    put16(cab, off_cffile + 8, 0);           // iFolder (0 = first folder)
    put16(cab, off_cffile + 10, 0x0021);     // date
    put16(cab, off_cffile + 12, 0x0000);     // time
    put16(cab, off_cffile + 14, 0x0020);     // attribs (ASCII name)
    memcpy(&cab[off_cffile + CFFILE_FIXED], fname, fname_len);

    // ---- CFDATA ----
    put32(cab, off_cfdata + 0, 0);         // csum
    put16(cab, off_cfdata + 4, cf_comp);   // cbData (compressed) - fuzzer
    put16(cab, off_cfdata + 6, cf_uncomp); // cbUncomp - fuzzer
    if (payload_len > 0)
        memcpy(&cab[off_cfdata + CFDATA_HDR], payload, payload_len);

    // --- Drive the CAB format reader ---
    struct archive *a = archive_read_new();
    if (!a)
        return 0;

    // New route: enable ONLY the CAB format (plus filters so container-level
    // decompression can engage), not the generic format_all used elsewhere.
    archive_read_support_filter_all(a);
    archive_read_support_format_cab(a);

    if (archive_read_open_memory(a, cab.data(), cab.size()) != ARCHIVE_OK) {
        archive_read_free(a);
        return 0;
    }

    struct archive_entry *entry;
    int hdr_count = 0;
    while (archive_read_next_header(a, &entry) == ARCHIVE_OK && hdr_count < 8) {
        hdr_count++;

        // Exercise both the block-level and buffered data read paths into
        // cab_read_data / cab_read_ahead_cfdata.
        const void *buff;
        size_t bsz;
        la_int64_t boff;
        int rb;
        int guard = 0;
        while ((rb = archive_read_data_block(a, &buff, &bsz, &boff)) == ARCHIVE_OK) {
            if (++guard > 64)
                break;
        }
        if (rb == ARCHIVE_FATAL)
            break;

        // Also drive the skip path, which for CAB still walks the CFDATA
        // reader to advance past entry bytes.
        archive_read_data_skip(a);
    }

    archive_read_free(a);
    return 0;
}