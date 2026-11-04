#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// H9: open a NEW route into the decompression/read_data region through the
// CAB (MSCF) format, where cab_read_data makes the same
// "range fits the allocated buffer" assumption on untrusted header sizes.
//
// We still feed the raw (data,size) to archive_read_open_memory exactly the
// way the reference harness feeds the reader callback, so the recorded RAR5
// PoC remains a valid seed (archive_read_support_format_all enables rar5 too).
// But we additionally splice a minimal MSCF container header in front of the
// fuzzed payload so the fuzzer can start exploring the CAB dialect directly.

static void run_archive(const uint8_t *buf, size_t len) {
    struct archive *a = archive_read_new();
    if (!a)
        return;

    archive_read_support_filter_all(a);
    archive_read_support_format_all(a);

    if (archive_read_open_memory(a, buf, len) != ARCHIVE_OK) {
        archive_read_free(a);
        return;
    }

    std::vector<uint8_t> data_buffer(4096, 0);
    struct archive_entry *entry;
    int hdr;
    int guard = 0;
    while ((hdr = archive_read_next_header(a, &entry)) == ARCHIVE_OK) {
        if (++guard > 256)
            break;
        ssize_t r;
        while ((r = archive_read_data(a, data_buffer.data(),
                                      data_buffer.size())) > 0)
            ;
        if (r == ARCHIVE_FATAL)
            break;
    }

    archive_read_free(a);
}

// Build a minimal MSCF (CAB) container whose CFHEADER / CFFOLDER / CFDATA
// size fields are carved from the fuzz bytes, so the uncompressed/compressed
// sizes can disagree with the real data. The fuzzer owns every size field.
static std::vector<uint8_t> build_cab(const uint8_t *data, size_t size) {
    std::vector<uint8_t> out;

    // Carve controlling fields from the front of the fuzz input.
    // We leave the remainder as the CFDATA payload.
    uint32_t cbCabinet   = 0;
    uint16_t coffFiles   = 0;
    uint16_t cFolders    = 1;
    uint16_t cFiles      = 1;
    uint16_t cfdata_uncomp = 0;  // CFDATA.cbUncomp  (attacker-chosen)
    uint16_t cfdata_comp   = 0;  // CFDATA.cbData    (attacker-chosen)
    uint16_t folder_firstdata = 0;

    size_t pos = 0;
    auto take16 = [&](uint16_t &v) {
        if (pos + 2 <= size) {
            v = (uint16_t)(data[pos] | (data[pos + 1] << 8));
            pos += 2;
        }
    };
    auto take32 = [&](uint32_t &v) {
        if (pos + 4 <= size) {
            v = (uint32_t)(data[pos] | (data[pos + 1] << 8) |
                           (data[pos + 2] << 16) | (data[pos + 3] << 24));
            pos += 4;
        }
    };

    take32(cbCabinet);
    take16(coffFiles);
    take16(cFolders);
    take16(cFiles);
    take16(cfdata_uncomp);
    take16(cfdata_comp);
    take16(folder_firstdata);

    const uint8_t *payload = data + pos;
    size_t payload_len = (pos <= size) ? (size - pos) : 0;

    auto put8  = [&](uint8_t v)  { out.push_back(v); };
    auto put16 = [&](uint16_t v) { out.push_back(v & 0xff); out.push_back((v >> 8) & 0xff); };
    auto put32 = [&](uint32_t v) {
        out.push_back(v & 0xff);
        out.push_back((v >> 8) & 0xff);
        out.push_back((v >> 16) & 0xff);
        out.push_back((v >> 24) & 0xff);
    };

    // ---- CFHEADER (36 bytes, no reserve/prev/next) ----
    put8('M'); put8('S'); put8('C'); put8('F'); // signature
    put32(0);                 // reserved1
    put32(cbCabinet);         // cbCabinet (attacker controlled)
    put32(0);                 // reserved2
    // coffFiles must point at CFFILE records. Layout:
    //   CFHEADER (36) + cFolders * CFFOLDER (8) = offset of CFFILE
    uint32_t off_cffile = 36 + (uint32_t)cFolders * 8;
    put32(coffFiles ? coffFiles : off_cffile); // coffFiles
    put32(0);                 // reserved3
    put8(3); put8(1);         // versionMinor, versionMajor
    put16(cFolders);          // cFolders
    put16(cFiles);            // cFiles
    put16(0);                 // flags (no RESERVE/PREV/NEXT)
    put16(0x1234);            // setID
    put16(0);                 // iCabinet

    // ---- CFFOLDER records ----
    // offset of first CFDATA = CFHEADER + folders + files
    uint32_t off_cfdata = off_cffile + (uint32_t)cFiles * 16 + 1 /*nul name*/;
    for (uint16_t f = 0; f < cFolders; f++) {
        put32(folder_firstdata ? folder_firstdata : off_cfdata); // coffCabStart
        put16(1);      // cCFData (one CFDATA block)
        put16(0);      // typeCompress = COMPTYPE_NONE
    }

    // ---- CFFILE records ----
    for (uint16_t fi = 0; fi < cFiles; fi++) {
        // cbFile: disagree with actual data to stress size handling.
        put32((uint32_t)cfdata_uncomp ? (uint32_t)cfdata_uncomp : 0x1000);
        put32(0);      // uoffFolderStart
        put16(0);      // iFolder
        put16(0x226b); // date
        put16(0x5e00); // time
        put16(0x20);   // attribs
        // szName (NUL-terminated)
        out.push_back('a');
        out.push_back('\0');
    }

    // ---- CFDATA ----
    put32(0);                 // csum
    put16(cfdata_comp);       // cbData   (attacker-chosen compressed size)
    put16(cfdata_uncomp);     // cbUncomp (attacker-chosen uncompressed size)

    // Append payload bytes as the CFDATA body. Its real length need not match
    // the declared cbData / cbUncomp — that mismatch is the point.
    for (size_t i = 0; i < payload_len; i++)
        out.push_back(payload[i]);

    return out;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // 1) Anchor: feed the raw bytes exactly as the reference harness does,
    //    so the recorded RAR5 PoC is still a valid seed and reaches the known
    //    filter path through archive_read_support_format_all.
    run_archive(data, size);

    // 2) Explore: build a crafted MSCF/CAB container from the fuzzed fields and
    //    drive it through the same public read path, so cab_read_data sees
    //    header sizes that disagree with the real data.
    if (size >= 2) {
        std::vector<uint8_t> cab = build_cab(data, size);
        if (!cab.empty())
            run_archive(cab.data(), cab.size());
    }

    return 0;
}