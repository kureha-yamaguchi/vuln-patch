#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

#include "archive.h"
#include "archive_entry.h"

// H9: cab_read_data  (CAB / MSCF sibling of rar5_read_data)
//
// Root cause: a decoder read-path trusts header-supplied size fields and
// advances an offset into a decompressed/allocated buffer without verifying
// that the range fits the allocation.  The RAR5 PoC hits this in
// run_e8e9_filter/circular_memcpy; the CAB path cab_read_data clamps
// bytes_avail against entry_bytes_remaining and advances entry_offset using
// header-derived CFDATA sizes.  We drive the same assumption through the CAB
// format by handing the library a crafted MSCF container with CFDATA whose
// size fields the fuzzer owns.
//
// ANCHOR: we first run the untouched reference-harness path (format_all +
// filter_all + open_memory) over the raw (data,size) bytes so the recorded
// RAR5 PoC still reaches its original crash site unchanged.  Then we EXPLORE
// a second, CAB-specific route built from a synthesized MSCF container that
// splices fuzz bytes into the CFHEADER/CFFOLDER/CFDATA size fields.

static void le16(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
}
static void le32(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
    p[2] = (unsigned char)((v >> 16) & 0xff);
    p[3] = (unsigned char)((v >> 24) & 0xff);
}

// Drive one in-memory archive through the full read loop, exactly as the
// reference harness does: generic format/filter detection, header walk,
// data drain, data-skip.
static void drain_archive(const uint8_t *buf, size_t len) {
    struct archive *a = archive_read_new();
    if (!a)
        return;

    archive_read_support_filter_all(a);
    archive_read_support_format_all(a);

    if (archive_read_open_memory(a, buf, len) != ARCHIVE_OK) {
        archive_read_free(a);
        return;
    }

    std::vector<uint8_t> *dummy = nullptr;
    (void)dummy;

    size_t cap = (size_t)getpagesize();
    uint8_t *data_buffer = (uint8_t *)malloc(cap);
    if (!data_buffer) {
        archive_read_free(a);
        return;
    }

    struct archive_entry *entry;
    int hdr_count = 0;
    while (archive_read_next_header(a, &entry) == ARCHIVE_OK && hdr_count++ < 64) {
        ssize_t r;
        while ((r = archive_read_data(a, data_buffer, cap)) > 0)
            ;
        if (r == ARCHIVE_FATAL)
            break;
        // Also exercise the skip path, which for CAB drives cab_read_data
        // via archive_read_data_skip -> cab's skip handler.
        if (archive_read_data_skip(a) == ARCHIVE_FATAL)
            break;
    }

    free(data_buffer);
    archive_read_free(a);
}

// Build a minimal MSCF (Microsoft Cabinet) container.  The CFHEADER,
// CFFOLDER and CFDATA layouts are fixed; the fuzzer owns the size-bearing
// fields (cbCabinet, coffFiles, cCFData, cbData / cbUncomp per CFDATA, and
// the CFFILE cbFile / uncompressed offset) so cab_read_data sees ranges that
// may disagree with the real amount of decompressed data.
//
// CFHEADER layout (libarchive cab_read_header):
//   0  : "MSCF"
//   4  : reserved1 (u32, 0)
//   8  : cbCabinet (u32)
//   12 : reserved2 (u32, 0)
//   16 : coffFiles (u32) - offset of first CFFILE
//   20 : reserved3 (u32, 0)
//   24 : versionMinor (u8)
//   25 : versionMajor (u8)
//   26 : cFolders (u16)
//   28 : cFiles (u16)
//   30 : flags (u16)
//   32 : setID (u16)
//   34 : iCabinet (u16)
//   (no reserve/prev/next here when flags==0) -> 36
static void run_cab_variant(const uint8_t *data, size_t size) {
    // Need a handful of fuzz bytes to feed into size fields.
    if (size < 24)
        return;

    // CFFOLDER is 8 bytes: coffCabStart(u32) cCFData(u16) typeCompress(u16).
    // CFFILE   is 16 bytes + name: cbFile(u32) uoffFolderStart(u32)
    //          iFolder(u16) date(u16) time(u16) attribs(u16) + name"\0".
    // CFDATA   is 8 bytes + payload: csum(u32) cbData(u16) cbUncomp(u16).

    const char fname[] = "f";               // 1 char + NUL
    const size_t cfheader_len = 36;
    const size_t cffolder_len = 8;
    const size_t cffile_len = 16 + sizeof(fname);
    const size_t cfdata_hdr = 8;

    // Payload bytes for the single CFDATA block come from the fuzz input.
    size_t payload_len = size % 64; // keep small & fast
    const uint8_t *payload = data + 16;
    size_t avail_payload = size - 16;
    if (payload_len > avail_payload)
        payload_len = avail_payload;

    size_t total =
        cfheader_len + cffolder_len + cffile_len + cfdata_hdr + payload_len;

    unsigned char *cab = (unsigned char *)calloc(1, total);
    if (!cab)
        return;

    size_t off = 0;

    // --- CFHEADER ---
    memcpy(cab + 0, "MSCF", 4);
    le32(cab + 8, (uint32_t)total);                 // cbCabinet
    uint32_t coffFiles = (uint32_t)(cfheader_len + cffolder_len);
    le32(cab + 16, coffFiles);                      // coffFiles
    cab[24] = 3;                                     // versionMinor
    cab[25] = 1;                                     // versionMajor
    le16(cab + 26, 1);                              // cFolders
    le16(cab + 28, 1);                              // cFiles
    le16(cab + 30, 0);                              // flags = 0
    le16(cab + 32, 0x1234);                        // setID
    le16(cab + 34, 0);                             // iCabinet
    off = cfheader_len;

    // --- CFFOLDER ---
    uint32_t coffCabStart =
        (uint32_t)(cfheader_len + cffolder_len + cffile_len);
    le32(cab + off + 0, coffCabStart);             // coffCabStart (first CFDATA)
    // cCFData and typeCompress are attacker-chosen: give the fuzzer the range.
    uint16_t cCFData = (uint16_t)((data[0] << 8) | data[1]);
    if (cCFData == 0) cCFData = 1;
    le16(cab + off + 4, cCFData);                  // cCFData
    uint16_t typeCompress = (uint16_t)((data[2] << 8) | data[3]);
    // COMPTYPE_NONE == 0 keeps us on the uncompressed read path where
    // cab_read_data adjusts unconsumed vs entry_unconsumed.
    typeCompress = (uint16_t)(typeCompress & 0x000f); // mask to valid-ish type
    le16(cab + off + 6, typeCompress);             // typeCompress
    off += cffolder_len;

    // --- CFFILE ---
    // cbFile: the uncompressed file size the reader trusts as
    // entry_bytes_remaining; let the fuzzer own it so it can disagree with
    // the real decompressed data length.
    uint32_t cbFile = (uint32_t)((data[4] << 24) | (data[5] << 16) |
                                 (data[6] << 8) | data[7]);
    le32(cab + off + 0, cbFile);                    // cbFile
    uint32_t uoffFolderStart = (uint32_t)((data[8] << 24) | (data[9] << 16) |
                                          (data[10] << 8) | data[11]);
    le32(cab + off + 4, uoffFolderStart);           // uoffFolderStart
    le16(cab + off + 8, 0);                         // iFolder = 0
    le16(cab + off + 10, 0x1234);                  // date
    le16(cab + off + 12, 0x5678);                  // time
    le16(cab + off + 14, 0x0020);                  // attribs (archive)
    memcpy(cab + off + 16, fname, sizeof(fname));   // name + NUL
    off += cffile_len;

    // --- CFDATA ---
    le32(cab + off + 0, 0);                          // csum (ignored/checked)
    // cbData / cbUncomp: the sizes cab_read_ahead_cfdata/cab_read_data trust.
    uint16_t cbData = (uint16_t)((data[12] << 8) | data[13]);
    uint16_t cbUncomp = (uint16_t)((data[14] << 8) | data[15]);
    // By default let them reflect the real payload, but XOR in fuzz bytes so
    // the fuzzer can push them past the actual payload length.
    if ((data[0] & 1) == 0) {
        cbData = (uint16_t)payload_len;
        cbUncomp = (uint16_t)payload_len;
    }
    le16(cab + off + 4, cbData);                    // cbData
    le16(cab + off + 6, cbUncomp);                  // cbUncomp
    off += cfdata_hdr;

    if (payload_len) {
        memcpy(cab + off, payload, payload_len);
        off += payload_len;
    }

    drain_archive(cab, off);

    free(cab);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // 1) ANCHOR: feed the raw bytes to the generic read path EXACTLY as the
    //    reference harness does, so the recorded RAR5 PoC still reaches its
    //    original crash site unchanged (open_memory, same bytes, no prefix).
    drain_archive(data, size);

    // 2) EXPLORE: open a NEW ROUTE into the sibling decoder (CAB / MSCF),
    //    whose cab_read_data makes the same "range fits the allocated/decoded
    //    buffer" assumption on untrusted header size fields.  Build a minimal
    //    MSCF container and splice fuzz bytes into the size-bearing fields.
    run_cab_variant(data, size);

    return 0;
}