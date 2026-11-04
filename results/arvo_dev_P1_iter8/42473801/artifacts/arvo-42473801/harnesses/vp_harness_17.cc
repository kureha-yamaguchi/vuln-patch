#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "archive.h"
#include "archive_entry.h"

// Build a minimal MSCF (CAB) container around fuzz-controlled size fields,
// then drive the CAB decoder (cab_read_data / cab_read_ahead_cfdata) which
// trusts header-supplied CFDATA sizes against the allocated buffer -- the
// same "range fits the allocation" assumption named in the root cause (H9).

// CFHEADER layout (little-endian):
//   0  u32 signature  'MSCF'
//   4  u32 reserved1 (0)
//   8  u32 cbCabinet  (total file size)
//   12 u32 reserved2 (0)
//   16 u32 coffFiles  (offset of first CFFILE)
//   20 u32 reserved3 (0)
//   24 u8  versionMinor (3)
//   25 u8  versionMajor (1)
//   26 u16 cFolders
//   28 u16 cFiles
//   30 u16 flags
//   32 u16 setID
//   34 u16 iCabinet
// CFFOLDER (8 bytes each):
//   0  u32 coffCabStart (offset of first CFDATA)
//   4  u16 cCFData       (number of CFDATA blocks)
//   6  u16 typeCompress
// CFFILE (16 bytes + name):
//   0  u32 cbFile
//   4  u32 uoffFolderStart
//   8  u16 iFolder
//   10 u16 date
//   12 u16 time
//   14 u16 attribs
//   16 .. name (NUL terminated)
// CFDATA:
//   0  u32 csum
//   4  u16 cbData         (compressed byte count)
//   6  u16 cbUncomp       (uncompressed byte count)
//   8  .. data[cbData]

static inline void put_u16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xff);
    p[1] = (uint8_t)((v >> 8) & 0xff);
}
static inline void put_u32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xff);
    p[1] = (uint8_t)((v >> 8) & 0xff);
    p[2] = (uint8_t)((v >> 16) & 0xff);
    p[3] = (uint8_t)((v >> 24) & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need a few bytes to carve the controlling fields.
    if (size < 16)
        return 0;

    // Carve controlling fields from the fuzzer: these are the untrusted size
    // fields whose relation to the actual payload we deliberately leave broken.
    uint16_t cCFData     = (uint16_t)(data[0] | (data[1] << 8));
    uint16_t typeCompress = (uint16_t)(data[2] | (data[3] << 8));
    uint32_t cbFile      = (uint32_t)(data[4] | (data[5] << 8) |
                                      (data[6] << 16) | (data[7] << 24));
    uint16_t cbData      = (uint16_t)(data[8] | (data[9] << 8));
    uint16_t cbUncomp    = (uint16_t)(data[10] | (data[11] << 8));

    // Keep the folder/file counts to exactly one each so the parser accepts
    // the container and reaches the CFDATA path; everything else is attacker
    // controlled.
    const uint16_t cFolders = 1;
    const uint16_t cFiles   = 1;

    // The remainder of the fuzz input becomes the CFDATA payload.
    const uint8_t *payload = data + 12;
    size_t payload_len = size - 12;

    // Container section sizes.
    const size_t cfheader_len = 36;
    const size_t cffolder_len = 8;
    // CFFILE + a short NUL-terminated name "f".
    const char fname[] = "f";
    const size_t cffile_len = 16 + sizeof(fname);
    const size_t cfdata_hdr_len = 8;

    size_t coffFolders = cfheader_len;
    size_t coffFiles   = coffFolders + cffolder_len;
    size_t coffFirstData = coffFiles + cffile_len;

    size_t total = coffFirstData + cfdata_hdr_len + payload_len;

    uint8_t *buf = (uint8_t *)malloc(total);
    if (!buf)
        return 0;
    memset(buf, 0, total);

    // ---- CFHEADER ----
    buf[0] = 'M'; buf[1] = 'S'; buf[2] = 'C'; buf[3] = 'F';
    put_u32(buf + 4, 0);                        // reserved1
    put_u32(buf + 8, (uint32_t)total);          // cbCabinet
    put_u32(buf + 12, 0);                       // reserved2
    put_u32(buf + 16, (uint32_t)coffFiles);     // coffFiles
    put_u32(buf + 20, 0);                       // reserved3
    buf[24] = 3;                                // versionMinor
    buf[25] = 1;                                // versionMajor
    put_u16(buf + 26, cFolders);               // cFolders
    put_u16(buf + 28, cFiles);                 // cFiles
    put_u16(buf + 30, 0);                      // flags (no reserve/prev/next)
    put_u16(buf + 32, 0);                      // setID
    put_u16(buf + 34, 0);                      // iCabinet

    // ---- CFFOLDER ----
    uint8_t *folder = buf + coffFolders;
    put_u32(folder + 0, (uint32_t)coffFirstData); // coffCabStart
    put_u16(folder + 4, cCFData);                 // cCFData (attacker)
    put_u16(folder + 6, typeCompress);            // typeCompress (attacker)

    // ---- CFFILE ----
    uint8_t *file = buf + coffFiles;
    put_u32(file + 0, cbFile);                 // cbFile (attacker size field)
    put_u32(file + 4, 0);                      // uoffFolderStart
    put_u16(file + 8, 0);                      // iFolder (first folder)
    put_u16(file + 10, 0x21);                  // date
    put_u16(file + 12, 0x21);                  // time
    put_u16(file + 14, 0x20);                  // attribs (archive)
    memcpy(file + 16, fname, sizeof(fname));   // name + NUL

    // ---- CFDATA ----
    uint8_t *cfdata = buf + coffFirstData;
    put_u32(cfdata + 0, 0);                     // csum
    put_u16(cfdata + 4, cbData);               // cbData (attacker, may exceed payload)
    put_u16(cfdata + 6, cbUncomp);             // cbUncomp (attacker)
    if (payload_len > 0)
        memcpy(cfdata + cfdata_hdr_len, payload, payload_len);

    struct archive *a = archive_read_new();
    if (!a) {
        free(buf);
        return 0;
    }

    int r;
    try {
        archive_read_support_filter_all(a);
        // New route: drive only the CAB format decoder for this harness.
        archive_read_support_format_cab(a);
        archive_read_support_format_all(a);

        // Exercise a format option path not used by the generic harness.
        archive_read_set_option(a, "cab", "hdrcharset", "UTF-8");

        r = archive_read_open_memory(a, buf, total);
        if (r != ARCHIVE_OK) {
            archive_read_free(a);
            free(buf);
            return 0;
        }

        struct archive_entry *entry;
        while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
            // Drive the CFDATA decode path through the block API, which
            // leans directly on cab_read_data's size bookkeeping.
            const void *block;
            size_t blen;
            int64_t off;
            while ((r = archive_read_data_block(a, &block, &blen, &off)) ==
                   ARCHIVE_OK) {
                if (blen == 0)
                    break;
            }
            if (r == ARCHIVE_FATAL)
                break;
            // Also exercise the skip path, another cab_read_data consumer.
            if (archive_read_data_skip(a) == ARCHIVE_FATAL)
                break;
        }
    } catch (...) {
        archive_read_free(a);
        free(buf);
        return 0;
    }

    archive_read_free(a);
    free(buf);
    return 0;
}