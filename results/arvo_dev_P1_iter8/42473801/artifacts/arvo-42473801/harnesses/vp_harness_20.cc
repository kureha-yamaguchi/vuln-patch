#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// ISO9660 sector size.
static const size_t SECTOR = 2048;

// zisofs file header magic (8 bytes).
static const uint8_t ZISOFS_MAGIC[8] = {
    0x37, 0xE4, 0x53, 0x96, 0xC9, 0xDB, 0xD6, 0x07
};

struct Buffer {
    const uint8_t *buf;
    size_t len;
};

static ssize_t reader_callback(struct archive *a, void *client_data,
                               const void **block) {
    Buffer *buffer = reinterpret_cast<Buffer *>(client_data);
    *block = buffer->buf;
    ssize_t len = (ssize_t)buffer->len;
    buffer->len = 0;
    return len;
}

// Little-endian / big-endian helpers for ISO9660 "both-endian" fields.
static void put_lsb32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xff);
    p[1] = (uint8_t)((v >> 8) & 0xff);
    p[2] = (uint8_t)((v >> 16) & 0xff);
    p[3] = (uint8_t)((v >> 24) & 0xff);
}
static void put_msb32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xff);
    p[1] = (uint8_t)((v >> 16) & 0xff);
    p[2] = (uint8_t)((v >> 8) & 0xff);
    p[3] = (uint8_t)(v & 0xff);
}
static void put_both32(uint8_t *p, uint32_t v) {
    put_lsb32(p, v);
    put_msb32(p + 4, v);
}
static void put_lsb16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xff);
    p[1] = (uint8_t)((v >> 8) & 0xff);
}
static void put_msb16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8) & 0xff);
    p[1] = (uint8_t)(v & 0xff);
}
static void put_both16(uint8_t *p, uint16_t v) {
    put_lsb16(p, v);
    put_msb16(p + 2, v);
}

// Build an ISO9660 directory record for a file.
// Returns number of bytes written (always even, padded).
static size_t build_dir_record(uint8_t *out,
                               uint32_t extent_lba,
                               uint32_t data_len,
                               const char *name,
                               uint8_t name_is_special, // 0x00 self, 0x01 parent, else named
                               uint8_t flags) {
    size_t name_len;
    if (name_is_special == 0 || name_is_special == 1)
        name_len = 1;
    else
        name_len = strlen(name);

    size_t rec_len = 33 + name_len;
    if (rec_len & 1) rec_len++; // even padding

    memset(out, 0, rec_len);
    out[0] = (uint8_t)rec_len;              // length of directory record
    out[1] = 0;                              // extended attr length
    put_both32(out + 2, extent_lba);         // extent location
    put_both32(out + 10, data_len);          // data length
    // recording date/time (7 bytes) left zero
    out[25] = flags;                          // file flags
    out[26] = 0;                              // file unit size
    out[27] = 0;                              // interleave gap
    put_both16(out + 28, 1);                  // volume sequence number
    out[32] = (uint8_t)name_len;             // length of file identifier
    if (name_is_special == 0)
        out[33] = 0x00;
    else if (name_is_special == 1)
        out[33] = 0x01;
    else
        memcpy(out + 33, name, name_len);

    return rec_len;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need a few bytes to carve the controlling zisofs header fields.
    if (size < 6)
        return 0;

    // Carve the attacker-controlled zisofs header fields from the fuzz input.
    // pz_uncompressed_size (uint32 LE in the zisofs header) and
    // pz_log2_bs (one byte) are exactly the values zisofs_read_data trusts
    // when sizing block_pointers / uncompressed_buffer. Give the fuzzer the
    // whole range -- do NOT clamp to "sane" values.
    uint32_t pz_uncompressed_size =
        (uint32_t)data[0] |
        ((uint32_t)data[1] << 8) |
        ((uint32_t)data[2] << 16) |
        ((uint32_t)data[3] << 24);
    uint8_t pz_log2_bs = data[4];       // block-size log2, unclamped
    uint8_t pz_header_size = data[5];   // header size in multiples of 4 bytes

    // The remainder of the fuzz input becomes the zisofs file body (the
    // block-pointer table + compressed blocks that __archive_read_ahead feeds
    // to zisofs_read_data). Let the fuzzer shape that too.
    const uint8_t *body = data + 6;
    size_t body_len = size - 6;

    // --- Lay out the ISO9660 image ---
    //
    // Sector 0..15 : system area (zeros)
    // Sector 16    : Primary Volume Descriptor
    // Sector 17    : Volume Descriptor Set Terminator
    // Sector 18    : root directory extent (contains . , .. and our file)
    // Sector 19+   : the zisofs file data extent
    //
    const uint32_t PVD_LBA = 16;
    const uint32_t TERM_LBA = 17;
    const uint32_t ROOTDIR_LBA = 18;
    const uint32_t FILE_LBA = 19;

    // File data = zisofs magic (8) + header_size(1) + log2_bs(1) + reserved(2)
    //   wait: real zisofs header layout is:
    //     8 bytes magic
    //     4 bytes uncompressed size (LE)
    //     1 byte  header_size (in 4-byte units)
    //     1 byte  log2 block size
    //     2 bytes reserved
    // Then block pointer table + compressed data follow.
    //
    // We advertise the *directory record* data_len large enough that the
    // reader believes there is plenty of body to feed zisofs_read_data; the
    // actual on-disk body is whatever the fuzzer supplied.
    std::vector<uint8_t> file_hdr;
    file_hdr.resize(16, 0);
    memcpy(file_hdr.data(), ZISOFS_MAGIC, 8);
    put_lsb32(file_hdr.data() + 8, pz_uncompressed_size); // trusted size
    file_hdr[12] = pz_header_size;                        // header_size (4-byte units)
    file_hdr[13] = pz_log2_bs;                            // log2 block size
    file_hdr[14] = 0;
    file_hdr[15] = 0;

    // Full file data = header + fuzzer-controlled body.
    std::vector<uint8_t> file_data;
    file_data.insert(file_data.end(), file_hdr.begin(), file_hdr.end());
    file_data.insert(file_data.end(), body, body + body_len);

    // Advertise a file size: the zisofs branch is chosen when the reader sees
    // the magic; the advertised size drives entry_bytes_remaining. Use the
    // real on-disk size so read_ahead has something to return but the
    // header-derived uncompressed_size/log2_bs are mismatched.
    uint32_t file_size = (uint32_t)file_data.size();
    if (file_size == 0) {
        file_size = 16;
        file_data.resize(16, 0);
    }

    // Build the root directory extent.
    std::vector<uint8_t> rootdir(SECTOR, 0);
    {
        size_t off = 0;
        off += build_dir_record(rootdir.data() + off, ROOTDIR_LBA, SECTOR,
                                nullptr, 0, 0x02); // "." (directory)
        off += build_dir_record(rootdir.data() + off, ROOTDIR_LBA, SECTOR,
                                nullptr, 1, 0x02); // ".." (directory)
        // The actual file.
        off += build_dir_record(rootdir.data() + off, FILE_LBA, file_size,
                                "ZF.;1", 2, 0x00); // regular file
        (void)off;
    }

    // Build the Primary Volume Descriptor.
    std::vector<uint8_t> pvd(SECTOR, 0);
    {
        pvd[0] = 1;                       // type: primary volume descriptor
        memcpy(&pvd[1], "CD001", 5);      // standard identifier
        pvd[6] = 1;                       // version
        // Logical block size (both-endian) at offset 128.
        put_both16(&pvd[128], (uint16_t)SECTOR);
        // Path table size (both-endian) at offset 132 -- leave minimal.
        put_both32(&pvd[132], 0);
        // Root directory record at offset 156 (34 bytes).
        build_dir_record(&pvd[156], ROOTDIR_LBA, SECTOR, nullptr, 0, 0x02);
        // Volume space size (both-endian) at offset 80.
        put_both32(&pvd[80], FILE_LBA + 8);
        // Volume set size / sequence number.
        put_both16(&pvd[120], 1);         // volume set size
        put_both16(&pvd[124], 1);         // volume sequence number
    }

    // Build the Volume Descriptor Set Terminator.
    std::vector<uint8_t> term(SECTOR, 0);
    {
        term[0] = 255;                    // type: terminator
        memcpy(&term[1], "CD001", 5);
        term[6] = 1;
    }

    // Assemble the full image.
    size_t total_sectors = FILE_LBA;
    size_t file_sectors = (file_data.size() + SECTOR - 1) / SECTOR;
    if (file_sectors == 0) file_sectors = 1;
    total_sectors += file_sectors;

    std::vector<uint8_t> image(total_sectors * SECTOR, 0);
    memcpy(&image[PVD_LBA * SECTOR], pvd.data(), SECTOR);
    memcpy(&image[TERM_LBA * SECTOR], term.data(), SECTOR);
    memcpy(&image[ROOTDIR_LBA * SECTOR], rootdir.data(), SECTOR);
    memcpy(&image[FILE_LBA * SECTOR], file_data.data(),
           file_data.size() < (file_sectors * SECTOR)
               ? file_data.size()
               : (file_sectors * SECTOR));

    // --- Drive the ISO9660 reader (new route: format_iso9660) ---
    struct archive *a = archive_read_new();
    if (a == nullptr)
        return 0;

    // Enable the ISO9660 format specifically -- this is the new public entry
    // point into the parallel zisofs decode path (H10), not exercised by the
    // RAR5-focused harnesses in this set.
    archive_read_support_format_iso9660(a);
    // Also allow filters so compressed wrappers work if present.
    archive_read_support_filter_all(a);

    Buffer buffer = { image.data(), image.size() };

    if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr)
            != ARCHIVE_OK) {
        archive_read_free(a);
        return 0;
    }

    struct archive_entry *entry = nullptr;
    std::vector<uint8_t> sink(SECTOR, 0);

    // Walk headers; for each, pull data. Pulling data on the zisofs file
    // drives into zisofs_read_data, which sizes buffers from the trusted
    // pz_uncompressed_size / pz_log2_bs header fields we carved above.
    int header_count = 0;
    while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
        if (++header_count > 64)
            break; // bound work per input

        la_ssize_t r;
        int reads = 0;
        while ((r = archive_read_data(a, sink.data(), sink.size())) > 0) {
            if (++reads > 4096)
                break;
        }
        if (r == ARCHIVE_FATAL)
            break;

        // Also exercise the skip path, another consumer of the body.
        archive_read_data_skip(a);
    }

    archive_read_free(a);
    return 0;
}