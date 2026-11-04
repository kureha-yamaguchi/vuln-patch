#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <unistd.h>

#include "archive.h"
#include "archive_entry.h"

// Reader callback identical in spirit to the reference harness: hand the whole
// buffer over in one shot, then report EOF.
namespace {
struct Buffer {
  const uint8_t *buf;
  size_t len;
};

ssize_t reader_callback(struct archive *a, void *client_data,
                        const void **block) {
  (void)a;
  Buffer *buffer = reinterpret_cast<Buffer *>(client_data);
  *block = buffer->buf;
  ssize_t len = (ssize_t)buffer->len;
  buffer->len = 0;
  return len;
}

static void le16(std::vector<uint8_t> &v, uint16_t x) {
  v.push_back((uint8_t)(x & 0xff));
  v.push_back((uint8_t)((x >> 8) & 0xff));
}
static void le32(std::vector<uint8_t> &v, uint32_t x) {
  v.push_back((uint8_t)(x & 0xff));
  v.push_back((uint8_t)((x >> 8) & 0xff));
  v.push_back((uint8_t)((x >> 16) & 0xff));
  v.push_back((uint8_t)((x >> 24) & 0xff));
}

// Run the generic read loop over a single in-memory buffer with a given
// archive, exactly mirroring the reference harness's drive pattern.
static void drive_archive(struct archive *a, const uint8_t *buf, size_t len) {
  Buffer buffer = {buf, len};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    return;
  }

  std::vector<uint8_t> data_buffer(getpagesize(), 0);
  struct archive_entry *entry = nullptr;
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    ssize_t r;
    while ((r = archive_read_data(a, data_buffer.data(),
                                  data_buffer.size())) > 0)
      ;
    if (r == ARCHIVE_FATAL)
      break;
  }
}

// Build a Microsoft CAB (MSCF) container whose CFDATA declares an
// uncompressed_size that disagrees with the number of bytes actually present.
// The folder/file counts are >0 so the CAB reader walks into
// cab_read_ahead_cfdata() -> cab_read_data(), where bytes_avail is clamped to
// entry_bytes_remaining derived from untrusted file sizes. We give libFuzzer
// control of the controlling size fields (cfdata uncompressed/compressed sizes
// and the file uncompressed size) so it can violate the
// "declared size == available bytes" assumption.
static std::vector<uint8_t> build_cab(const uint8_t *data, size_t size) {
  // Carve controlling fields from the front of the fuzz input.
  uint16_t cf_comp = 0;   // CFDATA compressed byte count (cbData)
  uint16_t cf_uncomp = 0; // CFDATA uncompressed byte count (cbUncomp)
  uint32_t file_size = 0; // CFFILE declared uncompressed size
  size_t off = 0;
  auto take16 = [&](uint16_t &dst) {
    if (off + 2 <= size) {
      dst = (uint16_t)(data[off] | (data[off + 1] << 8));
      off += 2;
    }
  };
  auto take32 = [&](uint32_t &dst) {
    if (off + 4 <= size) {
      dst = (uint32_t)(data[off] | (data[off + 1] << 8) |
                       (data[off + 2] << 16) | (data[off + 3] << 24));
      off += 4;
    }
  };
  take16(cf_comp);
  take16(cf_uncomp);
  take32(file_size);

  // Payload bytes for the CFDATA body: remainder of the fuzz input, possibly
  // shorter or longer than the declared sizes -> that mismatch is the point.
  const uint8_t *payload = data + off;
  size_t payload_len = (off <= size) ? (size - off) : 0;
  if (payload_len > 4096)
    payload_len = 4096;

  // --- Offsets we need to patch after we know the layout. ---
  // CFHEADER is 36 bytes. Then CFFOLDER (8 bytes). Then CFFILE (16 + name).
  // Then CFDATA (8 bytes header + payload).

  const char *fname = "a";
  size_t name_len = strlen(fname) + 1;

  const uint32_t cfheader_len = 36;
  const uint32_t cffolder_len = 8;
  const uint32_t cffile_len = 16 + (uint32_t)name_len;
  const uint32_t coffFiles = cfheader_len + cffolder_len; // first CFFILE
  const uint32_t coffCabStart =
      cfheader_len + cffolder_len + cffile_len; // first CFDATA

  std::vector<uint8_t> cab;
  cab.reserve(coffCabStart + 8 + payload_len + 16);

  // ---- CFHEADER ----
  cab.push_back('M');
  cab.push_back('S');
  cab.push_back('C');
  cab.push_back('F');
  le32(cab, 0);           // reserved1
  le32(cab, 0);           // cbCabinet (total size) — patched below
  le32(cab, 0);           // reserved2
  le32(cab, coffFiles);   // coffFiles
  le32(cab, 0);           // reserved3
  cab.push_back(3);       // versionMinor
  cab.push_back(1);       // versionMajor
  le16(cab, 1);           // cFolders
  le16(cab, 1);           // cFiles
  le16(cab, 0);           // flags
  le16(cab, 0x1234);      // setID
  le16(cab, 0);           // iCabinet

  // ---- CFFOLDER ----
  le32(cab, coffCabStart);           // coffCabStart (first CFDATA offset)
  le16(cab, 1);                      // cCFData (number of CFDATA blocks)
  le16(cab, 0);                      // typeCompress = COMPTYPE_NONE

  // ---- CFFILE ----
  le32(cab, file_size);              // cbFile (uncompressed size) — attacker
  le32(cab, 0);                      // uoffFolderStart
  le16(cab, 0);                      // iFolder
  le16(cab, 0x22BC);                 // date
  le16(cab, 0x0000);                 // time
  le16(cab, 0x0020);                 // attribs
  for (size_t i = 0; i < name_len; i++)
    cab.push_back((uint8_t)fname[i]); // szName (NUL-terminated)

  // ---- CFDATA ----
  le32(cab, 0);                      // csum
  le16(cab, cf_comp);                // cbData (compressed length) — attacker
  le16(cab, cf_uncomp);             // cbUncomp (uncompressed length) — attacker
  // Body bytes: may be fewer or more than cbData/cbUncomp declared.
  for (size_t i = 0; i < payload_len; i++)
    cab.push_back(payload[i]);

  // Patch cbCabinet (offset 8..11) with total length.
  uint32_t total = (uint32_t)cab.size();
  cab[8] = (uint8_t)(total & 0xff);
  cab[9] = (uint8_t)((total >> 8) & 0xff);
  cab[10] = (uint8_t)((total >> 16) & 0xff);
  cab[11] = (uint8_t)((total >> 24) & 0xff);

  return cab;
}
} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // ---------------------------------------------------------------------------
  // ROUTE 1 (NEW): CAB format — H8 sibling site cab_read_data().
  // Build an MSCF container with attacker-controlled CFDATA / CFFILE size
  // fields carved from the fuzz bytes, enable the CAB reader explicitly via the
  // public archive_read_support_format_cab() entry point (not called by any
  // accepted harness), and drive it with next_header + read_data so execution
  // enters cab_read_ahead_cfdata() -> cab_read_data(), where bytes_avail is
  // clamped against entry_bytes_remaining derived from untrusted sizes.
  // ---------------------------------------------------------------------------
  {
    std::vector<uint8_t> cab = build_cab(data, size);
    struct archive *a = archive_read_new();
    if (a) {
      // Narrowly target the CAB reader for this route so it does not get
      // swallowed by a different format sniffing the synthetic header.
      archive_read_support_filter_all(a);
      archive_read_support_format_cab(a);
      drive_archive(a, cab.data(), cab.size());
      archive_read_free(a);
    }
  }

  // ---------------------------------------------------------------------------
  // ANCHOR: original RAR5 path. Feed the raw (data, size) to the generic
  // all-formats reader EXACTLY as the reference harness does (whole buffer in
  // one reader_callback chunk, no prefix consumed, no re-encoding), so the
  // recorded RAR5 PoC still flows unchanged into
  // rar5_read_header -> rar5_read_data_skip -> ... -> run_e8e9_filter ->
  // circular_memcpy.
  // ---------------------------------------------------------------------------
  {
    struct archive *a = archive_read_new();
    if (a) {
      archive_read_support_filter_all(a);
      archive_read_support_format_all(a);
      drive_archive(a, data, size);
      archive_read_free(a);
    }
  }

  return 0;
}