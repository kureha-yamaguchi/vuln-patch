#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// H7: cab_read_data — CAB (MSCF) parallel decompression read path.
//
// This harness builds an MSCF/CAB container in-memory with a CFHEADER
// (cFolders=1, cFiles>=1), a CFFOLDER pointing at a CFDATA block, one
// CFFILE entry, and a CFDATA record whose cbData / uncompressed-size
// fields are carved directly from the fuzz bytes and handed to the
// library WITHOUT clamping. cab_read_data computes bytes_avail against
// entry_bytes_remaining and copies trusting the file-declared sizes, the
// same "trust the size field from the stream" assumption as rar5's
// circular_memcpy. We drive it exclusively through the project's public
// CAB format reader so this is a distinct route from the rar5 harnesses.
//
// We intentionally do NOT register the generic format_all path: we force
// the CAB dialect so the fuzzer starts inside the right parser.

namespace {

struct Buffer {
  const uint8_t *buf;
  size_t len;
};

ssize_t reader_callback(struct archive * /*a*/, void *client_data,
                        const void **block) {
  Buffer *buffer = reinterpret_cast<Buffer *>(client_data);
  *block = buffer->buf;
  ssize_t len = static_cast<ssize_t>(buffer->len);
  buffer->len = 0;
  return len;
}

static inline void put16(std::vector<uint8_t> &v, uint16_t x) {
  v.push_back(static_cast<uint8_t>(x & 0xff));
  v.push_back(static_cast<uint8_t>((x >> 8) & 0xff));
}
static inline void put32(std::vector<uint8_t> &v, uint32_t x) {
  v.push_back(static_cast<uint8_t>(x & 0xff));
  v.push_back(static_cast<uint8_t>((x >> 8) & 0xff));
  v.push_back(static_cast<uint8_t>((x >> 16) & 0xff));
  v.push_back(static_cast<uint8_t>((x >> 24) & 0xff));
}

// Build a minimal MSCF/CAB archive. The size/count fields that control
// cab_read_data's bytes_avail vs entry_bytes_remaining arithmetic are
// taken from the fuzz input and given to libarchive unclamped.
std::vector<uint8_t> build_cab(const uint8_t *data, size_t size) {
  // Carve controlling fields from the first bytes.
  uint16_t cbData       = 0;  // compressed bytes in CFDATA
  uint16_t cbUncomp     = 0;  // uncompressed size declared in CFDATA
  uint32_t fileSize     = 0;  // CFFILE cbFile (entry_bytes_remaining feed)
  uint16_t compType     = 0;  // CFFOLDER typeCompress (COMPTYPE_NONE==0)

  size_t off = 0;
  auto take16 = [&](uint16_t &dst) {
    if (off + 2 <= size) {
      dst = static_cast<uint16_t>(data[off] | (data[off + 1] << 8));
      off += 2;
    }
  };
  auto take32 = [&](uint32_t &dst) {
    if (off + 4 <= size) {
      dst = static_cast<uint32_t>(data[off] | (data[off + 1] << 8) |
                                  (data[off + 2] << 16) |
                                  (data[off + 3] << 24));
      off += 4;
    }
  };
  take16(cbData);
  take16(cbUncomp);
  take32(fileSize);
  take16(compType);

  // Remaining bytes become the CFDATA payload body.
  const uint8_t *payload = (off < size) ? data + off : data;
  size_t payload_len = (off < size) ? size - off : 0;

  std::vector<uint8_t> cab;

  // ---- CFHEADER (36 bytes fixed) ----
  cab.push_back('M');
  cab.push_back('S');
  cab.push_back('C');
  cab.push_back('F');
  put32(cab, 0);            // reserved1
  // cbCabinet placeholder (total file size) - patched later.
  size_t cbCabinet_pos = cab.size();
  put32(cab, 0);            // cbCabinet
  put32(cab, 0);            // reserved2
  // coffFiles - offset of first CFFILE, patched later.
  size_t coffFiles_pos = cab.size();
  put32(cab, 0);            // coffFiles
  put32(cab, 0);            // reserved3
  cab.push_back(3);         // versionMinor
  cab.push_back(1);         // versionMajor
  put16(cab, 1);            // cFolders
  put16(cab, 1);            // cFiles
  put16(cab, 0);            // flags
  put16(cab, 0x1234);       // setID
  put16(cab, 0);            // iCabinet

  // ---- CFFOLDER (8 bytes) ----
  size_t coffCabStart_pos = cab.size();
  put32(cab, 0);            // coffCabStart - offset of first CFDATA, patched
  put16(cab, 1);            // cCFData - number of CFDATA blocks
  put16(cab, compType);     // typeCompress (fuzzer controlled)

  // ---- CFFILE (16 bytes + name) ----
  size_t coffFiles_val = cab.size();
  put32(cab, fileSize);     // cbFile (uncompressed size of this file)
  put32(cab, 0);            // uoffFolderStart
  put16(cab, 0);            // iFolder
  put16(cab, 0);            // date
  put16(cab, 0);            // time
  put16(cab, 0x20);         // attribs (normal)
  // szName (NUL terminated)
  const char *name = "a";
  cab.insert(cab.end(), name, name + strlen(name) + 1);

  // ---- CFDATA ----
  size_t coffCabStart_val = cab.size();
  put32(cab, 0);            // csum
  put16(cab, cbData);       // cbData (compressed bytes - fuzzer controlled)
  put16(cab, cbUncomp);     // cbUncomp (uncompressed - fuzzer controlled)
  // Data body: copy whatever payload we have.
  cab.insert(cab.end(), payload, payload + payload_len);

  // Patch offsets.
  auto patch32 = [&](size_t pos, uint32_t val) {
    cab[pos + 0] = static_cast<uint8_t>(val & 0xff);
    cab[pos + 1] = static_cast<uint8_t>((val >> 8) & 0xff);
    cab[pos + 2] = static_cast<uint8_t>((val >> 16) & 0xff);
    cab[pos + 3] = static_cast<uint8_t>((val >> 24) & 0xff);
  };
  patch32(cbCabinet_pos, static_cast<uint32_t>(cab.size()));
  patch32(coffFiles_pos, static_cast<uint32_t>(coffFiles_val));
  patch32(coffCabStart_pos, static_cast<uint32_t>(coffCabStart_val));

  return cab;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 10)
    return 0;

  std::vector<uint8_t> cab = build_cab(data, size);

  struct archive *a = archive_read_new();
  if (!a)
    return 0;

  // Force the CAB dialect specifically so we land in cab_read_data.
  archive_read_support_filter_all(a);
  archive_read_support_format_cab(a);

  Buffer buffer = {cab.data(), cab.size()};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry;
  int header_count = 0;
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++header_count > 64)
      break;

    // Drive cab_read_data via archive_read_data_block: this is the read
    // path that computes bytes_avail against entry_bytes_remaining and
    // copies using the file-declared CFDATA sizes.
    const void *buff;
    size_t s;
    int64_t offset;
    int r;
    int iters = 0;
    while ((r = archive_read_data_block(a, &buff, &s, &offset)) ==
           ARCHIVE_OK) {
      // Metamorphic/consistency oracle: the library must never hand us a
      // run of bytes that exceeds the file's declared uncompressed size
      // when it has already told us where in the stream we are. A correct
      // implementation keeps offset + s within the entry size it reported.
      la_int64_t esize = archive_entry_size_is_set(entry)
                             ? archive_entry_size(entry)
                             : -1;
      if (esize >= 0 && s > 0) {
        if (offset < 0 || offset > esize ||
            s > static_cast<size_t>(esize - offset)) {
          fprintf(stderr,
                  "[oracle:cab_block_overrun] offset=%lld size=%zu "
                  "entry_size=%lld\n",
                  static_cast<long long>(offset), s,
                  static_cast<long long>(esize));
          std::abort();
        }
      }
      if (++iters > 4096)
        break;
    }
    if (r == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
  return 0;
}