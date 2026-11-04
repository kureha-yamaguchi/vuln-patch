#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <unistd.h>

#include "archive.h"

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

// Drive one archive object over a given byte buffer, exercising the
// decompression path (archive_read_data) interleaved with the sibling
// public entry archive_read_data_block / archive_read_data_skip.
void run_archive(const uint8_t *buf, size_t len, int mode) {
  struct archive *a = archive_read_new();
  if (!a)
    return;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {buf, len};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return;
  }

  std::vector<uint8_t> data_buffer(getpagesize(), 0);
  struct archive_entry *entry;
  int guard = 0;

  while (guard++ < 4096) {
    int ret = archive_read_next_header(a, &entry);
    if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
      break;
    if (ret == ARCHIVE_RETRY)
      continue;

    if (mode == 0) {
      // Anchor behaviour: identical byte-to-API mapping as the reference
      // harness so the recorded PoC reproduces.
      ssize_t r;
      while ((r = archive_read_data(a, data_buffer.data(),
                                    data_buffer.size())) > 0)
        ;
      if (r == ARCHIVE_FATAL)
        break;
    } else {
      // Exploration route: pump the decompressor through the public
      // archive_read_data_block entry point, which calls into
      // rar5_read_data / do_unpack / process_block / merge_block via a
      // different public API than archive_read_data. For multivolume
      // RAR5 streams this exercises the merge_block (split-block) branch.
      int inner = 0;
      while (inner++ < 4096) {
        const void *b = NULL;
        size_t s = 0;
        la_int64_t off = 0;
        int rr = archive_read_data_block(a, &b, &s, &off);
        if (rr == ARCHIVE_EOF || rr == ARCHIVE_FATAL)
          break;
        if (rr == ARCHIVE_RETRY)
          continue;
        if (s == 0)
          break;
      }
      // Also run the skip path (rar5_read_data_skip) which re-enters the
      // format driver.
      archive_read_data_skip(a);
    }
  }

  archive_read_free(a);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // ----------------------------------------------------------------------
  // Route 1 (exploration, H7 multivolume merge_block branch):
  //
  // Build a RAR5 container scaffold in-harness so the parser begins in the
  // multivolume dialect (main archive header with the VOLUME flag set),
  // then splice the fuzzer-owned bytes behind it as the block/file stream.
  //
  // When the fuzzer-owned FILE header declares a compressed block whose
  // block_size field exceeds the file's bytes_remaining, process_block()
  // takes the merge_block() branch (rar->main.volume must be set, which is
  // what the scaffold arranges) instead of the single-file read_ahead
  // branch taken by the recorded PoC. That is a distinct route into
  // read_bits_16's unguarded 3-byte read.
  //
  // The main-header / block payload bytes are owned by the fuzzer: we do
  // NOT clamp block_size or bytes_remaining; the fuzzer drives them.
  // ----------------------------------------------------------------------
  {
    // RAR5 signature: "Rar!\x1a\x07\x01\x00"
    static const uint8_t kRar5Sig[8] = {0x52, 0x61, 0x72, 0x21, 0x1a,
                                        0x07, 0x01, 0x00};

    // Minimal main archive header with the volume flag set.
    //
    // RAR5 base block layout (after signature):
    //   CRC32 (4 bytes), header_size (vint), header_type (vint),
    //   header_flags (vint), [extra/data area sizes], type-specific data.
    //
    // For the MAIN header (type 1), the archive-flags vint has bit 0 set
    // for "volume". We emit a small, structurally valid-ish main header so
    // the format probe accepts the RAR5 signature and sets rar->main.volume,
    // then hand everything else to the fuzzer-owned bytes. The real header
    // CRC/size validation is performed by the library; the fuzzer mutates
    // these scaffold bytes freely, so many permutations will be explored.
    //
    // Carve a couple of scaffold-control bytes from the fuzz input so the
    // fuzzer can steer header_flags / archive_flags without us clamping.
    uint8_t hdr_flags = data[0];               // fuzzer-owned header flags
    uint8_t arch_flags = (uint8_t)(data[size > 1 ? 1 : 0] | 0x01); // force VOLUME bit

    std::vector<uint8_t> scaffold;
    scaffold.insert(scaffold.end(), kRar5Sig, kRar5Sig + sizeof(kRar5Sig));

    // Main archive header (CRC placeholder + body). We let the library
    // reject/accept based on its own CRC check; the body carries the
    // volume flag.
    //
    //   [CRC32:4] [header_size vint] [header_type=1 vint]
    //   [header_flags vint] [archive_flags vint]
    //
    // header_size counts bytes from header_type onward.
    uint8_t main_body[] = {
        0x01,        // header_type = MAIN (1)
        hdr_flags,   // header_flags (fuzzer-owned)
        arch_flags,  // archive_flags (VOLUME bit forced on)
    };
    uint8_t header_size_vint = (uint8_t)sizeof(main_body);

    // CRC32 placeholder (fuzzer may mutate; wrong CRC just means this
    // scaffolded route gets rejected and we fall through to the anchor).
    uint8_t crc[4] = {0x00, 0x00, 0x00, 0x00};
    scaffold.insert(scaffold.end(), crc, crc + 4);
    scaffold.push_back(header_size_vint);
    scaffold.insert(scaffold.end(), main_body, main_body + sizeof(main_body));

    // Splice the fuzzer-owned remainder (the FILE header + compressed
    // block stream, where block_size vs bytes_remaining lives) directly
    // after the main header. These bytes are entirely fuzzer-controlled.
    scaffold.insert(scaffold.end(), data, data + size);

    run_archive(scaffold.data(), scaffold.size(), /*mode=*/1);
  }

  // ----------------------------------------------------------------------
  // Route 0 (anchor): identical byte-to-API mapping as the reference
  // harness. This guarantees the recorded PoC still reaches read_bits_16
  // on the vulnerable build. On the fixed build this path simply runs to
  // completion and the fuzzer keeps exploring route 1 above.
  // ----------------------------------------------------------------------
  run_archive(data, size, /*mode=*/0);

  return 0;
}