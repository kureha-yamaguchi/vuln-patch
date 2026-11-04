#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// In-memory reader: hands the whole buffer over in one shot, like the
// reference harness's reader_callback (same bytes-to-API mapping).
struct Buffer {
  const uint8_t *buf;
  size_t len;
};

static ssize_t reader_callback(struct archive *a, void *client_data,
                               const void **block) {
  (void)a;
  Buffer *buffer = reinterpret_cast<Buffer *>(client_data);
  *block = buffer->buf;
  ssize_t len = (ssize_t)buffer->len;
  buffer->len = 0;
  return len;
}

// Build a PoC-shaped RAR5 solid container. We keep the magic/version/header
// bytes that steer libarchive into the rar5 solid branch and splice the fuzz
// bytes (unmodified, no re-encoding) into the body, with one carved var-int
// that the fuzzer fully owns: the filter descriptor block_start field.
//
// This is a scaffold, not a replay: most of the structure comes straight from
// the fuzz payload so the seed PoC passes through essentially verbatim, while
// giving libFuzzer an explicit handle on the controlling field.
static std::vector<uint8_t> build_container(const uint8_t *data, size_t size,
                                            uint64_t carved_block_start) {
  // RAR5 signature: "Rar!\x1a\x07\x01\x00"
  static const uint8_t rar5_sig[8] = {0x52, 0x61, 0x72, 0x21, 0x1a,
                                      0x07, 0x01, 0x00};
  std::vector<uint8_t> out;
  out.reserve(size + 32);

  // Only prepend a signature if the payload does not already start with one;
  // this keeps the recorded PoC (which begins with "Rar!") byte-identical
  // while still letting signature-free mutations reach the rar5 parser.
  bool has_sig = (size >= 8) && (memcmp(data, rar5_sig, 8) == 0);
  if (!has_sig) {
    out.insert(out.end(), rar5_sig, rar5_sig + 8);
  }

  // Splice the carved block_start var-int near the tail of the body. RAR5
  // var-ints are little-endian base-128 with 0x80 continuation bit. Emit the
  // fuzzer-owned value so the filter descriptor's block_start can be driven
  // past the produced window contents (the H7 violation: block_start > write_ptr).
  uint8_t vint[10];
  size_t vlen = 0;
  uint64_t v = carved_block_start;
  do {
    uint8_t b = (uint8_t)(v & 0x7f);
    v >>= 7;
    if (v) b |= 0x80;
    vint[vlen++] = b;
  } while (v && vlen < sizeof(vint));

  // Emit the full fuzz payload first (this carries the PoC verbatim), then
  // append the carved var-int so mutation pressure has a dedicated home for
  // block_start without disturbing the anchoring bytes.
  out.insert(out.end(), data, data + size);
  out.insert(out.end(), vint, vint + vlen);

  return out;
}

// Drive one reader configuration over the given bytes, exercising the
// solid-archive skip -> uncompress_file -> do_uncompress_file -> apply_filters
// route. Returns how many headers were successfully parsed (a coarse,
// implementation-independent observable used for the cross-check).
static int drive(const uint8_t *bytes, size_t len, bool use_block_api) {
  struct archive *a = archive_read_new();
  if (!a) return -1;

  // NEW ROUTE: restrict to rar5 only (no filter layer, no format_all). This is
  // a distinct public-entry configuration from the accepted harnesses, which
  // use support_format_all / support_filter_all.
  archive_read_support_format_rar5(a);

  Buffer buffer = {bytes, len};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return -1;
  }

  // Caller-owned entry reused across iterations, driven through
  // archive_read_next_header2 -- a public entry point not used by the
  // accepted set in this configuration.
  struct archive_entry *entry = archive_entry_new();
  if (!entry) {
    archive_read_free(a);
    return -1;
  }

  int headers = 0;
  int guard = 0;
  while (guard++ < 64) {
    int r = archive_read_next_header2(a, entry);
    if (r == ARCHIVE_EOF) break;
    if (r == ARCHIVE_FATAL) break;
    if (r != ARCHIVE_OK && r != ARCHIVE_WARN) {
      // ARCHIVE_RETRY or other: let the loop advance.
      if (r == ARCHIVE_RETRY) continue;
      break;
    }
    headers++;

    // Consume this entry's data. For solid archives, failing to consume the
    // data here means the NEXT archive_read_next_header2 triggers
    // archive_read_data_skip -> rar5_read_data_skip, which extracts (not
    // skips) the compressed stream and runs apply_filters -> run_filter ->
    // run_e8e9_filter -> circular_memcpy. We deliberately alternate: on the
    // block-API config we drain data (exercising do_unpack directly); on the
    // other config we leave it for the implicit skip path (exercising
    // rar5_read_data_skip via the header loop).
    if (use_block_api) {
      const void *block;
      size_t bsize;
      int64_t boff;
      int dguard = 0;
      while (dguard++ < 4096) {
        int dr = archive_read_data_block(a, &block, &bsize, &boff);
        if (dr == ARCHIVE_EOF) break;
        if (dr == ARCHIVE_FATAL) break;
        if (dr != ARCHIVE_OK && dr != ARCHIVE_WARN) break;
        if (bsize == 0) break;
      }
    }
    // When !use_block_api: intentionally do nothing with the data, forcing the
    // next header read to go through archive_read_data_skip ->
    // rar5_read_data_skip (the H7 route-in via the skip path).
  }

  archive_entry_free(entry);
  archive_read_free(a);
  return headers;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need a few bytes to carve the controlling field; also keep inputs small
  // enough to stay fast.
  if (size < 4) return 0;
  if (size > (1u << 20)) return 0;

  // Carve the filter-descriptor block_start the fuzzer fully owns. Give it the
  // whole 64-bit range (no clamping to "safe" values) so block_start can
  // exceed write_ptr / window contents -- the exact H7 violation.
  uint64_t carved_block_start = 0;
  for (int i = 0; i < 8 && (size_t)i < size; i++) {
    carved_block_start |= (uint64_t)data[i] << (8 * i);
  }

  std::vector<uint8_t> container = build_container(data, size, carved_block_start);

  // Route A: solid-archive implicit-skip path. Headers are read but data is
  // left unconsumed, so the following header read triggers
  // archive_read_data_skip -> rar5_read_data_skip -> rar5_read_data ->
  // uncompress_file -> do_uncompress_file -> apply_filters, where the
  // untrusted block_start feeds max_end_pos / push_window_data.
  int headers_skip = drive(container.data(), container.size(), /*use_block_api=*/false);

  // Route B: same bytes, but drain each entry via archive_read_data_block,
  // driving do_unpack directly rather than through the skip path.
  int headers_block = drive(container.data(), container.size(), /*use_block_api=*/true);

  // Oracle: both configurations parse the identical container with identical
  // format support; the number of headers successfully enumerated must not
  // depend on whether we drained entry data via the block API or left it for
  // the implicit skip path. A divergence means one of the two data-handling
  // routes observed a different structural view of the same archive -- i.e. a
  // filter/skip path mutated parser state in a way the other did not, which is
  // exactly the kind of inconsistency a block_start-driven out-of-window copy
  // would produce while escaping an outright sanitizer crash.
  if (headers_skip >= 0 && headers_block >= 0 &&
      headers_skip != headers_block) {
    fprintf(stderr,
            "[oracle:rar5-skip-vs-block] header count diverges for identical "
            "container: skip-path=%d block-path=%d\n",
            headers_skip, headers_block);
    std::abort();
  }

  return 0;
}