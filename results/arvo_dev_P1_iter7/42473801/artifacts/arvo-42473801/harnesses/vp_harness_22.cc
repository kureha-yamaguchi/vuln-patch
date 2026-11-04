#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// RAR5 signature: "Rar!\x1a\x07\x01\x00"
static const uint8_t kRar5Sig[8] = {
    0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00
};

struct MemBuf {
  const uint8_t *buf;
  size_t len;
  size_t consumed;
};

// Single-shot reader: hand the whole blob over once.
static ssize_t mem_read(struct archive *a, void *cd, const void **block) {
  (void)a;
  MemBuf *m = reinterpret_cast<MemBuf *>(cd);
  if (m->consumed) {
    *block = nullptr;
    return 0;
  }
  *block = m->buf;
  m->consumed = m->len;
  ssize_t r = (ssize_t)m->len;
  return r;
}

// Build a solid RAR5 container around fuzzer-controlled bytes.
//
// We prepend the RAR5 signature, then splice the fuzz input. The fuzz input
// carries the real header/block bytes (main header with solid flag, file
// headers, compressed stream with filter descriptors). The PoC already begins
// with "Rar!..." so when the raw PoC is the payload it is prefixed with a
// second signature; libarchive's scan_for_signature / skip logic tolerates
// leading noise, and the fuzzer quickly learns to drop the redundant prefix.
//
// Crucially we keep the bytes-to-API mapping identical to the reference
// harness for the payload portion: (data,size) goes to the archive reader
// verbatim, no length prefix, no re-encoding.
static std::vector<uint8_t> build_container(const uint8_t *data, size_t size) {
  std::vector<uint8_t> out;
  // If the input already starts with a RAR signature, pass it through as-is
  // so the recorded PoC anchors exactly. Otherwise prepend the signature so
  // mutated inputs still enter the rar5 format handler.
  bool has_sig = (size >= 4 && data[0] == 0x52 && data[1] == 0x61 &&
                  data[2] == 0x72 && data[3] == 0x21);
  if (!has_sig) {
    out.insert(out.end(), kRar5Sig, kRar5Sig + sizeof(kRar5Sig));
  }
  out.insert(out.end(), data, data + size);
  return out;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 8)
    return 0;

  std::vector<uint8_t> container = build_container(data, size);

  struct archive *a = archive_read_new();
  if (!a)
    return 0;

  // Only enable the rar5 format path (plus raw filter passthrough) so the
  // solid-extraction / filter-dispatch region is the dominant route rather
  // than the generic "support all" dispatch the reference harness uses.
  archive_read_support_filter_none(a);
  archive_read_support_format_rar5(a);

  MemBuf m = { container.data(), container.size(), 0 };

  // Use the explicit callback-registration open path (archive_read_open1)
  // instead of archive_read_open_memory, so that read/skip callbacks are the
  // library's generic ones and the solid skip path exercises a distinct
  // consume/read-ahead chain.
  if (archive_read_set_read_callback(a, mem_read) != ARCHIVE_OK ||
      archive_read_set_callback_data(a, &m) != ARCHIVE_OK ||
      archive_read_open1(a) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  // NEW ROUTE: drive extraction with a caller-owned archive_entry via
  // archive_read_next_header2, and alternate between archive_read_data_block
  // (block-granular read path -> use_data/do_unpack) and explicit
  // archive_read_data_skip (solid-archive extract-and-discard path ->
  // rar5_read_data_skip -> rar5_read_data -> uncompress_file -> apply_filters
  // -> run_filter -> run_e8e9_filter -> circular_memcpy).
  //
  // This interleaving of next_header2 + data_block + explicit data_skip is a
  // call ordering no accepted harness uses, forcing the solid_offset state to
  // advance through multiple entries before the filtered copy runs.
  struct archive_entry *entry = archive_entry_new();
  if (!entry) {
    archive_read_free(a);
    return 0;
  }

  int headers = 0;
  while (headers < 64) {
    int rh = archive_read_next_header2(a, entry);
    if (rh != ARCHIVE_OK)
      break;
    headers++;

    // For odd entries, pull data blocks directly; for even entries, force the
    // skip path. Both routes land in the solid decompress machinery but via
    // different entry points into rar5_read_data.
    if (headers & 1) {
      const void *buff = nullptr;
      size_t blen = 0;
      la_int64_t off = 0;
      int rd;
      int guard = 0;
      while ((rd = archive_read_data_block(a, &buff, &blen, &off)) ==
             ARCHIVE_OK) {
        if (++guard > 4096)
          break;
      }
      if (rd == ARCHIVE_FATAL)
        break;
    } else {
      // Explicit skip drives rar5_read_data_skip on a solid archive, which
      // extracts prior entries (advancing solid_offset) and runs filters.
      int rs = archive_read_data_skip(a);
      if (rs == ARCHIVE_FATAL)
        break;
    }
  }

  archive_entry_free(entry);
  archive_read_free(a);
  return 0;
}