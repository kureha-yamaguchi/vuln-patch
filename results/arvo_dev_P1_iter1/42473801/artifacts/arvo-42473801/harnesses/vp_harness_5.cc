#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <unistd.h>

#include "archive.h"
#include "archive_entry.h"

// Root cause (sibling-hunt):
//
// run_e8e9_filter() calls circular_memcpy(dst=filtered_buf, window=window_buf,
// mask=window_mask, start=solid_offset+block_start,
// end=solid_offset+block_start+block_length). The allocation that sizes the
// memory in the crash is init_unpack()'s window_buf; the overflow is a READ of
// window_buf past window_mask+1, because the filter's block_start/block_length
// (attacker-controlled via the filter descriptor in the compressed stream) are
// not validated against the actual size of window_buf / write_ptr before the
// copy. apply_filters() only checks write_ptr vs block_start/block_length, not
// the relationship to window_mask, and circular_memcpy indexes window with
// (i & mask) — so when solid_offset+block_start+block_length exceeds the
// window extent that was actually filled, the source read runs off the buffer.
//
// The already-walked path reaches the fault through rar5_read_data_skip()
// (solid archive, skip mode) invoked from process_base_block() during
// archive_read_next_header().  To add evidence we route the SAME input shape
// through a DIFFERENT entry point / call sequence of the same region:
//
//   - We iterate headers (rar5_read_header -> process_base_block), and for each
//     entry we actually pull the data with archive_read_data() in a loop.  That
//     drives do_unpack() -> uncompress_file() -> do_uncompress_file() ->
//     apply_filters() -> run_filter() directly (the NON-skip path), rather than
//     only via rar5_read_data_skip()'s solid-skip recursion.  The innermost
//     fault site is the same circular_memcpy, but the stack above it differs
//     (use_data/do_unpack driven by the public read-data API, with skip_mode==0
//     and the "written too many bytes" guard live), which exercises a call path
//     into the touched region the existing harness does not.
//
//   - We also add a metamorphic oracle that no sanitizer performs: the amount
//     of data the library hands back for an entry must never exceed the entry
//     size the header advertised (archive_entry_size).  A filter that writes a
//     mis-sized filtered_buf and pushes it as ready data can inflate the
//     delivered byte count past the declared size without tripping ASan.  That
//     relation is true for any correct extractor.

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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // Same bytes-to-API mapping as the reference harness: feed (data,size)
  // verbatim as the archive stream. No length prefix, no re-encoding.
  struct archive *a = archive_read_new();
  if (!a)
    return 0;

  // Explore sibling parsers/filters before anchoring on the rar5 path:
  // enabling all formats/filters lets the fuzzer's mutations steer the same
  // input into other format readers too, but the rar5 magic in the PoC keeps
  // the seed on the targeted path.
  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  std::vector<uint8_t> data_buffer(getpagesize(), 0);

  struct archive_entry *entry = nullptr;
  int header_ret;
  int entries = 0;

  while ((header_ret = archive_read_next_header(a, &entry)) == ARCHIVE_OK) {
    if (++entries > 4096)
      break;

    // Declared size from the header (metamorphic reference side).
    int64_t declared_size = -1;
    if (entry && archive_entry_size_is_set(entry))
      declared_size = archive_entry_size(entry);

    // Drive the NON-skip data path: do_unpack -> uncompress_file ->
    // do_uncompress_file -> apply_filters -> run_filter -> run_e8e9_filter.
    // This reaches the touched region via a different call sequence than the
    // rar5_read_data_skip() solid-skip route the existing harness walks.
    int64_t delivered = 0;
    ssize_t r;
    int chunks = 0;
    while ((r = archive_read_data(a, data_buffer.data(),
                                  data_buffer.size())) > 0) {
      delivered += (int64_t)r;

      // [oracle:rar5_delivered_exceeds_declared]
      // Any correct extractor delivers no more decompressed bytes for an entry
      // than the size advertised in its header. A filter that produces a
      // mis-sized / over-long filtered buffer (the same root-cause family as
      // the window_buf over-read) can inflate the delivered count past the
      // declared size without any memory-safety violation ASan would catch.
      if (declared_size >= 0 && delivered > declared_size) {
        fprintf(stderr,
                "[oracle:rar5_delivered_exceeds_declared] delivered=%lld "
                "declared=%lld\n",
                (long long)delivered, (long long)declared_size);
        std::abort();
      }

      if (++chunks > 1 << 20)
        break;
    }

    if (r == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
  return 0;
}