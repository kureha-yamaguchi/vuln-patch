#include <stddef.h>
#include <stdint.h>
#include <vector>

#include "archive.h"

// Defensive variant-analysis harness for the RAR5 crc32 SEGV in
// archive_read_support_format_rar5.c (update_crc -> crc32).
//
// Root cause: the rar5 unpacker pushes a window data block (pointer + size)
// into push_data_ready, which hands it to update_crc / crc32 when
// stored_crc32 > 0. If the pushed pointer/size pair reaches crc32 with a
// pointer that walks off the allocated window buffer (bad frag sizes,
// solid_write_ptr, wrap handling), crc32 dereferences out-of-bounds memory.
//
// The reference harness drives the generic read loop. To open a NEW route
// into exactly the same region while preserving the PoC's byte-to-API
// mapping, we keep the identical reader_callback and archive_read_data
// driving (so the PoC still flows into rar5_read_data -> uncompress_file ->
// do_uncompress_file -> push_data -> push_data_ready -> update_crc -> crc32),
// but we also exercise the sibling entry points that feed the SAME context:
//   - archive_read_data_block  (the block-level reader path into rar5_read_data)
//   - archive_read_data_skip   (rar5_read_data_skip -> rar5_read_data, the
//                               skip-mode route into the window-buffer code)
// These are not called by the reference harness in the same interleaving,
// giving the fuzzer a new order of state transitions through the window
// push machinery.

struct Buffer {
  const uint8_t *buf;
  size_t len;
};

static ssize_t reader_callback(struct archive *a, void *client_data,
                               const void **block) {
  (void)a;
  Buffer *buffer = reinterpret_cast<Buffer *>(client_data);
  *block = buffer->buf;
  ssize_t len = buffer->len;
  buffer->len = 0;
  return len;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len) {
  struct archive *a = archive_read_new();
  if (a == NULL)
    return 0;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  // Identical byte-to-API mapping as the reference harness: whole (buf,len)
  // handed to the reader via a single-shot callback. This keeps the recorded
  // PoC a valid seed.
  Buffer buffer = {buf, len};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  // Use the first byte of the input (which the mutator can vary while the
  // raw bytes still reach the rar5 context) to pick which sibling read route
  // we interleave with the plain archive_read_data path. All routes drive the
  // SAME parsed rar5 window-buffer / crc machinery.
  const uint8_t mode = len > 0 ? buf[0] : 0;

  std::vector<uint8_t> data_buffer(4096, 0);
  struct archive_entry *entry = NULL;

  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    // Route A: plain archive_read_data loop (the anchored crash path, same as
    // the reference harness) -- this is what reproduces on the vulnerable
    // build when the PoC flows through.
    //
    // Route B: block-level reader, which enters rar5_read_data through
    // archive_read_data_block instead of archive_read_data. Different public
    // entry point into the identical region.
    //
    // Route C: archive_read_data_skip, which drives rar5_read_data_skip ->
    // rar5_read_data in skip mode, forcing the window buffer to be built up
    // via the solid-skip side effects.
    switch (mode & 0x03) {
      case 1: {
        // Block route first, then drain with data to force the window push.
        const void *block = NULL;
        size_t bsize = 0;
        int64_t boff = 0;
        la_ssize_t r;
        int guard = 0;
        while (archive_read_data_block(a, &block, &bsize, &boff) == ARCHIVE_OK) {
          if (++guard > 4096)
            break;
        }
        while ((r = archive_read_data(a, data_buffer.data(),
                                      data_buffer.size())) > 0) {
          ;
        }
        if (r == ARCHIVE_FATAL)
          goto done;
        break;
      }
      case 2: {
        // Skip route: exercise rar5_read_data_skip which re-enters the same
        // uncompress/window machinery with skip_mode semantics.
        if (archive_read_data_skip(a) == ARCHIVE_FATAL)
          goto done;
        break;
      }
      case 3: {
        // Interleave: one skip then a data drain, mixing skip_mode and normal
        // window pushes against the same context.
        archive_read_data_skip(a);
        la_ssize_t r;
        while ((r = archive_read_data(a, data_buffer.data(),
                                      data_buffer.size())) > 0) {
          ;
        }
        if (r == ARCHIVE_FATAL)
          goto done;
        break;
      }
      default: {
        // Anchor route: identical to the reference harness, preserving the
        // exact path the PoC was shaped for.
        la_ssize_t r;
        while ((r = archive_read_data(a, data_buffer.data(),
                                      data_buffer.size())) > 0) {
          ;
        }
        if (r == ARCHIVE_FATAL)
          goto done;
        break;
      }
    }
  }

done:
  archive_read_free(a);
  return 0;
}