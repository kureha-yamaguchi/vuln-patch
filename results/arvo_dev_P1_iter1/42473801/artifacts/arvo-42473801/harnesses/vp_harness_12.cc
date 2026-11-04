#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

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

/*
 * This harness drives libarchive's RAR5 reader toward the e8e9 filter /
 * circular_memcpy region. The reference generic harness drives
 * archive_read_next_header + archive_read_data; here we EXPLORE additional
 * paths first (header-only skip loop via a second archive, entry metadata
 * queries, data-block API) and then anchor on the same read path so the
 * recorded PoC still reaches circular_memcpy.
 *
 * Same bytes-to-API mapping as the reference harness: (data, size) is handed
 * to the reader callback verbatim, no length prefix, no re-encoding.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  /* -------- EXPLORE pass 1: header + skip-oriented traversal --------
   * This routes through process_base_block -> rar5_read_data_skip, which in
   * solid archives forces extraction (and thus the filter machinery) during
   * the *skip*, a different call order from the generic read-data loop. */
  {
    struct archive *a = archive_read_new();
    if (a) {
      archive_read_support_filter_all(a);
      archive_read_support_format_all(a);

      Buffer buffer = {data, size};
      if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) ==
          ARCHIVE_OK) {
        struct archive_entry *entry = NULL;
        int hdr_count = 0;
        while (archive_read_next_header(a, &entry) == ARCHIVE_OK &&
               hdr_count++ < 4096) {
          /* Query parsed entry metadata (archive_entry_* paths). These are
           * pure reads of the already-parsed header; they must not depend on
           * whether we later read the data, so touch them here first. */
          if (entry) {
            (void)archive_entry_pathname(entry);
            (void)archive_entry_size(entry);
            (void)archive_entry_mode(entry);
            (void)archive_entry_mtime(entry);
          }
          /* Skip the data explicitly: drives rar5_read_data_skip, which in
           * solid archives runs the uncompressor/filters while discarding
           * output. */
          int sr = archive_read_data_skip(a);
          if (sr == ARCHIVE_FATAL)
            break;
        }
      }
      archive_read_free(a);
    }
  }

  /* -------- EXPLORE pass 2 + ANCHOR: full read-data path --------
   * Fresh archive object so the state is clean. This is the path the recorded
   * PoC was shaped for; it reaches do_uncompress_file -> apply_filters ->
   * run_filter -> run_e8e9_filter -> circular_memcpy. */
  {
    struct archive *a = archive_read_new();
    if (!a)
      return 0;

    archive_read_support_filter_all(a);
    archive_read_support_format_all(a);

    Buffer buffer = {data, size};
    if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) !=
        ARCHIVE_OK) {
      archive_read_free(a);
      return 0;
    }

    std::vector<uint8_t> data_buffer(65536, 0);
    struct archive_entry *entry = NULL;
    int hdr_count = 0;

    while (archive_read_next_header(a, &entry) == ARCHIVE_OK &&
           hdr_count++ < 4096) {
      /* Record the declared size (if any) from the parsed entry so we can
       * run a metamorphic oracle against what we actually read out. */
      int has_size = entry ? archive_entry_size_is_set(entry) : 0;
      la_int64_t declared = (entry && has_size) ? archive_entry_size(entry) : 0;

      /* Use the data-block API variant (archive_read_data_block) to drive
       * use_data/do_unpack through a different public surface than the plain
       * archive_read_data copy loop. */
      la_int64_t total_out = 0;
      bool fatal = false;
      for (int iter = 0; iter < 1 << 20; ++iter) {
        const void *bptr = NULL;
        size_t bsize = 0;
        la_int64_t boff = 0;
        int r = archive_read_data_block(a, &bptr, &bsize, &boff);
        if (r == ARCHIVE_EOF)
          break;
        if (r == ARCHIVE_FATAL) {
          fatal = true;
          break;
        }
        if (r != ARCHIVE_OK && r != ARCHIVE_WARN)
          break;
        total_out += (la_int64_t)bsize;
        /* Guard against runaway loops on degenerate zero-size blocks. */
        if (bsize == 0 && iter > 1024)
          break;
      }

      /* -------- metamorphic / consistency oracle --------
       * For a correctly-decoded entry whose size is declared, the total number
       * of bytes the reader hands back for that entry must not exceed the
       * declared uncompressed size. The RAR5 reader itself enforces
       * "Unpacker has written too many bytes" internally (ARCHIVE_FATAL); if
       * the public data API nonetheless emits more than the declared size
       * without a fatal, that is a reader/accounting disagreement that no
       * sanitizer would flag. */
      if (!fatal && has_size && declared >= 0 && total_out > declared) {
        fprintf(stderr,
                "[oracle:rar5-overflow-output] emitted %lld bytes for entry "
                "declaring %lld bytes\n",
                (long long)total_out, (long long)declared);
        std::abort();
      }

      if (fatal)
        break;
    }

    archive_read_free(a);
  }

  return 0;
}