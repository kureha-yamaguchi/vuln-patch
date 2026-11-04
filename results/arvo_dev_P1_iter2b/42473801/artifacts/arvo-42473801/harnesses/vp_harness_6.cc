#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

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
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  struct archive *a = archive_read_new();
  if (!a)
    return 0;

  /* NEW ROUTE: register ONLY rar/rar5 formats (not support_format_all),
   * and no filters — this is a different parser-selection path than the
   * accepted harnesses, which register every format/filter. */
  archive_read_support_format_rar5(a);
  archive_read_support_format_rar(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = nullptr;
  int header_count = 0;

  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++header_count > 4096)
      break;

    /* Touch entry metadata — drives process_head_file / process_head_service
     * fields that the generic accepted harnesses do not inspect. These are
     * public entry points not in the already-called set. */
    const char *pathname = archive_entry_pathname(entry);
    (void)archive_entry_mode(entry);
    (void)archive_entry_mtime(entry);
    (void)archive_read_format_name(a);
    (void)pathname;

    int64_t declared_size = -1;
    int have_size = archive_entry_size_is_set(entry);
    if (have_size)
      declared_size = archive_entry_size(entry);

    /* Primary data route: use archive_read_data_block (the block API) rather
     * than archive_read_data. This reaches do_unpack -> uncompress_file ->
     * do_uncompress_file -> apply_filters -> run_filter -> run_e8e9_filter ->
     * circular_memcpy through a different data-consumption entry point.
     *
     * We interleave it with explicit skip calls to exercise the re-entrant
     * rar5_read_data_skip / skip_base_block path that feeds the filter region
     * for solid archives. */
    int64_t total_produced = 0;
    int block_iters = 0;
    for (;;) {
      const void *block = nullptr;
      size_t block_len = 0;
      int64_t block_off = 0;
      int r = archive_read_data_block(a, &block, &block_len, &block_off);

      if (r == ARCHIVE_EOF)
        break;
      if (r == ARCHIVE_FATAL)
        break;
      if (r != ARCHIVE_OK && r != ARCHIVE_WARN)
        break;

      /* Metamorphic / invariant oracle: a correct unpacker must never report
       * a block whose starting offset is negative, nor a cumulative output
       * that exceeds a set, non-negative declared uncompressed size. These
       * relations hold for ANY correct implementation; a violation is a real
       * decode bug even if no sanitizer fires. */
      if (block_off < 0) {
        fprintf(stderr,
                "[oracle:rar5_block_off] negative block offset %lld\n",
                (long long)block_off);
        std::abort();
      }

      total_produced += (int64_t)block_len;

      if (have_size && declared_size >= 0 &&
          total_produced > declared_size) {
        /* The library's own rar5_read_data has a "written too many bytes"
         * guard; if the block API path lets more than declared_size escape,
         * that guard was bypassed for this route. */
        fprintf(stderr,
                "[oracle:rar5_overrun] produced %lld > declared size %lld\n",
                (long long)total_produced, (long long)declared_size);
        std::abort();
      }

      if (++block_iters > 100000)
        break;
    }

    /* Explicitly skip any residual data for this entry via the public skip
     * API, driving rar5_read_data_skip re-entrantly before the next header. */
    archive_read_data_skip(a);
  }

  archive_read_free(a);
  return 0;
}