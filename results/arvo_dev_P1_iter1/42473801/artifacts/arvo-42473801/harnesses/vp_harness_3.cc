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

// Observe the entry metadata that RAR5 filter state is supposed to stay
// consistent with. An invariant that MUST hold for any correct unpacker:
// the number of bytes the unpacker has produced/consumed for a file never
// exceeds the file's declared uncompressed size. The library enforces this
// in rar5_read_data() ONLY when !skip_mode; the solid-archive skip path
// (rar5_read_data_skip -> rar5_read_data with skip_mode>0) bypasses the
// check, which is exactly the sizing assumption circular_memcpy relies on.
// We cannot read rar->cstate directly, but we CAN cross-check the public
// contract: total bytes returned by archive_read_data for one entry must
// not exceed archive_entry_size() when that size is known/positive.

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // Keep the reference harness's exact bytes-to-API mapping so the recorded
  // PoC remains a valid seed: the whole (data,size) buffer is the archive.
  struct archive *a = archive_read_new();
  if (!a)
    return 0;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  const size_t kPage = 4096;
  std::vector<uint8_t> data_buffer(kPage, 0);

  struct archive_entry *entry = nullptr;
  int header_count = 0;

  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++header_count > 4096)
      break;

    // ---- EXPLORE: drive the parsed entry object through a range of
    // public query/transform APIs that the generic reference harness never
    // calls. These cover archive_entry_* depth-2 functions and exercise the
    // service/file header parse results without touching the anchored path.
    const char *path = archive_entry_pathname(entry);
    (void)path;
    (void)archive_entry_pathname_utf8(entry);
    (void)archive_entry_mode(entry);
    (void)archive_entry_filetype(entry);
    (void)archive_entry_mtime(entry);
    (void)archive_entry_mtime_nsec(entry);
    (void)archive_entry_is_encrypted(entry);
    (void)archive_entry_symlink(entry);

    la_int64_t declared_size = -1;
    int size_is_set = archive_entry_size_is_set(entry);
    if (size_is_set)
      declared_size = archive_entry_size(entry);

    // Round-trip style check on entry metadata: setting the size we just
    // read back must be observable identically (idempotence of the entry
    // accessor contract). Only assert when the library claimed a valid size.
    if (size_is_set && declared_size >= 0) {
      archive_entry_set_size(entry, declared_size);
      if (archive_entry_size(entry) != declared_size) {
        fprintf(stderr,
                "[oracle:entry-size-roundtrip] archive_entry size accessor "
                "not idempotent: set %lld got %lld\n",
                (long long)declared_size,
                (long long)archive_entry_size(entry));
        std::abort();
      }
    }

    // ---- ANCHOR + sibling path: consume the data stream. This routes the
    // SAME input bytes into use_data/do_unpack -> uncompress_file ->
    // do_uncompress_file -> apply_filters -> run_filter -> run_e8e9_filter
    // -> circular_memcpy. We additionally track the produced byte count and
    // cross-check it against the declared uncompressed size: a correct
    // unpacker must never emit more bytes than the file advertises, and a
    // filter whose block_start/block_length exceed the window (the root
    // cause) manifests here as over-production even on builds where the
    // raw heap-overflow was merely masked.
    la_int64_t total_produced = 0;
    for (;;) {
      ssize_t r = archive_read_data(a, data_buffer.data(), data_buffer.size());
      if (r == 0)
        break;
      if (r < 0)
        break;  // ARCHIVE_FATAL / WARN surfaced as negative
      total_produced += (la_int64_t)r;

      if (size_is_set && declared_size >= 0 &&
          total_produced > declared_size) {
        // The library's own guard ("Unpacker has written too many bytes")
        // is skip_mode-gated; this oracle fires on the non-skip read path
        // if a filter's range sizing let the producer exceed the declared
        // uncompressed size — the same assumption circular_memcpy trusts.
        fprintf(stderr,
                "[oracle:overproduce] emitted %lld bytes for entry whose "
                "declared uncompressed size is %lld\n",
                (long long)total_produced, (long long)declared_size);
        std::abort();
      }

      // Bound total work so a benign large file doesn't spin forever.
      if (total_produced > (la_int64_t)(1 << 30))
        break;
    }
  }

  archive_read_free(a);
  return 0;
}