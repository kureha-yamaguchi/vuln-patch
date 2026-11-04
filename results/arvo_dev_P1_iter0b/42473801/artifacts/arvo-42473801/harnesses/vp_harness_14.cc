#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <string>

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

// Fully decode the archive, recording a compact summary of what the
// decoder produced for every entry: the pathname, the declared size, and
// a fold/length over the actual extracted data stream. This exercises the
// run_filter / run_e8e9_filter / circular_memcpy region through the
// archive_read_data path (do_unpack -> uncompress_file -> ... ), which is
// distinct from the rar5_read_data_skip path in process_base_block.
struct Summary {
  std::vector<std::string> names;
  std::vector<int64_t> sizes;
  std::vector<uint64_t> folds;     // order-sensitive fold over extracted bytes
  std::vector<uint64_t> byte_lens; // total extracted bytes per entry
  int entry_count = 0;
  bool decode_error = false;
};

uint64_t fold_bytes(uint64_t acc, const uint8_t *p, size_t n) {
  for (size_t i = 0; i < n; i++) {
    acc = (acc * 1099511628211ULL) ^ (uint64_t)p[i];
  }
  return acc;
}

Summary decode_once(const uint8_t *data, size_t size) {
  Summary s;
  struct archive *a = archive_read_new();
  if (!a) {
    s.decode_error = true;
    return s;
  }

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    s.decode_error = true;
    return s;
  }

  struct archive_entry *entry;
  std::vector<uint8_t> data_buffer(65536, 0);

  for (;;) {
    int hr = archive_read_next_header(a, &entry);
    if (hr == ARCHIVE_EOF)
      break;
    if (hr == ARCHIVE_FATAL) {
      s.decode_error = true;
      break;
    }
    if (hr == ARCHIVE_RETRY)
      continue;

    const char *pn = archive_entry_pathname(entry);
    s.names.push_back(pn ? std::string(pn) : std::string());
    s.sizes.push_back(archive_entry_size(entry));

    uint64_t fold = 1469598103934665603ULL;
    uint64_t total = 0;
    ssize_t r;
    // This loop drives rar5_read_data -> do_unpack -> uncompress_file ->
    // do_uncompress_file -> apply_filters -> run_filter -> run_e8e9_filter.
    while ((r = archive_read_data(a, data_buffer.data(),
                                  data_buffer.size())) > 0) {
      fold = fold_bytes(fold, data_buffer.data(), (size_t)r);
      total += (uint64_t)r;
      // Bound work so pathological inputs don't time out.
      if (total > (uint64_t)64 * 1024 * 1024)
        break;
    }
    if (r == ARCHIVE_FATAL) {
      s.decode_error = true;
    }
    s.folds.push_back(fold);
    s.byte_lens.push_back(total);
    s.entry_count++;

    if (s.entry_count > 4096)
      break;
  }

  archive_read_free(a);
  return s;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's bytes-to-API mapping intact: the raw
  // (data, size) IS the archive image, fed verbatim to archive_read_open
  // via the same single-shot reader callback. This preserves the recorded
  // PoC as a valid seed and drives the SAME rar5 filter region, but through
  // the archive_read_data extraction path and twice, enabling a
  // determinism oracle that no sanitizer performs.

  // First decode.
  Summary s1 = decode_once(data, size);

  // Second, independent decode of the exact same input bytes. A correct
  // decoder is a pure function of its input: a fresh archive context fed
  // identical bytes must produce an identical sequence of entries and an
  // identical extracted byte stream. Divergence means decoder output
  // depends on leftover/uninitialised state (e.g. the window_buf / filter
  // machinery reading past its allocation and picking up whatever heap
  // bytes happen to be there) -- the exact root cause behind the
  // circular_memcpy over-read, surfaced as a wrong-output bug even when
  // ASan doesn't flag a particular run.
  Summary s2 = decode_once(data, size);

  // Only compare when both runs completed their traversal in the same
  // error state; if one hit a hard decode error the comparison isn't
  // meaningful (the library legitimately rejected the stream).
  if (s1.decode_error == s2.decode_error) {
    if (s1.entry_count != s2.entry_count) {
      fprintf(stderr,
              "[oracle:rar5-determinism] entry count differs between "
              "identical decodes: %d vs %d\n",
              s1.entry_count, s2.entry_count);
      std::abort();
    }

    size_t n = s1.folds.size();
    if (n == s2.folds.size()) {
      for (size_t i = 0; i < n; i++) {
        if (s1.sizes[i] != s2.sizes[i]) {
          fprintf(stderr,
                  "[oracle:rar5-determinism] declared size for entry %zu "
                  "differs: %lld vs %lld\n",
                  i, (long long)s1.sizes[i], (long long)s2.sizes[i]);
          std::abort();
        }
        if (s1.byte_lens[i] != s2.byte_lens[i]) {
          fprintf(stderr,
                  "[oracle:rar5-determinism] extracted byte length for "
                  "entry %zu differs: %llu vs %llu\n",
                  i, (unsigned long long)s1.byte_lens[i],
                  (unsigned long long)s2.byte_lens[i]);
          std::abort();
        }
        if (s1.folds[i] != s2.folds[i]) {
          fprintf(stderr,
                  "[oracle:rar5-determinism] extracted data content for "
                  "entry %zu differs between identical decodes "
                  "(fold %016llx vs %016llx) -- decoder output depends on "
                  "non-input state (likely out-of-bounds window read)\n",
                  i, (unsigned long long)s1.folds[i],
                  (unsigned long long)s2.folds[i]);
          std::abort();
        }
        if (i < s1.names.size() && i < s2.names.size() &&
            s1.names[i] != s2.names[i]) {
          fprintf(stderr,
                  "[oracle:rar5-determinism] pathname for entry %zu differs "
                  "between identical decodes\n",
                  i);
          std::abort();
        }
      }
    }
  }

  return 0;
}