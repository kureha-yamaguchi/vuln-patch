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

// Run one full decode pass over (data,size) using a specific "mode":
//   mode 0: read header then archive_read_data loop (the classic path)
//   mode 1: read header then archive_read_data_skip (drives rar5_read_data_skip
//           through the _archive_read_next_header2 skip path on the *next*
//           header, exercising a different entry into the same region)
// Returns a compact signature of the sequence of outcomes so two independent
// passes can be compared for determinism (a metamorphic invariant that holds
// for any correct decoder regardless of how the overflow is fixed).
std::vector<int> decode_pass(const uint8_t *data, size_t size, int mode) {
  std::vector<int> sig;

  struct archive *a = archive_read_new();
  if (!a) return sig;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    sig.push_back(-1000);
    return sig;
  }

  std::vector<uint8_t> data_buffer(65536, 0);
  struct archive_entry *entry = nullptr;
  int header_count = 0;

  for (;;) {
    int hr = archive_read_next_header(a, &entry);
    sig.push_back(hr);
    if (hr != ARCHIVE_OK && hr != ARCHIVE_WARN)
      break;

    if (++header_count > 4096)
      break;

    if (mode == 1) {
      // Do NOT consume data; let the NEXT archive_read_next_header perform the
      // skip (rar5_read_data_skip via _archive_read_next_header2). For solid
      // rar5 archives this still unpacks/filters, re-entering the region along
      // a different call order than the archive_read_data loop.
      int sr = archive_read_data_skip(a);
      sig.push_back(sr);
      if (sr == ARCHIVE_FATAL)
        break;
    } else {
      ssize_t r;
      int guard = 0;
      while ((r = archive_read_data(a, data_buffer.data(),
                                    data_buffer.size())) > 0) {
        if (++guard > 100000) break;
      }
      sig.push_back((int)(r < 0 ? r : 0));
      if (r == ARCHIVE_FATAL)
        break;
    }
  }

  archive_read_free(a);
  return sig;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // Pass A: the skip-driven entry path into the rar5 unpack/filter region.
  // This reaches run_filter / run_e8e9_filter / circular_memcpy through
  // rar5_read_data_skip rather than through the archive_read_data loop, so if
  // a fix only hardened one caller the stack here differs.
  std::vector<int> sigA = decode_pass(data, size, 1);

  // Pass B: the classic data-loop entry path, over the SAME bytes.
  std::vector<int> sigB = decode_pass(data, size, 0);

  // Pass C: repeat the classic path a second time. Any correct decoder is a
  // pure function of its input: identical bytes must yield an identical
  // sequence of header/data outcomes. A divergence means decoder state leaked
  // between runs (e.g. a partially-clamped filter left the context in a
  // non-reproducible state) -- a bug no sanitizer flags.
  std::vector<int> sigC = decode_pass(data, size, 0);

  if (sigB != sigC) {
    fprintf(stderr,
            "[oracle:rar5-nondeterministic-decode] two identical decode "
            "passes produced different outcome sequences (lenB=%zu lenC=%zu)\n",
            sigB.size(), sigC.size());
    size_t n = sigB.size() < sigC.size() ? sigB.size() : sigC.size();
    for (size_t i = 0; i < n; i++) {
      if (sigB[i] != sigC[i]) {
        fprintf(stderr, "  first divergence at index %zu: %d vs %d\n", i,
                sigB[i], sigC[i]);
        break;
      }
    }
    std::abort();
  }

  (void)sigA;
  return 0;
}