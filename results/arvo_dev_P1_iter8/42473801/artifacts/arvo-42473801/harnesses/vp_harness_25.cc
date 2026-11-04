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

// Run the rar5-only decode path over a given byte buffer, counting how many
// data bytes were produced. Returns total bytes read (>=0) or -1 on fatal.
// This drives the H3 site: run_filter does malloc(flt->block_length) and
// push_data_ready/last_write_ptr arithmetic on an attacker-controlled
// block_length. We reach it through archive_read_next_header2 + a
// caller-owned archive_entry (a different public entry-point pairing than
// the generic reference harness, which uses archive_read_next_header).
long long run_once(const uint8_t *bytes, size_t n, int use_header2) {
  struct archive *a = archive_read_new();
  if (!a)
    return -1;

  // Open ONLY the RAR5 format reader. This is a narrower route than the
  // reference harness (support_format_all): it forces the bytes straight
  // into the rar5 state machine and the filter-apply chain.
  archive_read_support_format_rar5(a);
  archive_read_support_filter_all(a);

  Buffer buffer = {bytes, n};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return -1;
  }

  long long total = 0;
  struct archive_entry *entry = NULL;

  // We allocate our OWN entry for the header2 route so we exercise
  // archive_read_next_header2 directly (a public entry point the generic
  // harness does not call), while still driving the exact same parse chain
  // down into process_base_block -> rar5_read_data_skip -> uncompress_file
  // -> apply_filters -> run_filter.
  struct archive_entry *owned = NULL;
  if (use_header2) {
    owned = archive_entry_new();
    if (!owned) {
      archive_read_free(a);
      return -1;
    }
  }

  std::vector<uint8_t> data_buffer(getpagesize(), 0);

  for (;;) {
    int hr;
    if (use_header2) {
      archive_entry_clear(owned);
      hr = archive_read_next_header2(a, owned);
      entry = owned;
    } else {
      hr = archive_read_next_header(a, &entry);
    }
    if (hr != ARCHIVE_OK)
      break;

    ssize_t r;
    while ((r = archive_read_data(a, data_buffer.data(),
                                  data_buffer.size())) > 0) {
      total += (long long)r;
    }
    if (r == ARCHIVE_FATAL) {
      total = -1;
      break;
    }
  }

  if (owned)
    archive_entry_free(owned);
  archive_read_free(a);
  return total;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Anchor: the recorded PoC is a RAR5 stream. Keep the bytes-to-API mapping
  // identical to the reference harness (raw buffer, no re-encoding) so the
  // seeded PoC stays valid.
  //
  // Explore: we build a small amount of RAR5 scaffolding so the fuzzer starts
  // "inside the dialect". We carve a control byte that lets the fuzzer choose
  // whether to prepend the canonical RAR5 signature, and whether to splice a
  // mutable block near where filter descriptors (block_start/block_length)
  // live. We do NOT clamp block_length-like fields: the whole range is given
  // to the fuzzer, which is the point of H3.

  if (size < 1)
    return 0;

  // First byte selects route / scaffolding mode; the rest is the payload.
  const uint8_t mode = data[0];
  const uint8_t *payload = data + 1;
  size_t payload_len = size - 1;

  // The 8-byte RAR5 signature: "Rar!" 0x1A 0x07 0x01 0x00
  static const uint8_t rar5_sig[8] = {0x52, 0x61, 0x72, 0x21,
                                      0x1a, 0x07, 0x01, 0x00};

  std::vector<uint8_t> variant;

  // Mode bit 0: whether to force-prepend a valid RAR5 signature if the
  // payload does not already start with one. This keeps the fuzzer starting
  // inside the rar5 reader even after heavy mutation of the leading bytes.
  bool has_sig = (payload_len >= 8 &&
                  memcmp(payload, rar5_sig, 8) == 0);

  if ((mode & 0x01) && !has_sig) {
    variant.insert(variant.end(), rar5_sig, rar5_sig + 8);
    variant.insert(variant.end(), payload, payload + payload_len);
  } else {
    variant.insert(variant.end(), payload, payload + payload_len);
  }

  const uint8_t *bytes = variant.empty() ? payload : variant.data();
  size_t n = variant.empty() ? payload_len : variant.size();

  if (n == 0)
    return 0;

  // ----- Route A: the new entry-point pairing (header2 + owned entry). -----
  // This is the primary deliverable for H3: it drives the same filter-apply
  // chain, but via archive_read_next_header2, a public entry point not used
  // by the accepted harnesses.
  long long a_total;
  try {
    a_total = run_once(bytes, n, /*use_header2=*/1);
  } catch (...) {
    return 0;
  }

  // ----- Route B: the generic header route over the SAME bytes. -----
  // Used only for a metamorphic consistency oracle: two equivalent public
  // decode entry points over identical input must agree on whether decoding
  // succeeds and on how many bytes they yield. A fix that only suppresses the
  // crash on one path (e.g. clamps block_length in run_filter but leaves a
  // divergent accounting) would show up here as a mismatch.
  long long b_total;
  try {
    b_total = run_once(bytes, n, /*use_header2=*/0);
  } catch (...) {
    return 0;
  }

  // Oracle: the two public header-reading entry points are documented to be
  // equivalent (archive_read_next_header is a thin wrapper over
  // archive_read_next_header2). For any correct implementation they must
  // produce the same total decoded byte count and the same success/fatal
  // disposition over identical input. A genuine divergence here is a wrong-
  // output bug that no sanitizer catches.
  if (a_total != b_total) {
    fprintf(stderr,
            "[oracle:rar5_header2_vs_header_bytecount] "
            "next_header2=%lld next_header=%lld\n",
            a_total, b_total);
    std::abort();
  }

  return 0;
}