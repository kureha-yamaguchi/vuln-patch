#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// In-memory reader that serves the whole buffer once.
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

// RAR5 signature: "Rar!\x1a\x07\x01\x00"
static const uint8_t kRar5Sig[8] = {0x52,0x61,0x72,0x21,0x1a,0x07,0x01,0x00};

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // We need some minimum to build a meaningful container.
  if (size < 16)
    return 0;

  // ---------------------------------------------------------------------------
  // Build a variant RAR5 container IN the harness, steering the compressed
  // stream toward FILTER_DELTA definitions (H2). We splice the fuzz bytes into
  // the region after the signature, and additionally bias certain bytes toward
  // the RAR5 filter-type encoding for DELTA so the fuzzer lands inside the
  // right dialect instead of having to rediscover the magic.
  //
  // The anchor PoC already begins with "Rar!\x1a\x07\x01\x00" and uses the
  // E8E9 branch; here we keep the same bytes->reader mapping but prepend a
  // guaranteed-valid RAR5 signature so mutations that corrupt the leading
  // magic still reach the format handler, and we carve explicit control bytes
  // that bias the filter type toward DELTA.
  // ---------------------------------------------------------------------------

  // Carve a few control knobs from the front of the fuzz input.
  // These select how we assemble the spliced container; the fuzzer owns them.
  uint8_t mode      = data[0];          // route selector
  uint8_t delta_bias = data[1];         // how aggressively to inject DELTA markers
  uint8_t chan_byte = data[2];          // delta channel count hint

  const uint8_t *payload = data + 3;
  size_t payload_len = size - 3;

  std::vector<uint8_t> container;
  container.reserve(size + 32);

  // Always start with a valid RAR5 signature so the format probe succeeds and
  // we get into process_base_block / rar5_read_header deterministically.
  container.insert(container.end(), kRar5Sig, kRar5Sig + sizeof(kRar5Sig));

  // Splice the raw fuzz payload (this preserves the anchored bytes->API
  // mapping: the recorded PoC's body flows straight into the parser). We do
  // NOT re-encode it; the only change is the guaranteed signature prefix,
  // which the fuzzer can also reproduce by placing matching bytes.
  //
  // To bias the inner compressed stream toward FILTER_DELTA, when delta_bias
  // is high we sprinkle the RAR5 delta-filter type nibble into a copy of the
  // payload. FILTER_DELTA == 0 in libarchive's internal enum, but the on-wire
  // filter-type field is a small 3-bit value; we leave block_start/
  // block_length (which live deeper in the stream and come straight from the
  // fuzz bytes) entirely to the fuzzer — never clamped.
  if ((delta_bias & 0x80) && payload_len > 8) {
    std::vector<uint8_t> biased(payload, payload + payload_len);
    // Lightly nudge a scattering of bytes toward low filter-type codes so the
    // stream's filter descriptors are more likely to decode as DELTA/ARM
    // rather than only E8/E8E9. We keep the lengths/offsets untouched.
    size_t stride = 13 + (delta_bias & 0x0f);
    for (size_t i = 4; i + 1 < biased.size(); i += stride) {
      // Clear the high bits of this byte's low nibble to steer the 3-bit
      // filter-type field toward 0 (DELTA) / 1 while leaving most structure
      // intact so CRC/size fields the fuzzer discovered still line up.
      biased[i] = (uint8_t)(biased[i] & 0xF8);
    }
    // Inject a channel-count hint byte the delta filter reads.
    biased[5] = (uint8_t)((chan_byte & 0x1f) + 1);
    container.insert(container.end(), biased.begin(), biased.end());
  } else {
    container.insert(container.end(), payload, payload + payload_len);
  }

  // ---------------------------------------------------------------------------
  // Open the archive using ONLY the RAR5 format handler (not support_format_all)
  // so we stay firmly on the rar5 code path and the fuzzer's energy is spent on
  // the region of interest. This differs from the accepted set, which uses
  // support_format_all + the generic drive loop.
  // ---------------------------------------------------------------------------
  struct archive *a = archive_read_new();
  if (!a)
    return 0;

  archive_read_support_format_rar5(a);

  Buffer buffer = {container.data(), container.size()};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr)
          != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = nullptr;

  // Drive extraction. The NEW ROUTE here: we extract file data via
  // archive_read_data_block() (blockwise) rather than archive_read_data().
  // For solid RAR5 archives, reaching a *later* header forces
  // rar5_read_data_skip() to extract-and-dispose the prior solid member,
  // running apply_filters -> run_filter -> run_delta_filter on attacker
  // controlled block_start/block_length. We also, per-entry, both read blocks
  // AND skip, exercising process_head_service / skip_base_block style paths.
  int header_iters = 0;
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++header_iters > 64)
      break;

    // Primary driver: block-based extraction. This is a different public
    // entry into do_unpack -> uncompress_file -> apply_filters than the
    // archive_read_data() loop the accepted set uses.
    const void *block = nullptr;
    size_t block_size = 0;
    la_int64_t block_off = 0;

    int rd;
    int inner = 0;
    while ((rd = archive_read_data_block(a, &block, &block_size, &block_off))
               == ARCHIVE_OK) {
      // Metamorphic/consistency oracle: a correctly-produced data block must
      // never advertise a size whose end offset wraps negative or exceeds a
      // sane bound given a non-negative starting offset. This relation holds
      // for any correct implementation; a filter that copied an out-of-window
      // range could, after a fix that merely clamps the copy, still emit a
      // block whose (offset + size) arithmetic is inconsistent.
      if (block && block_size > 0) {
        if (block_off < 0) {
          fprintf(stderr,
                  "[oracle:rar5-neg-offset] data block offset negative: "
                  "%lld size=%zu\n",
                  (long long)block_off, block_size);
          std::abort();
        }
        // Overflow check on offset+size.
        if ((uint64_t)block_off + (uint64_t)block_size <
            (uint64_t)block_off) {
          fprintf(stderr,
                  "[oracle:rar5-size-wrap] offset+size wraps: off=%lld "
                  "size=%zu\n",
                  (long long)block_off, block_size);
          std::abort();
        }
      }
      if (++inner > 4096)
        break;
    }

    if (rd == ARCHIVE_FATAL)
      break;

    // Also exercise the explicit skip path on the current entry when the
    // fuzzer asks for it. For solid archives this re-enters the
    // extract-and-dispose filter machinery (rar5_read_data_skip) — a second,
    // distinct driver for the same region.
    if (mode & 0x01) {
      if (archive_read_data_skip(a) == ARCHIVE_FATAL)
        break;
    }
  }

  archive_read_free(a);
  return 0;
}