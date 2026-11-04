#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// Minimal in-memory reader for libarchive. We return the whole buffer at once.
namespace {

struct Buffer {
  const uint8_t *buf;
  size_t len;
};

la_ssize_t reader_callback(struct archive *a, void *client_data,
                           const void **block) {
  (void)a;
  Buffer *buffer = reinterpret_cast<Buffer *>(client_data);
  *block = buffer->buf;
  la_ssize_t len = static_cast<la_ssize_t>(buffer->len);
  buffer->len = 0;
  return len;
}

// RAR5 signature: "Rar!" 0x1A 0x07 0x01 0x00
static const uint8_t kRar5Sig[8] = {0x52, 0x61, 0x72, 0x21, 0x1a,
                                    0x07, 0x01, 0x00};

}  // namespace

// This harness anchors on the recorded RAR5 PoC shape (RAR5 container whose
// first compressed block header requests a Huffman table), but biases the
// first block header toward "table present" with a deliberately short
// table region so that parse_tables() -> read_bits_16() runs and reads a few
// bytes past a small block buffer. That is the H1 sibling: the same 3-byte
// over-read, reached through the table-loading path rather than the
// do_uncompress_block literal-decode loop.
//
// We do NOT hard-code the PoC; we emit the fixed RAR5 magic and then splice
// the fuzz bytes directly into the body (headers + block header byte + table
// bytes), leaving the container-shaping fields under the fuzzer's control.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need at least one control byte beyond the signature's worth of payload.
  if (size < 1)
    return 0;

  // Carve one control byte that steers how aggressively we force the
  // table-present bit and truncate the trailing bytes. Give the fuzzer the
  // full range of this byte (no clamping to "safe" values).
  const uint8_t ctrl = data[0];
  const uint8_t *payload = data + 1;
  size_t payload_len = size - 1;

  // Build the container: signature followed by the (possibly mutated) body.
  // The body is the fuzzer-owned payload, into which real RAR5 headers will
  // have been / can be formed by mutation. We additionally OR the
  // "table present" oriented bit pattern into an early byte of the payload so
  // that, once the fuzzer has shaped a valid-enough compressed FILE block, the
  // first block header is biased toward requesting Huffman tables.
  std::vector<uint8_t> container;
  container.reserve(sizeof(kRar5Sig) + payload_len);
  container.insert(container.end(), kRar5Sig, kRar5Sig + sizeof(kRar5Sig));
  container.insert(container.end(), payload, payload + payload_len);

  // Bias: set the low bit of a late payload byte (where a compressed block
  // header is likely to sit after the FILE base header) toward signalling a
  // table-present block, and optionally trim the tail to starve read_ahead so
  // the table bytes end just short of what read_bits_16 wants. The exact
  // offsets are heuristic; mutations do the real work. We only nudge when the
  // control byte asks us to, so the anchor PoC (ctrl may be anything) still
  // flows unmodified often enough.
  if (!container.empty()) {
    if (ctrl & 0x01) {
      // Nudge a header-ish byte to request a table. bf_is_table_present reads
      // a bit in the compressed block header; perturbing a mid-body byte
      // increases the chance a block header carries that bit after mutation.
      size_t idx = sizeof(kRar5Sig) +
                   (payload_len ? (ctrl % (payload_len)) : 0);
      if (idx < container.size())
        container[idx] |= 0x80;
    }
    if ((ctrl & 0x02) && container.size() > sizeof(kRar5Sig) + 4) {
      // Truncate the tail so the table/bit region ends 1-2 bytes short,
      // which is exactly the condition read_bits_16 over-reads under.
      size_t drop = 1 + (ctrl % 3);  // drop 1..3 trailing bytes
      if (container.size() > sizeof(kRar5Sig) + drop)
        container.resize(container.size() - drop);
    }
  }

  struct archive *a = archive_read_new();
  if (a == nullptr)
    return 0;

  // RAR5-only route: register just the rar5 format (distinct from the generic
  // format_all path the reference harness uses), and enable filters so any
  // outer wrapper still decodes.
  archive_read_support_filter_all(a);
  archive_read_support_format_rar5(a);

  Buffer buffer = {container.data(), container.size()};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = nullptr;
  for (int n = 0; n < 8; ++n) {
    int ret = archive_read_next_header(a, &entry);
    if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
      break;
    if (ret == ARCHIVE_RETRY)
      continue;

    // Drive the entry through archive_read_data_block (a different public
    // entry point than archive_read_data). This still lands in
    // rar5_read_data -> do_unpack -> uncompress_file -> ... -> process_block,
    // where a table-present first block routes into parse_tables ->
    // read_bits_16 before the do_uncompress_block loop guard applies.
    const void *block = nullptr;
    size_t block_size = 0;
    la_int64_t offset = 0;
    int dr;
    int guard = 0;
    while ((dr = archive_read_data_block(a, &block, &block_size, &offset)) ==
           ARCHIVE_OK) {
      if (++guard > 4096)
        break;
      if (block_size == 0)
        break;
    }
    if (dr == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
  return 0;
}