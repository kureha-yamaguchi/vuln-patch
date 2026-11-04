#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// In-memory reader feeding the whole buffer in one shot.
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
  // We want the fuzzer to be able to reproduce / mutate the recorded PoC,
  // which is itself a complete RAR5 container. The PoC first bytes are the
  // RAR5 signature "Rar!\x1a\x07\x01\x00". If the input already looks like a
  // RAR5 archive, pass it through verbatim so the seed maps directly to the
  // API the same way the reference harness does. Otherwise, we splice the
  // fuzz bytes into a minimal RAR5-solid scaffold so the fuzzer starts inside
  // the right dialect (solid archive -> skip-via-extract -> filters).

  static const uint8_t rar5_sig[8] =
      {0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00};

  std::vector<uint8_t> container;

  bool looks_like_rar5 =
      (size >= sizeof(rar5_sig) &&
       memcmp(data, rar5_sig, sizeof(rar5_sig)) == 0);

  if (looks_like_rar5) {
    // Anchor: feed the real container bytes straight through, exactly as the
    // reference harness turns (data,size) into the reader buffer. This keeps
    // the recorded PoC a valid seed and lets mutations vary the filter
    // descriptor var-ints (block_start / block_length / filter type) that the
    // root cause says are attacker-controlled.
    container.assign(data, data + size);
  } else {
    // Scaffold path: emit the fixed RAR5 signature, then splice the fuzz bytes
    // into the body where the headers and compressed stream (including the
    // filter descriptors) live. We deliberately do NOT clamp any value; the
    // whole range of the spliced bytes is handed to the parser so the filter
    // block_length / block_start fields can take any value the fuzzer picks.
    container.insert(container.end(), rar5_sig, rar5_sig + sizeof(rar5_sig));
    if (size > 0)
      container.insert(container.end(), data, data + size);
    // Provide a little trailing slack so read_ahead() for small headers can
    // succeed on short inputs; zeros are harmless filler.
    for (int i = 0; i < 16; ++i)
      container.push_back(0x00);
  }

  if (container.empty())
    return 0;

  struct archive *a = archive_read_new();
  if (!a)
    return 0;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {container.data(), container.size()};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  // NEW ROUTE: use archive_read_next_header2 with an externally owned entry
  // (a public entry point the accepted harnesses do not call), and drive data
  // via archive_read_data_block (also not in the accepted set). The header
  // loop reaches process_base_block, which for a HEAD_SERVICE record calls
  // process_head_service -> rar5_read_data_skip -> rar5_read_data -> ... ->
  // apply_filters -> run_filter on solid archives. This exercises the
  // run_filter filtered_buf = malloc(flt->block_length) sizing site and the
  // subsequent window copy against an attacker-chosen, unvalidated
  // block_length / block_start, which is the H4 root cause.
  struct archive_entry *entry = archive_entry_new();
  if (!entry) {
    archive_read_free(a);
    return 0;
  }

  int header_iters = 0;
  int hr;
  while ((hr = archive_read_next_header2(a, entry)) == ARCHIVE_OK) {
    // Drive the extraction path through archive_read_data_block, which calls
    // into rar5_read_data / do_unpack directly for the current entry.
    const void *db_buf;
    size_t db_size;
    la_int64_t db_off;
    int dr;
    int data_iters = 0;
    while ((dr = archive_read_data_block(a, &db_buf, &db_size, &db_off)) ==
           ARCHIVE_OK) {
      if (++data_iters > 4096)
        break;
    }
    if (dr == ARCHIVE_FATAL)
      break;

    // Also exercise the explicit skip path (solid archives extract-then-skip),
    // which is the exact route the recorded crash traversed, but now entered
    // from the header2 loop rather than the reference harness's loop.
    if (archive_read_data_skip(a) == ARCHIVE_FATAL)
      break;

    if (++header_iters > 256)
      break;
  }

  archive_entry_free(entry);
  archive_read_free(a);
  return 0;
}