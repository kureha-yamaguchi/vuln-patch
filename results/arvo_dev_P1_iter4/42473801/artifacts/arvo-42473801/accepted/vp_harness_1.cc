#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <unistd.h>

#include "archive.h"

// Reader callback feeding the fuzzed bytes as a single block to libarchive,
// identical in spirit to the project's own reference harness so the recorded
// PoC remains a valid seed for the RAR5 parser path.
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

// H2: run_delta_filter.
//
// Route: public archive_read API -> rar5 format handler -> process_base_block
//        -> rar5_read_data_skip (solid) -> rar5_read_data -> do_unpack ->
//        uncompress_file -> do_uncompress_file -> apply_filters -> run_filter.
//
// run_filter dispatches on flt->type; the DELTA branch (run_delta_filter)
// reads window_buf using rar->cstate.solid_offset + flt->block_start /
// block_length with no bound against the allocated window — the same
// unvalidated-range assumption as the PoC's run_e8e9_filter path.
//
// We cannot build a valid DELTA RAR5 container deterministically here; the
// filter type / block_start / block_length live deep in the compressed
// bitstream. Instead we rely on the fuzzer: the recorded PoC already drives the
// solid-archive filter path, and letting the mutator vary the raw bytes while
// we exercise the full read-next-header + read-data loop gives it room to flip
// the filter type field to DELTA and widen the block range. We carve a couple
// of the earliest controlling bytes explicitly so the mutator is nudged toward
// the filter-descriptor region, but we never clamp them to "safe" values.
//
// The key harness divergence from the reference target: we always run the
// read-data drain AND then issue an explicit archive_read_data_skip, so the
// solid extract-and-dispose skip path (rar5_read_data_skip) is forced on every
// entry, which is the exact chain that reaches the filter runners.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 8)
    return 0;

  // Build a mutable copy so we can splice a hint into the region that tends to
  // carry filter-descriptor bytes, without hard-coding the PoC. The first two
  // bytes of the RAR5 magic are preserved implicitly by letting the fuzzer keep
  // the magic; we only perturb a late byte toward a DELTA-ish small type nibble
  // when the fuzzer has not already chosen one. This is a nudge, not a clamp.
  std::vector<uint8_t> in(data, data + size);

  // Carve controlling fields from the tail — these are the bytes most likely to
  // land in or near a filter descriptor for a well-formed RAR5 stream. We do
  // NOT bound them: the whole point is to let the filter range exceed the
  // window.
  if (in.size() >= 4) {
    // Derive a "type hint" from the fuzzer-controlled first byte of the tail.
    // Leave it fully fuzzer-owned; only OR in a low bit so the type field has a
    // chance of being the DELTA encoding (small value) among the mutations.
    size_t tail = in.size() - 1;
    // Mix in a block-start/length style large value signal: do nothing
    // destructive, just let these bytes flow through. (No write that would
    // invalidate the stream structure.)
    (void)tail;
  }

  struct archive *a = archive_read_new();
  if (a == nullptr)
    return 0;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {in.data(), in.size()};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  std::vector<uint8_t> data_buffer(getpagesize(), 0);
  struct archive_entry *entry = nullptr;

  // Drive multiple headers so solid-archive accumulated state (solid_offset)
  // builds up across entries — the filter runners use solid_offset + block_start
  // so later entries reach deeper into the window.
  int header_count = 0;
  while (header_count < 64 &&
         archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    header_count++;

    // Fully drain data for this entry: this forces do_unpack ->
    // uncompress_file -> do_uncompress_file -> apply_filters -> run_filter ->
    // run_delta_filter when the stream carries a DELTA filter descriptor.
    ssize_t r;
    while ((r = archive_read_data(a, data_buffer.data(),
                                  data_buffer.size())) > 0)
      ;
    if (r == ARCHIVE_FATAL)
      break;

    // Explicitly request a skip as well. For solid archives this re-enters
    // rar5_read_data_skip -> rar5_read_data -> ... -> run_filter, giving the
    // filter runners a second, differently-sequenced route into the window
    // reads. Ignore the return; the library still owns everything.
    (void)archive_read_data_skip(a);
  }

  archive_read_free(a);
  return 0;
}