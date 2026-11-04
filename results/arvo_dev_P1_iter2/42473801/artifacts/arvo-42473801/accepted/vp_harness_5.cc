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

// Drive one archive handle over (data,size). Return a cheap signature of the
// header walk so two independent runs can be compared for divergence.
// signature = (header_count, first_entry_size_or_-1)
struct WalkResult {
  long header_count;
  long long first_size;
  bool first_size_set;
};

WalkResult drive(const uint8_t *data, size_t size, bool use_block_api) {
  WalkResult res;
  res.header_count = 0;
  res.first_size = -1;
  res.first_size_set = false;

  struct archive *a = archive_read_new();
  if (!a)
    return res;

  // Keep the reference harness's generic format/filter enablement so the
  // seed PoC still routes into rar5, but also explicitly add rar5 to make the
  // intent of this harness clear.
  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);
  archive_read_support_format_rar5(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return res;
  }

  std::vector<uint8_t> scratch(getpagesize(), 0);
  struct archive_entry *entry = nullptr;

  int hret;
  while ((hret = archive_read_next_header(a, &entry)) == ARCHIVE_OK) {
    res.header_count++;

    if (!res.first_size_set && entry != nullptr &&
        archive_entry_size_is_set(entry)) {
      res.first_size = (long long)archive_entry_size(entry);
      res.first_size_set = true;
    }

    // Two distinct ways of consuming the entry body. Both ultimately drive
    // do_unpack -> uncompress_file -> ... -> apply_filters -> run_filter ->
    // run_e8e9_filter -> circular_memcpy for solid/filtered rar5 content.
    if (use_block_api) {
      // archive_read_data_block is an uncovered public route into the same
      // decompression chain.
      const void *b = nullptr;
      size_t s = 0;
      la_int64_t off = 0;
      int r;
      while ((r = archive_read_data_block(a, &b, &s, &off)) == ARCHIVE_OK)
        ;
      if (r == ARCHIVE_FATAL)
        break;
    } else {
      ssize_t r;
      while ((r = archive_read_data(a, scratch.data(), scratch.size())) > 0)
        ;
      if (r == ARCHIVE_FATAL)
        break;
    }

    // Explicitly exercise the skip path as well; in solid rar5 archives this
    // re-enters rar5_read_data_skip -> rar5_read_data -> do_unpack, which is
    // the alternate route into the filter/circular_memcpy region.
    if (archive_read_data_skip(a) == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
  return res;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // Route A: consume via archive_read_data_block (uncovered public entry) plus
  // explicit archive_read_data_skip, driving the rar5 filter chain.
  WalkResult a = drive(data, size, /*use_block_api=*/true);

  // Route B: independent handle, consume via archive_read_data. Same bytes,
  // same format support, should produce the same header-walk shape for any
  // correct deterministic implementation.
  WalkResult b = drive(data, size, /*use_block_api=*/false);

  // Metamorphic oracle: decoding the identical input through two independent
  // handles must agree on the number of successfully parsed headers and on the
  // first entry's declared size. A divergence here indicates nondeterministic
  // state leaking across the decompression/filter machinery (e.g. a partially
  // suppressed overflow fix that corrupts cstate differently depending on the
  // body-consumption path) -- a bug any correct implementation cannot have.
  if (a.header_count != b.header_count) {
    fprintf(stderr,
            "[oracle:rar5-walk-count] header count diverged between "
            "data_block route (%ld) and data route (%ld) for identical "
            "input\n",
            a.header_count, b.header_count);
    std::abort();
  }

  if (a.first_size_set != b.first_size_set ||
      (a.first_size_set && a.first_size != b.first_size)) {
    fprintf(stderr,
            "[oracle:rar5-first-size] first entry size diverged between "
            "routes (set=%d size=%lld) vs (set=%d size=%lld)\n",
            (int)a.first_size_set, a.first_size, (int)b.first_size_set,
            b.first_size);
    std::abort();
  }

  return 0;
}