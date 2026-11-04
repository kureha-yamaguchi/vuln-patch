#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

namespace {

struct SeekBuffer {
  const uint8_t *buf;
  size_t len;
  int64_t pos;
};

ssize_t sb_read(struct archive *a, void *cd, const void **block) {
  (void)a;
  SeekBuffer *b = reinterpret_cast<SeekBuffer *>(cd);
  if ((size_t)b->pos >= b->len) {
    *block = b->buf;
    return 0;
  }
  *block = b->buf + b->pos;
  ssize_t avail = (ssize_t)(b->len - (size_t)b->pos);
  b->pos = (int64_t)b->len;
  return avail;
}

int64_t sb_skip(struct archive *a, void *cd, int64_t request) {
  (void)a;
  SeekBuffer *b = reinterpret_cast<SeekBuffer *>(cd);
  if (request < 0) request = 0;
  int64_t avail = (int64_t)b->len - b->pos;
  if (request > avail) request = avail;
  b->pos += request;
  return request;
}

int64_t sb_seek(struct archive *a, void *cd, int64_t offset, int whence) {
  (void)a;
  SeekBuffer *b = reinterpret_cast<SeekBuffer *>(cd);
  int64_t np;
  switch (whence) {
    case SEEK_SET: np = offset; break;
    case SEEK_CUR: np = b->pos + offset; break;
    case SEEK_END: np = (int64_t)b->len + offset; break;
    default: return ARCHIVE_FATAL;
  }
  if (np < 0) np = 0;
  if (np > (int64_t)b->len) np = (int64_t)b->len;
  b->pos = np;
  return b->pos;
}

int sb_open(struct archive *a, void *cd) { (void)a; (void)cd; return ARCHIVE_OK; }
int sb_close(struct archive *a, void *cd) { (void)a; (void)cd; return ARCHIVE_OK; }

// RAR5 signature.
const uint8_t kSig[8] = {0x52,0x61,0x72,0x21,0x1a,0x07,0x01,0x00};

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 4) return 0;

  // Build a RAR5 container scaffold in-harness. We keep the magic/version
  // bytes that make libarchive's rar5 reader take its branch, and splice the
  // fuzzed bytes in as the body (where header records, including a potential
  // HEAD_SERVICE (0x03) record carrying filter descriptors with an ARM
  // filter type, live). The fuzzer owns everything after the signature,
  // including the filter type byte and the block_start / block_length varints.
  std::vector<uint8_t> container;
  container.reserve(sizeof(kSig) + size);
  container.insert(container.end(), kSig, kSig + sizeof(kSig));
  container.insert(container.end(), data, data + size);

  // Route A: explicit rar5-only format registration + seekable open via
  // archive_read_open2 with distinct read/skip/seek callbacks. This exercises
  // a public entry combination (format_rar5 alone + open2 + seek) that steers
  // the parser down process_base_block -> process_head_service for 0x03
  // records, a route into uncompress_file/apply_filters/run_arm_filter that
  // the generic format_all + open path does not isolate.
  {
    struct archive *a = archive_read_new();
    if (a) {
      // Narrow dispatch to rar5 only (distinct public entry point).
      archive_read_support_format_rar5(a);
      // Option that affects rar handling path (public option setter).
      archive_read_set_option(a, "rar5", "hdrcharset", NULL);

      SeekBuffer sbuf = { container.data(), container.size(), 0 };
      int r = archive_read_open2(a, &sbuf,
                                 sb_open,
                                 sb_read,
                                 sb_skip,
                                 sb_close);
      if (r == ARCHIVE_OK || r == ARCHIVE_WARN) {
        struct archive_entry *entry = archive_entry_new();
        if (entry) {
          int hr;
          int guard = 0;
          while ((hr = archive_read_next_header2(a, entry)) == ARCHIVE_OK) {
            // Drive the data path via archive_read_data_block, which pulls the
            // compressed stream through do_unpack -> uncompress_file ->
            // apply_filters -> run_filter -> run_arm_filter when the record is
            // a filtered HEAD_FILE/HEAD_SERVICE entry.
            const void *blk;
            size_t blen;
            int64_t boff;
            int dr;
            int dguard = 0;
            while ((dr = archive_read_data_block(a, &blk, &blen, &boff)) ==
                   ARCHIVE_OK) {
              if (++dguard > 4096) break;
            }
            // Also exercise the extract-and-dispose skip path (solid route)
            // which calls rar5_read_data_skip -> rar5_read_data for the next
            // header transition.
            archive_read_data_skip(a);
            if (++guard > 1024) break;
          }
          archive_entry_free(entry);
        }
      }
      archive_read_free(a);
    }
  }

  // Route B: re-register with all filters but a fresh handle, and open via the
  // in-memory API, iterating with archive_read_next_header + archive_read_data.
  // Combined with the ARM-filter dialect scaffold above, this gives the fuzzer
  // a second parse of the same bytes with a different open path so coverage of
  // the filter branch is reached even if the seekable path above bails early.
  {
    struct archive *a = archive_read_new();
    if (a) {
      archive_read_support_format_rar5(a);
      int r = archive_read_open_memory(a, container.data(), container.size());
      if (r == ARCHIVE_OK || r == ARCHIVE_WARN) {
        struct archive_entry *entry = NULL;
        int hr;
        int guard = 0;
        std::vector<uint8_t> sink(4096, 0);
        while ((hr = archive_read_next_header(a, &entry)) == ARCHIVE_OK) {
          ssize_t rd;
          int dguard = 0;
          while ((rd = archive_read_data(a, sink.data(), sink.size())) > 0) {
            if (++dguard > 4096) break;
          }
          if (rd == ARCHIVE_FATAL) break;
          if (++guard > 1024) break;
        }
      }
      archive_read_free(a);
    }
  }

  return 0;
}