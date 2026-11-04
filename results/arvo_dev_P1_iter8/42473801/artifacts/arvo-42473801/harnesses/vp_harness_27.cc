#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "archive.h"
#include "archive_entry.h"

namespace {

struct Buffer {
  const uint8_t *buf;
  size_t len;
  size_t pos;
};

// Block reader that hands the whole buffer once (mirrors reference harness
// byte-to-API mapping: raw bytes, no prefix, no re-encoding).
ssize_t reader_callback(struct archive *a, void *client_data,
                        const void **block) {
  (void)a;
  Buffer *b = reinterpret_cast<Buffer *>(client_data);
  if (b->pos >= b->len) {
    *block = b->buf;
    return 0;
  }
  *block = b->buf + b->pos;
  ssize_t remaining = (ssize_t)(b->len - b->pos);
  b->pos = b->len;
  return remaining;
}

// A seek callback: drives archive_read_open2 through a path the plain
// reference harness (which passes NULL for seek) never exercises.
la_int64_t seek_callback(struct archive *a, void *client_data,
                         la_int64_t offset, int whence) {
  (void)a;
  Buffer *b = reinterpret_cast<Buffer *>(client_data);
  la_int64_t newpos;
  switch (whence) {
    case SEEK_SET: newpos = offset; break;
    case SEEK_CUR: newpos = (la_int64_t)b->pos + offset; break;
    case SEEK_END: newpos = (la_int64_t)b->len + offset; break;
    default: return ARCHIVE_FATAL;
  }
  if (newpos < 0) return ARCHIVE_FATAL;
  if (newpos > (la_int64_t)b->len) newpos = (la_int64_t)b->len;
  b->pos = (size_t)newpos;
  return newpos;
}

la_int64_t skip_callback(struct archive *a, void *client_data,
                         la_int64_t request) {
  (void)a;
  Buffer *b = reinterpret_cast<Buffer *>(client_data);
  if (request < 0) return 0;
  size_t avail = b->len - b->pos;
  if ((size_t)request > avail) request = (la_int64_t)avail;
  b->pos += (size_t)request;
  return request;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // ----- Route A: RAR5-only, block-based read via archive_read_data_block,
  //       driven through archive_read_open2 with seek + skip callbacks.
  // This is a different public entry point / callback configuration into the
  // same do_uncompress_file -> apply_filters -> run_filter region.
  {
    struct archive *a = archive_read_new();
    if (a) {
      // Restrict to RAR5 only so mutations stay inside the target dialect.
      archive_read_support_format_rar5(a);
      // Also allow the common filters so compressed-wrapped inputs reach rar5.
      archive_read_support_filter_all(a);

      Buffer buffer = {data, size, 0};

      // open2 lets us register a seek callback (unused by the reference
      // harness), exercising a distinct open path into the format reader.
      int opened = ARCHIVE_FATAL;
      try {
        archive_read_set_seek_callback(a, seek_callback);
        opened = archive_read_open2(a, &buffer,
                                    /*open*/ NULL,
                                    reader_callback,
                                    skip_callback,
                                    /*close*/ NULL);
      } catch (...) {
        archive_read_free(a);
        return 0;
      }

      if (opened == ARCHIVE_OK) {
        struct archive_entry *entry = NULL;
        int header_count = 0;
        while (header_count < 4096) {
          int r;
          try {
            r = archive_read_next_header(a, &entry);
          } catch (...) {
            break;
          }
          if (r != ARCHIVE_OK && r != ARCHIVE_WARN)
            break;
          header_count++;

          // Declared size for the oracle (may be -1 / unknown).
          la_int64_t declared = -1;
          try {
            if (archive_entry_size_is_set(entry))
              declared = archive_entry_size(entry);
          } catch (...) {
            break;
          }

          // Drain the entry via block API (a distinct consumer from the
          // reference harness's archive_read_data). This pushes the same
          // decompressed/filtered bytes through use_data/push_window_data.
          const void *block = NULL;
          size_t bsize = 0;
          la_int64_t boff = 0;
          la_int64_t accumulated = 0;
          la_int64_t last_end = -1;
          int blockret;
          int guard = 0;
          while (guard++ < 1 << 20) {
            try {
              blockret = archive_read_data_block(a, &block, &bsize, &boff);
            } catch (...) {
              archive_read_free(a);
              return 0;
            }
            if (blockret == ARCHIVE_EOF)
              break;
            if (blockret != ARCHIVE_OK && blockret != ARCHIVE_WARN)
              break;

            // ----- Oracle: block offsets must be monotonic and a block must
            // not advertise bytes it never produced. These relations hold for
            // any correct archive reader regardless of format; a filter that
            // overran its window would surface here as a block reaching beyond
            // the declared entry size even when ASan sees nothing (e.g. if a
            // fix merely clamped the copy but left the accounting wrong).
            if (boff < 0) {
              fprintf(stderr,
                      "[oracle:rar5-block-neg-offset] negative block offset "
                      "%lld with size %zu\n",
                      (long long)boff, bsize);
              std::abort();
            }
            if (last_end >= 0 && boff < last_end - (la_int64_t)bsize) {
              // Offsets jumping backwards past already-emitted data is an
              // internal consistency violation.
              fprintf(stderr,
                      "[oracle:rar5-block-offset-regress] offset %lld < "
                      "prev_end %lld\n",
                      (long long)boff, (long long)last_end);
              std::abort();
            }
            accumulated += (la_int64_t)bsize;
            last_end = boff + (la_int64_t)bsize;

            if (declared >= 0 && accumulated > declared) {
              // The reader emitted more bytes than the header declared. A
              // sound implementation (and the rar5_read_data "written too many
              // bytes" guard) must never let total output exceed the declared
              // unpacked size. If a filter overrun produced extra data that
              // slipped past that guard, this catches it without a sanitizer.
              fprintf(stderr,
                      "[oracle:rar5-overproduce] emitted %lld > declared %lld\n",
                      (long long)accumulated, (long long)declared);
              std::abort();
            }
          }
        }
      }
      archive_read_free(a);
    }
  }

  // ----- Route B: anchor. Replay the PoC byte-to-API mapping exactly as the
  // reference harness does, so the seeded PoC still reaches the original
  // run_filter / run_e8e9_filter site. Mutations of the PoC that alter the
  // filter block_length field drive run_filter's malloc(block_length) and the
  // subsequent copy here (hypothesis H3). We keep this LAST so that on the
  // fixed build Route A above has already run new code first.
  {
    struct archive *a2 = archive_read_new();
    if (!a2)
      return 0;

    try {
      archive_read_support_filter_all(a2);
      archive_read_support_format_all(a2);
    } catch (...) {
      archive_read_free(a2);
      return 0;
    }

    int opened2;
    try {
      // Same in-memory open the reference harness uses (single-shot reader).
      opened2 = archive_read_open_memory(a2, data, size);
    } catch (...) {
      archive_read_free(a2);
      return 0;
    }

    if (opened2 == ARCHIVE_OK) {
      struct archive_entry *entry = NULL;
      // Use a modest fixed read buffer like the reference harness.
      static const size_t kBuf = 4096;
      static uint8_t *scratch = (uint8_t *)malloc(kBuf);
      int hc = 0;
      while (scratch && hc < 4096) {
        int r;
        try {
          r = archive_read_next_header(a2, &entry);
        } catch (...) {
          break;
        }
        if (r != ARCHIVE_OK && r != ARCHIVE_WARN)
          break;
        hc++;
        ssize_t rd;
        int guard = 0;
        do {
          try {
            rd = archive_read_data(a2, scratch, kBuf);
          } catch (...) {
            rd = ARCHIVE_FATAL;
            break;
          }
        } while (rd > 0 && guard++ < (1 << 20));
        if (rd == ARCHIVE_FATAL)
          break;
      }
    }

    archive_read_free(a2);
  }

  return 0;
}