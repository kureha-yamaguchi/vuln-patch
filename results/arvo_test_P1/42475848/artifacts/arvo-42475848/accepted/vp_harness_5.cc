#include <stddef.h>
#include <stdint.h>
#include <vector>
#include "archive.h"

#include <fcntl.h>
#include <unistd.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>

// Route: RAR5-only reader opened via archive_read_open_memory, with entry
// data drained through archive_read_data_into_fd (which internally pulls
// archive_read_data_block -> rar5_read_data -> do_unpack -> uncompress_file
// -> push_window_data -> push_data -> push_data_ready -> update_crc -> crc32).
// A second pass over the same bytes exercises the skip path
// (rar5_read_data_skip) on alternating entries and small-chunk reads on the
// others, so window/solid state is built up differently before data is
// pushed out.

static int g_devnull = -1;

static void drain_small(struct archive *a, size_t chunk) {
  std::vector<uint8_t> buf(chunk ? chunk : 1, 0);
  la_ssize_t r;
  int guard = 0;
  while ((r = archive_read_data(a, buf.data(), buf.size())) > 0) {
    if (++guard > (1 << 20)) break;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0) return 0;
  if (g_devnull < 0) g_devnull = open("/dev/null", O_WRONLY);

  // Pass 1: RAR5-only, memory-backed, data dumped through into_fd.
  {
    struct archive *a = archive_read_new();
    archive_read_support_filter_all(a);
    archive_read_support_format_rar5(a);
    if (archive_read_open_memory(a, data, size) == ARCHIVE_OK) {
      struct archive_entry *entry;
      int entries = 0;
      while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
        int r;
        if (g_devnull >= 0) {
          r = archive_read_data_into_fd(a, g_devnull);
        } else {
          drain_small(a, 4096);
          r = ARCHIVE_OK;
        }
        if (r == ARCHIVE_FATAL) break;
        if (++entries > 4096) break;
      }
    }
    archive_read_free(a);
  }

  // Pass 2: same bytes, alternate skipping (solid skip mode) and
  // small-chunk reading so push_data sees wrapped/partial windows.
  {
    struct archive *a = archive_read_new();
    archive_read_support_filter_all(a);
    archive_read_support_format_rar5(a);
    if (archive_read_open_memory(a, data, size) == ARCHIVE_OK) {
      struct archive_entry *entry;
      int idx = 0;
      size_t chunk = 1 + (data[size - 1] % 97);
      while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
        if (idx & 1) {
          if (archive_read_data_skip(a) == ARCHIVE_FATAL) break;
        } else {
          drain_small(a, chunk);
        }
        if (++idx > 4096) break;
      }
    }
    archive_read_free(a);
  }

  return 0;
}