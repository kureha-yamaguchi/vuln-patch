#include <stddef.h>
#include <stdint.h>
#include <vector>
#include "archive.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <unistd.h>

// Route: archive_read_support_format_all + archive_read_open_memory, then the
// first entry is drained through archive_read_data_into_fd (a different public
// data-extraction entry point that goes through archive_read_data_block into
// rar5_read_data -> do_unpack -> uncompress_file -> push_data -> update_crc).
// Later entries alternate between skip (solid skip_mode path) and the plain
// archive_read_data path, mimicking the multi-entry pattern of the
// different-window-size regression test.

static int null_fd() {
  static int fd = -2;
  if (fd == -2) {
    fd = open("/dev/null", O_WRONLY);
  }
  return fd;
}

static void pass_mixed(const uint8_t *data, size_t size) {
  struct archive *a = archive_read_new();
  if (!a) return;
  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  if (archive_read_open_memory(a, (void *)data, size) != ARCHIVE_OK) {
    archive_read_free(a);
    return;
  }

  std::vector<uint8_t> buf(4096, 0);
  struct archive_entry *entry;
  unsigned idx = 0;
  int guard = 0;
  while (guard++ < 64) {
    int hr = archive_read_next_header(a, &entry);
    if (hr == ARCHIVE_EOF || hr == ARCHIVE_FATAL) break;
    if (hr != ARCHIVE_OK && hr != ARCHIVE_WARN) {
      idx++;
      continue;
    }
    int mode = idx % 3;
    if (mode == 0) {
      int fd = null_fd();
      int r;
      if (fd >= 0) {
        r = archive_read_data_into_fd(a, fd);
      } else {
        ssize_t n;
        while ((n = archive_read_data(a, buf.data(), buf.size())) > 0) {
        }
        r = (int)n;
      }
      if (r == ARCHIVE_FATAL) break;
    } else if (mode == 1) {
      int r = archive_read_data_skip(a);
      if (r == ARCHIVE_FATAL) break;
    } else {
      ssize_t n;
      int loops = 0;
      while ((n = archive_read_data(a, buf.data(), 1000)) != 0 &&
             loops++ < 100000) {
        if (n == ARCHIVE_FATAL) break;
        if (n < 0 && n != ARCHIVE_WARN && n != ARCHIVE_RETRY) break;
      }
      if (n == ARCHIVE_FATAL) break;
    }
    idx++;
  }
  archive_read_free(a);
}

static void pass_skip_then_read(const uint8_t *data, size_t size) {
  struct archive *a = archive_read_new();
  if (!a) return;
  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);
  if (archive_read_open_memory(a, (void *)data, size) != ARCHIVE_OK) {
    archive_read_free(a);
    return;
  }
  std::vector<uint8_t> buf(getpagesize(), 0);
  struct archive_entry *entry;
  unsigned idx = 0;
  int guard = 0;
  while (guard++ < 64 && archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if ((idx & 1) == 0) {
      if (archive_read_data_skip(a) == ARCHIVE_FATAL) break;
    } else {
      int fd = null_fd();
      if (fd >= 0) {
        if (archive_read_data_into_fd(a, fd) == ARCHIVE_FATAL) break;
      } else {
        ssize_t n;
        while ((n = archive_read_data(a, buf.data(), buf.size())) > 0) {
        }
        if (n == ARCHIVE_FATAL) break;
      }
    }
    idx++;
  }
  archive_read_free(a);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0) return 0;
  pass_mixed(data, size);
  pass_skip_then_read(data, size);
  return 0;
}