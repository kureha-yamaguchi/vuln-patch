#include <stddef.h>
#include <stdint.h>
#include <vector>
#include "archive.h"

#include <fcntl.h>

struct Buffer {
  const uint8_t *buf;
  size_t len;
};

static ssize_t reader_callback(struct archive *, void *client_data,
                               const void **block) {
  Buffer *buffer = reinterpret_cast<Buffer *>(client_data);
  *block = buffer->buf;
  ssize_t len = static_cast<ssize_t>(buffer->len);
  buffer->len = 0;
  return len;
}

static void put_vint(std::vector<uint8_t> &out, uint64_t value) {
  do {
    uint8_t byte = static_cast<uint8_t>(value & 0x7f);
    value >>= 7;
    out.push_back(byte | (value ? 0x80 : 0));
  } while (value);
}

static uint32_t crc32(const uint8_t *data, size_t size) {
  uint32_t crc = 0xffffffffU;
  for (size_t i = 0; i < size; ++i) {
    crc ^= data[i];
    for (unsigned bit = 0; bit < 8; ++bit)
      crc = (crc >> 1) ^ ((crc & 1) ? 0xedb88320U : 0);
  }
  return ~crc;
}

static void put_header(std::vector<uint8_t> &out,
                       const std::vector<uint8_t> &body) {
  std::vector<uint8_t> covered;
  put_vint(covered, body.size());
  covered.insert(covered.end(), body.begin(), body.end());

  uint32_t crc = crc32(covered.data(), covered.size());
  for (unsigned i = 0; i < 4; ++i)
    out.push_back(static_cast<uint8_t>(crc >> (8 * i)));
  out.insert(out.end(), covered.begin(), covered.end());
}

static void put_volume_start(std::vector<uint8_t> &out, bool second) {
  static const uint8_t magic[] = {
      0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00
  };
  out.insert(out.end(), magic, magic + sizeof(magic));

  std::vector<uint8_t> main_header;
  put_vint(main_header, 1);                  // Main header.
  put_vint(main_header, 0);                  // No extra or data area.
  put_vint(main_header, second ? 3 : 1);     // Volume; volume number if set.
  if (second)
    put_vint(main_header, 1);
  put_header(out, main_header);
}

static void put_file_header(std::vector<uint8_t> &out, size_t data_size,
                            bool second) {
  std::vector<uint8_t> file;
  put_vint(file, 2);                         // File header.
  put_vint(file, second ? 0x0a : 0x12);       // Data; split before/after.
  put_vint(file, data_size);
  put_vint(file, 0);                         // File flags.
  put_vint(file, 16384);                     // Unpacked size.
  put_vint(file, 0);                         // Attributes.
  put_vint(file, 0x180);                     // Compressed RAR5 method.
  put_vint(file, 0);                         // Host OS.
  put_vint(file, 1);                         // Name length.
  file.push_back('f');
  put_header(out, file);
}

static std::vector<uint8_t> make_filter_variant(const uint8_t *data,
                                                size_t size) {
  std::vector<uint8_t> archive;
  if (size < 16)
    return archive;

  // The declared compressed-block extent is a full fuzz-controlled byte.
  // In particular, do not add a three-byte lookahead allowance to it.
  const size_t block_size = data[9];
  if (block_size == 0)
    return archive;

  std::vector<uint8_t> block;
  block.reserve(block_size);
  for (size_t i = 0; i < block_size; ++i)
    block.push_back(data[12 + i % (size - 12)]);

  // Keep Huffman tables present. The remaining header bits, final-bit
  // position, table contents and filter-command fields remain fuzzable.
  const uint8_t flags =
      static_cast<uint8_t>(0x80 | (data[10] & 0x70) | (data[8] & 7));
  const uint8_t checksum =
      static_cast<uint8_t>(0x5a ^ flags ^ static_cast<uint8_t>(block_size));

  // Partition the *same* declared block across two volume file data areas.
  const size_t first_part =
      (static_cast<size_t>(data[11]) * (block_size + 1)) >> 8;

  put_volume_start(archive, false);
  put_file_header(archive, 3 + first_part, false);
  archive.push_back(checksum);
  archive.push_back(flags);
  archive.push_back(static_cast<uint8_t>(block_size));
  archive.insert(archive.end(), block.begin(), block.begin() + first_part);

  std::vector<uint8_t> end_header;
  put_vint(end_header, 5);
  put_vint(end_header, 0);
  put_vint(end_header, 0);
  put_header(archive, end_header);

  put_volume_start(archive, true);
  put_file_header(archive, block_size - first_part, true);
  archive.insert(archive.end(), block.begin() + first_part, block.end());
  return archive;
}

static void read_archive(const uint8_t *data, size_t size, int fd,
                         bool use_fd) {
  struct archive *a = archive_read_new();
  if (!a)
    return;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) == ARCHIVE_OK) {
    std::vector<uint8_t> output(4096);
    struct archive_entry *entry;

    for (unsigned headers = 0; headers < 8; ++headers) {
      int ret = archive_read_next_header(a, &entry);
      if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
        break;
      if (ret == ARCHIVE_RETRY)
        continue;

      if (use_fd) {
        // A distinct public data-drain route, exercised before the
        // reference harness's archive_read_data route.
        if (fd >= 0)
          archive_read_data_into_fd(a, fd);
      } else {
        for (unsigned reads = 0; reads < 256; ++reads) {
          la_ssize_t n = archive_read_data(a, output.data(), output.size());
          if (n <= 0)
            break;
        }
      }
    }
  }

  archive_read_free(a);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static const int sink = open("/dev/null", O_WRONLY);

  // Exercise the constructed split-volume, table-bearing block through
  // both drain routes before replaying the unmodified input.
  std::vector<uint8_t> variant = make_filter_variant(data, size);
  if (!variant.empty()) {
    if (sink >= 0)
      read_archive(variant.data(), variant.size(), sink, true);
    read_archive(variant.data(), variant.size(), -1, false);
  }

  // Preserve the reference harness's exact bytes-to-reader mapping for
  // the recorded PoC and its mutations.
  read_archive(data, size, -1, false);
  return 0;
}