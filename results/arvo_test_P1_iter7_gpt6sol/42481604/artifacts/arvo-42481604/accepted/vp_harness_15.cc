#include <stddef.h>
#include <stdint.h>
#include <vector>
#include "archive.h"
#include "archive_entry.h"

struct Buffer {
  const uint8_t *buf;
  size_t len;
};

static ssize_t reader_callback(struct archive *, void *client_data,
                               const void **block) {
  Buffer *buffer = reinterpret_cast<Buffer *>(client_data);
  *block = buffer->buf;
  ssize_t len = buffer->len;
  buffer->len = 0;
  return len;
}

static uint32_t header_crc32(const uint8_t *p, size_t n) {
  static const std::vector<uint32_t> table = [] {
    std::vector<uint32_t> t(256);
    for (uint32_t i = 0; i < 256; ++i) {
      uint32_t c = i;
      for (unsigned j = 0; j < 8; ++j)
        c = (c >> 1) ^ ((c & 1) ? 0xedb88320U : 0);
      t[i] = c;
    }
    return t;
  }();

  uint32_t c = 0xffffffffU;
  for (size_t i = 0; i < n; ++i)
    c = table[(c ^ p[i]) & 255] ^ (c >> 8);
  return c ^ 0xffffffffU;
}

static void put_vint(std::vector<uint8_t> &out, uint64_t value) {
  do {
    uint8_t byte = static_cast<uint8_t>(value & 0x7f);
    value >>= 7;
    out.push_back(byte | (value ? 0x80 : 0));
  } while (value);
}

static void put_header(std::vector<uint8_t> &out,
                       const std::vector<uint8_t> &body) {
  std::vector<uint8_t> checked;
  put_vint(checked, body.size());
  checked.insert(checked.end(), body.begin(), body.end());

  uint32_t crc = header_crc32(checked.data(), checked.size());
  for (unsigned i = 0; i < 4; ++i)
    out.push_back(static_cast<uint8_t>(crc >> (8 * i)));
  out.insert(out.end(), checked.begin(), checked.end());
}

static void put_signature(std::vector<uint8_t> &out) {
  static const uint8_t magic[] = {
      0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00
  };
  out.insert(out.end(), magic, magic + sizeof(magic));
}

static void put_volume_header(std::vector<uint8_t> &out) {
  put_signature(out);
  put_header(out, {1, 0, 1});  // Main header: volume archive.
}

static void put_file_header(std::vector<uint8_t> &out, uint8_t split_flags,
                            size_t packed_size, uint64_t unpacked_size) {
  std::vector<uint8_t> body;
  put_vint(body, 2);                  // File header.
  put_vint(body, 2 | split_flags);    // Data area and split indication.
  put_vint(body, packed_size);
  put_vint(body, 0);                  // File flags.
  put_vint(body, unpacked_size);
  put_vint(body, 0);                  // Attributes.
  put_vint(body, 0x101);              // Compressed RAR5 file.
  put_vint(body, 1);                  // Host OS.
  put_vint(body, 1);                  // Filename length.
  body.push_back('x');
  put_header(out, body);
}

static std::vector<uint8_t> make_table_stream(const uint8_t *data,
                                               size_t size) {
  // A precode with one one-bit symbol. The bytes following it are the
  // fuzz-controlled, potentially truncated Huffman code-length stream.
  const size_t block_size = data[0];  // Entire one-byte block-size range.
  std::vector<uint8_t> block(block_size, 0);
  if (!block.empty())
    block[0] = 0x10;
  for (size_t i = 10; i < block.size(); ++i)
    block[i] = data[4 + (i - 10) % (size - 4)];
  return block;
}

static std::vector<uint8_t> make_split_archive(const uint8_t *data,
                                                size_t size) {
  const std::vector<uint8_t> block = make_table_stream(data, size);
  const size_t first_part =
      (static_cast<size_t>(data[2]) * (block.size() + 1)) >> 8;
  const uint8_t flags = static_cast<uint8_t>(0xc0 | (data[1] & 7));
  const uint8_t checksum =
      static_cast<uint8_t>(0x5a ^ flags ^ data[0]);
  const uint64_t unpacked_size = static_cast<uint64_t>(data[3]) + 1;

  std::vector<uint8_t> out;
  put_volume_header(out);
  put_file_header(out, 0x10, 3 + first_part, unpacked_size);
  out.push_back(flags);               // Last block; tables present.
  out.push_back(checksum);
  out.push_back(data[0]);             // Declared compressed-block extent.
  out.insert(out.end(), block.begin(), block.begin() + first_part);
  put_header(out, {5, 0, 1});         // End of this volume.

  put_volume_header(out);
  put_file_header(out, 0x08, block.size() - first_part, unpacked_size);
  out.insert(out.end(), block.begin() + first_part, block.end());
  return out;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 5 || size > (1U << 20))
    return 0;

  // Exercise table construction through the separate block-output path
  // before replaying the unmodified input through the reference mapping.
  std::vector<uint8_t> variant = make_split_archive(data, size);
  {
    struct archive *a = archive_read_new();
    if (a) {
      archive_read_support_filter_all(a);
      archive_read_support_format_all(a);
      Buffer input = {variant.data(), variant.size()};
      if (archive_read_open(a, &input, NULL, reader_callback, NULL) ==
          ARCHIVE_OK) {
        struct archive_entry *entry = archive_entry_new();
        if (entry) {
          if (archive_read_next_header2(a, entry) == ARCHIVE_OK) {
            for (unsigned i = 0; i < 32; ++i) {
              const void *block = NULL;
              size_t block_size = 0;
              la_int64_t offset = 0;
              if (archive_read_data_block(a, &block, &block_size, &offset) !=
                  ARCHIVE_OK)
                break;
            }
          }
          archive_entry_free(entry);
        }
      }
      archive_read_free(a);
    }
  }

  // Preserve the PoC's bytes-to-API mapping exactly: one read callback
  // supplies (data, size), with no framing or transformation.
  struct archive *a = archive_read_new();
  if (!a)
    return 0;
  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer input = {data, size};
  archive_read_open(a, &input, NULL, reader_callback, NULL);

  std::vector<uint8_t> output(4096, 0);
  struct archive_entry *entry;
  for (unsigned header = 0; header < 32; ++header) {
    int ret = archive_read_next_header(a, &entry);
    if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
      break;
    if (ret == ARCHIVE_RETRY)
      continue;

    la_ssize_t n = 0;
    for (unsigned read = 0; read < 256; ++read) {
      n = archive_read_data(a, output.data(), output.size());
      if (n <= 0)
        break;
    }
    if (n == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
  return 0;
}