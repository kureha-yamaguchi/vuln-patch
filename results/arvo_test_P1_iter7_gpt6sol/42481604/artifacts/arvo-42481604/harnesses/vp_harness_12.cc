#include <stddef.h>
#include <stdint.h>
#include <vector>
#include "archive.h"

extern "C" struct archive_entry *archive_entry_new(void);
extern "C" void archive_entry_free(struct archive_entry *);
extern "C" void archive_entry_set_pathname(struct archive_entry *, const char *);
extern "C" void archive_entry_set_filetype(struct archive_entry *, unsigned int);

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

static void append_vint(std::vector<uint8_t> &out, uint64_t value) {
  do {
    uint8_t byte = static_cast<uint8_t>(value & 0x7f);
    value >>= 7;
    if (value)
      byte |= 0x80;
    out.push_back(byte);
  } while (value);
}

static void append_header(std::vector<uint8_t> &out, uint64_t type,
                          uint64_t flags, const std::vector<uint8_t> &body) {
  std::vector<uint8_t> fields;
  append_vint(fields, type);
  append_vint(fields, flags);
  fields.insert(fields.end(), body.begin(), body.end());

  std::vector<uint8_t> header;
  append_vint(header, fields.size());
  header.insert(header.end(), fields.begin(), fields.end());

  uint32_t crc = 0xffffffffU;
  for (uint8_t byte : header) {
    crc ^= byte;
    for (int i = 0; i < 8; ++i)
      crc = (crc >> 1) ^ ((crc & 1) ? 0xedb88320U : 0U);
  }
  crc ^= 0xffffffffU;

  for (int i = 0; i < 4; ++i)
    out.push_back(static_cast<uint8_t>(crc >> (8 * i)));
  out.insert(out.end(), header.begin(), header.end());
}

static void append_volume(std::vector<uint8_t> &out,
                          const std::vector<uint8_t> &packed,
                          bool first) {
  static const uint8_t magic[] = {
      0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00};
  out.insert(out.end(), magic, magic + sizeof(magic));

  std::vector<uint8_t> main_body;
  append_vint(main_body, 1);  // Volume archive.
  append_header(out, 1, 0, main_body);

  std::vector<uint8_t> file_body;
  append_vint(file_body, packed.size());  // Data size in this volume.
  append_vint(file_body, 0);              // File flags.
  append_vint(file_body, 4096);           // Unpacked size.
  append_vint(file_body, 0);              // Attributes.
  append_vint(file_body, 0x80);           // Compressed method.
  append_vint(file_body, 0);              // Host OS.
  append_vint(file_body, 1);              // Name length.
  file_body.push_back('x');

  // Data-present plus split-after or split-before, respectively.
  append_header(out, 2, first ? 0x12 : 0x0a, file_body);
  out.insert(out.end(), packed.begin(), packed.end());

  std::vector<uint8_t> end_body;
  append_vint(end_body, first ? 1 : 0);
  append_header(out, 5, 0, end_body);
}

static std::vector<uint8_t> make_split_variant(const uint8_t *data,
                                                size_t size) {
  std::vector<uint8_t> result;
  if (size < 8 || data[0] < 5)
    return result;

  // Preserve the full byte-sized block-length and flag ranges. In
  // particular, do not add lookahead bytes to the compressed block.
  const size_t block_size = data[0];
  const size_t split = 3 + data[1] % (block_size - 3);
  const uint8_t flags = static_cast<uint8_t>((data[2] & 0xfc) | 0x20);
  const uint8_t length = static_cast<uint8_t>(block_size);

  std::vector<uint8_t> packed;
  packed.push_back(flags);
  packed.push_back(static_cast<uint8_t>(0x5a ^ flags ^ length));
  packed.push_back(length);
  for (size_t i = 0; i < block_size; ++i)
    packed.push_back(data[3 + i % (size - 3)]);

  std::vector<uint8_t> first(packed.begin(), packed.begin() + 3 + split);
  std::vector<uint8_t> second(packed.begin() + 3 + split, packed.end());
  append_volume(result, first, true);
  append_volume(result, second, false);
  return result;
}

static struct archive *open_reader(const uint8_t *data, size_t size,
                                   Buffer &buffer) {
  struct archive *a = archive_read_new();
  if (!a)
    return nullptr;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);
  buffer = {data, size};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return nullptr;
  }
  return a;
}

static void drain_with_read(const uint8_t *data, size_t size) {
  Buffer buffer;
  struct archive *a = open_reader(data, size, buffer);
  if (!a)
    return;

  std::vector<uint8_t> output(4096);
  struct archive_entry *entry;
  for (unsigned files = 0; files < 4; ++files) {
    int ret = archive_read_next_header(a, &entry);
    if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
      break;
    if (ret == ARCHIVE_RETRY)
      continue;

    la_ssize_t n = 0;
    for (unsigned reads = 0; reads < 128; ++reads) {
      n = archive_read_data(a, output.data(), output.size());
      if (n <= 0)
        break;
    }
    if (n == ARCHIVE_FATAL)
      break;
  }
  archive_read_free(a);
}

static void extract_before_anchor(const uint8_t *data, size_t size) {
  Buffer buffer;
  struct archive *a = open_reader(data, size, buffer);
  if (!a)
    return;

  struct archive_entry *parsed = nullptr;
  if (archive_read_next_header(a, &parsed) == ARCHIVE_OK) {
    // A separately owned entry makes extraction a real data-drain route,
    // without writing a fuzz-derived pathname into the sandbox.
    struct archive_entry *target = archive_entry_new();
    struct archive *disk = archive_write_disk_new();
    if (target && disk) {
      archive_entry_set_pathname(target, "/dev/null");
      archive_entry_set_filetype(target, 0100000);
      archive_write_disk_set_options(disk, 0);
      archive_read_extract2(a, target, disk);
    }
    if (disk)
      archive_write_free(disk);
    if (target)
      archive_entry_free(target);
  }
  archive_read_free(a);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 32768)
    return 0;

  // Construct a split-volume compressed block whose command stream,
  // final-bit flags, split point, and physical block extent are fuzzed.
  std::vector<uint8_t> variant = make_split_variant(data, size);
  if (!variant.empty())
    drain_with_read(variant.data(), variant.size());

  // Exercise extraction before the anchored read. On the vulnerable build
  // the seed may fault here; on a fixed build both routes are exercised.
  extract_before_anchor(data, size);

  // Preserve the reference target's raw, one-callback bytes-to-API mapping
  // for the recorded PoC.
  drain_with_read(data, size);
  return 0;
}