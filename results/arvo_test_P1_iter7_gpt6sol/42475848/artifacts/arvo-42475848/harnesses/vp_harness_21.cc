#include <stddef.h>
#include <stdint.h>
#include <vector>
#include "archive.h"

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

static uint8_t input_byte(const uint8_t *data, size_t size, size_t index) {
  return index < size ? data[index] : 0;
}

static uint16_t input_u16(const uint8_t *data, size_t size, size_t index) {
  return static_cast<uint16_t>(input_byte(data, size, index)) |
         (static_cast<uint16_t>(input_byte(data, size, index + 1)) << 8);
}

static void append_u16(std::vector<uint8_t> &out, uint16_t value) {
  out.push_back(static_cast<uint8_t>(value));
  out.push_back(static_cast<uint8_t>(value >> 8));
}

static void append_u32(std::vector<uint8_t> &out, uint32_t value) {
  append_u16(out, static_cast<uint16_t>(value));
  append_u16(out, static_cast<uint16_t>(value >> 16));
}

// Generate the checksum required by the RAR4 container scaffold.
static uint16_t rar4_header_crc(const std::vector<uint8_t> &header,
                                size_t covered_size) {
  uint32_t crc = 0xffffffffU;
  for (size_t i = 2; i < covered_size; ++i) {
    crc ^= header[i];
    for (unsigned bit = 0; bit < 8; ++bit)
      crc = (crc >> 1) ^ ((crc & 1U) ? 0xedb88320U : 0U);
  }
  return static_cast<uint16_t>(~crc);
}

static void finish_header(std::vector<uint8_t> &header,
                          size_t covered_size) {
  const uint16_t crc = rar4_header_crc(header, covered_size);
  header[0] = static_cast<uint8_t>(crc);
  header[1] = static_cast<uint8_t>(crc >> 8);
}

static std::vector<uint8_t> make_rar4(const uint8_t *data, size_t size) {
  std::vector<uint8_t> archive = {'R', 'a', 'r', '!', 0x1a, 0x07, 0x00};

  std::vector<uint8_t> main_header = {
      0, 0, 0x73, 0, 0, 13, 0, 0, 0, 0, 0, 0, 0};
  finish_header(main_header, main_header.size());
  archive.insert(archive.end(), main_header.begin(), main_header.end());

  // A complete, empty stored entry lets the reader reach a subsequent
  // independently fuzzed header through repeated next-header calls.
  std::vector<uint8_t> first = {0, 0, 0x74};
  append_u16(first, 0x8000);
  append_u16(first, 33);
  append_u32(first, 0);       // Packed size.
  append_u32(first, 0);       // Unpacked size.
  first.push_back(3);         // Host OS.
  append_u32(first, 0);       // File CRC.
  append_u32(first, 0);       // Timestamp.
  first.push_back(20);        // Unpack version.
  first.push_back(0x30);      // Stored method.
  append_u16(first, 1);       // Name size.
  append_u32(first, 0x20);    // Attributes.
  first.push_back('a');
  finish_header(first, first.size());
  archive.insert(archive.end(), first.begin(), first.end());

  const size_t payload_start = size < 12 ? size : 12;
  size_t payload_size = size - payload_start;
  if (payload_size > 192)
    payload_size = 192;

  const unsigned mode = input_byte(data, size, 4) & 3U;
  const uint16_t raw_header_size = input_u16(data, size, 0);
  const uint16_t raw_name_size = input_u16(data, size, 2);
  const uint16_t actual_header_size =
      static_cast<uint16_t>(32 + payload_size);

  std::vector<uint8_t> candidate = {0, 0, 0x74};
  append_u16(candidate,
             static_cast<uint16_t>(0x8000U |
                                   (input_u16(data, size, 8) & 0x7fffU)));
  append_u16(candidate, (mode & 1U) ? raw_header_size
                                    : actual_header_size);
  append_u32(candidate, 0);
  append_u32(candidate, 0);
  candidate.push_back(3);
  append_u32(candidate, 0);
  append_u32(candidate, 0);
  candidate.push_back(20);
  candidate.push_back(0x30);
  append_u16(candidate, (mode & 2U) ? raw_name_size
                                    : static_cast<uint16_t>(payload_size));
  append_u32(candidate, 0x20);
  candidate.insert(candidate.end(), data + payload_start,
                   data + payload_start + payload_size);

  // Keep the CRC coherent whenever the declared span is present. When it
  // extends beyond the supplied bytes, leave the full 16-bit length intact.
  size_t covered_size = candidate.size();
  if (raw_header_size >= 2 && raw_header_size < covered_size &&
      (mode & 1U))
    covered_size = raw_header_size;
  finish_header(candidate, covered_size);
  archive.insert(archive.end(), candidate.begin(), candidate.end());
  return archive;
}

static void probe_rar4(const uint8_t *data, size_t size) {
  std::vector<uint8_t> rar4 = make_rar4(data, size);
  Buffer buffer = {rar4.data(), rar4.size()};
  struct archive *a = archive_read_new();
  if (a == nullptr)
    return;

  archive_read_support_filter_none(a);
  archive_read_support_format_rar(a);

  // Unlike the reference target, exercise the explicit-callback opening
  // entry point before parsing successive RAR4 headers.
  if (archive_read_open2(a, &buffer, nullptr, reader_callback,
                         nullptr, nullptr) == ARCHIVE_OK) {
    struct archive_entry *entry;
    for (unsigned i = 0; i < 3; ++i) {
      if (archive_read_next_header(a, &entry) != ARCHIVE_OK)
        break;
    }
  }
  archive_read_free(a);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  probe_rar4(data, size);

  // Preserve the reference target's unmodified input mapping: in
  // particular, the recorded RAR5 PoC is still passed as (data, size).
  struct archive *a = archive_read_new();
  if (a == nullptr)
    return 0;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  archive_read_open(a, &buffer, nullptr, reader_callback, nullptr);

  std::vector<uint8_t> data_buffer(getpagesize(), 0);
  struct archive_entry *entry;
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    ssize_t r;
    while ((r = archive_read_data(a, data_buffer.data(),
                                  data_buffer.size())) > 0) {
    }
    if (r == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
  return 0;
}