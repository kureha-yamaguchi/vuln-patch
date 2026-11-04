#include <cstddef>
#include <cstdint>
#include <opencv2/opencv.hpp>
#include <fuzzer/FuzzedDataProvider.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>
#include <unistd.h>

namespace {

void AppendU32(std::vector<uchar>& out, uint32_t value) {
  out.push_back(static_cast<uchar>(value >> 24));
  out.push_back(static_cast<uchar>(value >> 16));
  out.push_back(static_cast<uchar>(value >> 8));
  out.push_back(static_cast<uchar>(value));
}

void AppendChunk(std::vector<uchar>& out, const char* type,
                 const uint8_t* payload, size_t length) {
  AppendU32(out, static_cast<uint32_t>(length));
  const size_t crc_start = out.size();

  for (int i = 0; i < 4; ++i)
    out.push_back(static_cast<uchar>(type[i]));
  for (size_t i = 0; i < length; ++i)
    out.push_back(payload[i]);

  uint32_t crc = 0xffffffffu;
  for (size_t i = crc_start; i < out.size(); ++i) {
    crc ^= out[i];
    for (int bit = 0; bit < 8; ++bit)
      crc = (crc >> 1) ^ ((crc & 1u) ? 0xedb88320u : 0u);
  }
  AppendU32(out, crc ^ 0xffffffffu);
}

std::vector<uchar> MakeApng(const uint8_t* data, size_t size) {
  static const uint8_t signature[] =
      {0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'};
  static const uint8_t ihdr[] =
      {0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0};
  static const uint8_t actl[] = {0, 0, 0, 1, 0, 0, 0, 0};
  // A zlib stored block containing one filter byte and one black RGB pixel.
  static const uint8_t idat[] =
      {0x78, 0x01, 0x01, 0x04, 0x00, 0xfb, 0xff,
       0, 0, 0, 0, 0x00, 0x04, 0x00, 0x01};

  std::vector<uchar> png(signature, signature + sizeof(signature));
  AppendChunk(png, "IHDR", ihdr, sizeof(ihdr));
  AppendChunk(png, "acTL", actl, sizeof(actl));

  // The seed's byte at offset 8 is zero. Mutations can select every fcTL
  // payload length, including all lengths below its required 26 bytes.
  const size_t fctl_length = data[8];
  std::vector<uint8_t> fctl(fctl_length, 0);
  const size_t available = size - 9;
  const size_t copied = std::min(fctl_length, available);
  std::copy(data + 9, data + 9 + copied, fctl.begin());
  AppendChunk(png, "fcTL", fctl.data(), fctl.size());

  AppendChunk(png, "IDAT", idat, sizeof(idat));
  AppendChunk(png, "IEND", nullptr, 0);
  return png;
}

void DecodeThroughFile(const std::vector<uchar>& png) {
  // The file entry point exercises PngDecoder's png_init_io path, distinct
  // from the in-memory path used by imdecode.
  char path[] = "/tmp/opencv-apng-fctl-XXXXXX";
  const int fd = ::mkstemp(path);
  if (fd < 0) return;

  size_t written = 0;
  while (written < png.size()) {
    const ssize_t n = ::write(fd, png.data() + written, png.size() - written);
    if (n <= 0) break;
    written += static_cast<size_t>(n);
  }
  ::close(fd);

  if (written == png.size()) {
    try {
      cv::Mat image = cv::imread(path, cv::IMREAD_UNCHANGED);
    } catch (const cv::Exception&) {
    }
  }
  std::remove(path);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 9 || size > (1u << 20)) return 0;

  const std::vector<uchar> apng = MakeApng(data, size);

  // Probe the short-fcTL branch before replaying the original PNG: the
  // recorded seed can otherwise stop execution at its known bKGD fault.
  DecodeThroughFile(apng);
  try {
    cv::Mat image = cv::imdecode(apng, cv::IMREAD_COLOR_RGB);
  } catch (const cv::Exception&) {
  }

  // Preserve the recorded bytes unchanged for the anchored decode.
  const std::string image_string(reinterpret_cast<const char*>(data), size);
  std::vector<uchar> raw_data(image_string.size());
  std::copy(image_string.data(), image_string.data() + image_string.size(),
            raw_data.data());
  try {
    cv::Mat image = cv::imdecode(raw_data, cv::IMREAD_UNCHANGED);
  } catch (const cv::Exception&) {
  }

  return 0;
}