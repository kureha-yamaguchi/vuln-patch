#include <cstddef>
#include <cstdint>
#include <opencv2/opencv.hpp>
#include <fuzzer/FuzzedDataProvider.h>

#include <algorithm>
#include <string>
#include <vector>

namespace {

void AppendU32(std::vector<uint8_t>& out, uint32_t value) {
  out.push_back(static_cast<uint8_t>(value >> 24));
  out.push_back(static_cast<uint8_t>(value >> 16));
  out.push_back(static_cast<uint8_t>(value >> 8));
  out.push_back(static_cast<uint8_t>(value));
}

void AppendChunk(std::vector<uint8_t>& out, const char type[4],
                 const std::vector<uint8_t>& payload) {
  AppendU32(out, static_cast<uint32_t>(payload.size()));
  const size_t crc_start = out.size();
  out.insert(out.end(), type, type + 4);
  out.insert(out.end(), payload.begin(), payload.end());

  uint32_t crc = 0xffffffffu;
  for (size_t i = crc_start; i < out.size(); ++i) {
    crc ^= out[i];
    for (int bit = 0; bit < 8; ++bit)
      crc = (crc >> 1) ^ ((crc & 1u) ? 0xedb88320u : 0u);
  }
  AppendU32(out, ~crc);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0 || size > (1u << 20)) return 0;

  // Byte 51 is the recorded seed's one-byte bKGD length. Using it as the
  // fcTL length starts that seed at a short fcTL, while mutations can select
  // every length from 0 through 255.
  const uint8_t fctl_length = size > 51 ? data[51] : data[0];

  std::vector<uint8_t> png = {
      0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a};
  const std::vector<uint8_t> ihdr = {
      0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0};
  AppendChunk(png, "IHDR", ihdr);

  const std::vector<uint8_t> actl = {0, 0, 0, 1, 0, 0, 0, 0};
  AppendChunk(png, "acTL", actl);

  std::vector<uint8_t> fctl(fctl_length, 0);
  for (size_t i = 0; i < fctl.size(); ++i)
    if (52 + i < size) fctl[i] = data[52 + i];

  // Keep the frame geometry small when a mutation makes fcTL long enough to
  // be valid. Its declared length, sequence, timing, operations and any
  // trailing payload remain controlled by the fuzz input.
  if (fctl.size() >= 8) fctl[7] = 1;   // width
  if (fctl.size() >= 12) fctl[11] = 1; // height
  for (size_t i = 4; i < fctl.size() && i < 20; ++i)
    if (i != 7 && i != 11) fctl[i] = 0;
  AppendChunk(png, "fcTL", fctl);

  const std::vector<uint8_t> idat = {
      0x78, 0x01, 0x63, 0x60, 0x60, 0x60,
      0x00, 0x00, 0x00, 0x04, 0x00, 0x01};
  AppendChunk(png, "IDAT", idat);
  AppendChunk(png, "IEND", {});

  try {
    // Decode from a Mat assembled through its reserve/push_back path, and
    // select the RGB decoder option before entering PNG readHeader.
    cv::Mat apng_buffer(0, 1, CV_8UC1);
    apng_buffer.reserve(png.size());
    cv::Mat png_rows(static_cast<int>(png.size()), 1, CV_8UC1, png.data());
    apng_buffer.push_back(png_rows);
    cv::Mat apng_image = cv::imdecode(apng_buffer, cv::IMREAD_COLOR_RGB);
    (void)apng_image;
  } catch (const cv::Exception&) {
  }

  // Preserve the reference harness's string-to-byte-buffer mapping for the
  // complete, unmodified input; do not consume a length or selector prefix.
  const std::string image_string(reinterpret_cast<const char*>(data), size);
  std::vector<uchar> raw_data(image_string.size());
  std::copy(image_string.data(), image_string.data() + image_string.size(),
            raw_data.data());
  try {
    cv::Mat original_image = cv::imdecode(raw_data, cv::IMREAD_UNCHANGED);
    (void)original_image;
  } catch (const cv::Exception&) {
  }

  return 0;
}