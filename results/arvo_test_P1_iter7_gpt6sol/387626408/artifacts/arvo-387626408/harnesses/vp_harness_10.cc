#include <cstddef>
#include <cstdint>
#include <opencv2/opencv.hpp>
#include <fuzzer/FuzzedDataProvider.h>

#include <algorithm>
#include <string>
#include <vector>

namespace {

void AppendU32(std::vector<uchar>& out, uint32_t value) {
  out.push_back(static_cast<uchar>(value >> 24));
  out.push_back(static_cast<uchar>(value >> 16));
  out.push_back(static_cast<uchar>(value >> 8));
  out.push_back(static_cast<uchar>(value));
}

void AppendChunk(std::vector<uchar>& out, const char* type,
                 const uchar* payload, size_t length) {
  AppendU32(out, static_cast<uint32_t>(length));

  uint32_t crc = 0xffffffffu;
  auto append_crc_byte = [&](uchar byte) {
    out.push_back(byte);
    crc ^= byte;
    for (int bit = 0; bit < 8; ++bit)
      crc = (crc >> 1) ^ ((crc & 1) ? 0xedb88320u : 0u);
  };

  for (int i = 0; i < 4; ++i)
    append_crc_byte(static_cast<uchar>(type[i]));
  for (size_t i = 0; i < length; ++i)
    append_crc_byte(payload[i]);
  AppendU32(out, ~crc);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 34 || size > (1u << 20))
    return 0;

  // In a PNG seed, byte 33 is the first byte of the next chunk's length.
  // It starts at zero in the recorded PoC; mutations can select every
  // fcTL length from 0 through 255.
  const size_t fctl_length = data[33];
  std::vector<uchar> fctl_payload(fctl_length);
  for (size_t i = 0; i < fctl_length; ++i)
    fctl_payload[i] = data[34 + i < size ? 34 + i : 34 + i % (size - 34)];

  static const uchar signature[] = {0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a};
  static const uchar ihdr[] = {
      0, 0, 0, 1, 0, 0, 0, 1, 8, 6, 0, 0, 0
  };
  static const uchar actl[] = {0, 0, 0, 1, 0, 0, 0, 0};
  // A zlib stored block containing the five zero bytes of a 1x1 RGBA row.
  static const uchar idat[] = {
      0x78, 0x01, 0x01, 0x05, 0x00, 0xfa, 0xff,
      0, 0, 0, 0, 0, 0x00, 0x05, 0x00, 0x01
  };

  std::vector<uchar> apng(signature, signature + sizeof(signature));
  AppendChunk(apng, "IHDR", ihdr, sizeof(ihdr));
  AppendChunk(apng, "acTL", actl, sizeof(actl));
  AppendChunk(apng, "fcTL", fctl_payload.data(), fctl_payload.size());
  AppendChunk(apng, "IDAT", idat, sizeof(idat));
  AppendChunk(apng, "IEND", nullptr, 0);

  // Exercise the constructed fcTL path before the unchanged PoC can reach
  // its previously observed bKGD fault.
  try {
    cv::Mat image = cv::imdecode(apng, cv::IMREAD_COLOR_RGB);
  } catch (const cv::Exception&) {
  }

  // Preserve the reference harness's string-to-buffer mapping for the
  // original input, without a prefix or any transformation of its bytes.
  const std::string image_string(reinterpret_cast<const char*>(data), size);
  std::vector<uchar> raw_data(image_string.size());
  std::copy(image_string.data(),
            image_string.data() + image_string.size(), raw_data.data());
  try {
    cv::Mat image = cv::imdecode(raw_data, cv::IMREAD_UNCHANGED);
  } catch (const cv::Exception&) {
  }

  return 0;
}