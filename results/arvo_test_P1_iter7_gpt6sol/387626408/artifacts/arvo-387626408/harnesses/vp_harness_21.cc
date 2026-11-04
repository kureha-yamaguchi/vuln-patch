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

void AppendChunk(std::vector<uchar>& png, const char* type,
                 const std::vector<uchar>& payload) {
  AppendU32(png, static_cast<uint32_t>(payload.size()));

  uint32_t crc = 0xffffffffu;
  auto append_checked = [&](uchar byte) {
    png.push_back(byte);
    crc ^= byte;
    for (int i = 0; i < 8; ++i)
      crc = (crc >> 1) ^ ((crc & 1u) ? 0xedb88320u : 0u);
  };

  for (int i = 0; i < 4; ++i)
    append_checked(static_cast<uchar>(type[i]));
  for (uchar byte : payload)
    append_checked(byte);
  AppendU32(png, crc ^ 0xffffffffu);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 9 || size > (1u << 20))
    return 0;

  // The seed's first eight bytes are the PNG signature. Its next byte
  // controls the fcTL length without restricting it to a valid APNG length.
  const size_t frame_length = data[8];
  std::vector<uchar> frame(frame_length, 0);
  const size_t available = size - 9;
  const size_t copied = std::min(frame_length, available);
  std::copy(data + 9, data + 9 + copied, frame.begin());

  std::vector<uchar> apng = {
      0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a
  };
  const std::vector<uchar> ihdr = {
      0, 0, 0, 1, 0, 0, 0, 1, 8, 6, 0, 0, 0
  };
  const std::vector<uchar> actl = {
      0, 0, 0, 1, 0, 0, 0, 0
  };
  // A zlib stored block containing one filter byte and one transparent
  // RGBA pixel.
  const std::vector<uchar> idat = {
      0x78, 0x01, 0x01, 0x05, 0x00, 0xfa, 0xff,
      0, 0, 0, 0, 0, 0x00, 0x05, 0x00, 0x01
  };

  AppendChunk(apng, "IHDR", ihdr);
  AppendChunk(apng, "acTL", actl);
  AppendChunk(apng, "fcTL", frame);
  AppendChunk(apng, "IDAT", idat);
  AppendChunk(apng, "IEND", {});

  // Exercise the RGB decoder option on the constructed fcTL route before
  // replaying the unchanged input through the reference decoder mode.
  try {
    (void)cv::imdecode(apng, cv::IMREAD_COLOR_RGB);
  } catch (const cv::Exception&) {
  }

  const std::string image_string(reinterpret_cast<const char*>(data), size);
  std::vector<uchar> raw_data(image_string.size());
  std::copy(image_string.data(),
            image_string.data() + image_string.size(), raw_data.data());
  try {
    (void)cv::imdecode(raw_data, cv::IMREAD_UNCHANGED);
  } catch (const cv::Exception&) {
  }

  return 0;
}