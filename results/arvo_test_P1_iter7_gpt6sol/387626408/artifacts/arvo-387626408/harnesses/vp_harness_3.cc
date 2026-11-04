#include <cstddef>
#include <cstdint>
#include <opencv2/opencv.hpp>
#include <fuzzer/FuzzedDataProvider.h>

namespace {

void AppendChunk(std::vector<uchar>& png, const char type[5],
                 const uint8_t* payload, size_t length) {
  for (int shift = 24; shift >= 0; shift -= 8)
    png.push_back(static_cast<uchar>(length >> shift));

  const size_t crc_start = png.size();
  for (int i = 0; i < 4; ++i)
    png.push_back(static_cast<uchar>(type[i]));
  for (size_t i = 0; i < length; ++i)
    png.push_back(payload[i]);

  uint32_t crc = 0xffffffffu;
  for (size_t i = crc_start; i < png.size(); ++i) {
    crc ^= png[i];
    for (int bit = 0; bit < 8; ++bit)
      crc = (crc >> 1) ^ (0xedb88320u & (0u - (crc & 1u)));
  }
  crc = ~crc;
  for (int shift = 24; shift >= 0; shift -= 8)
    png.push_back(static_cast<uchar>(crc >> shift));
}

std::vector<uchar> MakeApng(const uint8_t* data, size_t size) {
  static const uint8_t signature[] = {
      0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'
  };
  static const uint8_t ihdr[] = {
      0, 0, 0, 1, 0, 0, 0, 1, 8, 0, 0, 0, 0
  };
  static const uint8_t actl[] = {
      0, 0, 0, 1, 0, 0, 0, 0
  };
  // A zlib stream containing the filter byte and pixel of a 1x1 image.
  static const uint8_t idat[] = {
      0x78, 0x01, 0x01, 0x02, 0x00, 0xfd, 0xff,
      0x00, 0x00, 0x00, 0x02, 0x00, 0x01
  };

  std::vector<uchar> png(signature, signature + sizeof(signature));
  AppendChunk(png, "IHDR", ihdr, sizeof(ihdr));
  AppendChunk(png, "acTL", actl, sizeof(actl));

  // The PoC's eighth byte is 10, immediately selecting a short fcTL.
  // Mutating that byte explores every length from 0 through 255.
  const size_t fctl_length = data[7];
  std::vector<uint8_t> fctl(fctl_length, 0);
  const size_t available = size - 8;
  const size_t copied = available < fctl_length ? available : fctl_length;
  for (size_t i = 0; i < copied; ++i)
    fctl[i] = data[8 + i];
  AppendChunk(png, "fcTL", fctl.data(), fctl.size());

  AppendChunk(png, "IDAT", idat, sizeof(idat));
  AppendChunk(png, "IEND", nullptr, 0);
  return png;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 9 || size > (1u << 20))
    return 0;

  // Exercise the APNG header branch and RGB option before the anchored call.
  try {
    const std::vector<uchar> apng = MakeApng(data, size);
    cv::Mat image = cv::imdecode(apng, cv::IMREAD_COLOR_RGB);
  } catch (const cv::Exception&) {
  }

  // Preserve the recorded PoC's bytes-to-imdecode mapping without alteration.
  try {
    const std::vector<uchar> raw(data, data + size);
    cv::Mat image = cv::imdecode(raw, cv::IMREAD_UNCHANGED);
  } catch (const cv::Exception&) {
  }

  return 0;
}