#include <cstddef>
#include <cstdint>

#include <opencv2/opencv.hpp>
#include <fuzzer/FuzzedDataProvider.h>

#include <algorithm>
#include <string>
#include <vector>

namespace {

void Put16(std::vector<uchar>& out, uint16_t value) {
  out.push_back(static_cast<uchar>(value >> 8));
  out.push_back(static_cast<uchar>(value));
}

void Put32(std::vector<uchar>& out, uint32_t value) {
  out.push_back(static_cast<uchar>(value >> 24));
  out.push_back(static_cast<uchar>(value >> 16));
  out.push_back(static_cast<uchar>(value >> 8));
  out.push_back(static_cast<uchar>(value));
}

size_t StartBox(std::vector<uchar>& out, const char* type) {
  const size_t start = out.size();
  Put32(out, 0);
  for (int i = 0; i < 4; ++i) out.push_back(static_cast<uchar>(type[i]));
  return start;
}

void EndBox(std::vector<uchar>& out, size_t start) {
  const uint32_t length = static_cast<uint32_t>(out.size() - start);
  for (int i = 0; i < 4; ++i)
    out[start + i] = static_cast<uchar>(length >> (24 - 8 * i));
}

// A single-tile, three-component JPEG 2000 codestream. Each component has
// one empty packet, which decodes to zero samples; its dimensions come from
// the independently fuzzed SIZ sampling factors.
std::vector<uchar> MakeCodestream(const uint8_t* data) {
  const uint32_t width = data[19];
  const uint32_t height = data[23];
  std::vector<uchar> out;

  out.insert(out.end(), {0xff, 0x4f});  // SOC
  out.insert(out.end(), {0xff, 0x51});  // SIZ
  Put16(out, 47);
  Put16(out, 0);                        // Rsiz
  Put32(out, width);
  Put32(out, height);
  Put32(out, 0);                        // Image origin
  Put32(out, 0);
  Put32(out, width);                    // One tile
  Put32(out, height);
  Put32(out, 0);                        // Tile origin
  Put32(out, 0);
  Put16(out, 3);                        // Components
  out.insert(out.end(), {7, 1, 1});    // 8-bit component at full resolution
  out.insert(out.end(), {7, data[24], data[0]});
  out.insert(out.end(), {7, data[1], data[2]});

  // One layer, one resolution, reversible transform, no color transform.
  out.insert(out.end(),
             {0xff, 0x52, 0x00, 0x0c, 0x00, 0x00, 0x00, 0x01,
              0x00, 0x00, 0x04, 0x04, 0x00, 0x01});
  out.insert(out.end(), {0xff, 0x5c, 0x00, 0x04, 0x40, 0x40});  // QCD

  out.insert(out.end(),
             {0xff, 0x90, 0x00, 0x0a, 0x00, 0x00,  // SOT, tile 0
              0x00, 0x00, 0x00, 0x11,              // Psot: 17 bytes
              0x00, 0x01, 0xff, 0x93});             // SOD
  // The high bit marks each packet empty. Fuzz bytes occupy the remaining
  // tile-data bits while preserving that packet-header decision.
  for (int i = 0; i < 3; ++i)
    out.push_back(static_cast<uchar>(data[25 + i] & 0x7f));
  out.insert(out.end(), {0xff, 0xd9});  // EOC
  return out;
}

std::vector<uchar> MakeJp2(const std::vector<uchar>& codestream,
                           uint32_t width, uint32_t height) {
  std::vector<uchar> out;
  out.insert(out.end(),
             {0x00, 0x00, 0x00, 0x0c, 'j', 'P', ' ', ' ',
              0x0d, 0x0a, 0x87, 0x0a});
  out.insert(out.end(),
             {0x00, 0x00, 0x00, 0x14, 'f', 't', 'y', 'p',
              'j', 'p', '2', ' ', 0, 0, 0, 0, 'j', 'p', '2', ' '});

  const size_t header = StartBox(out, "jp2h");
  const size_t ihdr = StartBox(out, "ihdr");
  Put32(out, height);
  Put32(out, width);
  Put16(out, 3);
  out.insert(out.end(), {7, 7, 0, 0});  // 8-bit, JPEG 2000 compression
  EndBox(out, ihdr);

  const size_t colr = StartBox(out, "colr");
  out.insert(out.end(), {1, 0, 0});     // Enumerated color space
  Put32(out, 16);                       // sRGB
  EndBox(out, colr);
  EndBox(out, header);

  const size_t jp2c = StartBox(out, "jp2c");
  out.insert(out.end(), codestream.begin(), codestream.end());
  EndBox(out, jp2c);
  return out;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0 || size > (1u << 18)) return 0;

  // Exercise the independently sampled OpenJPEG components before replaying
  // the original input. The PNG seed supplies 32x32 dimensions here.
  if (size >= 28 && data[19] != 0 && data[23] != 0) {
    const std::vector<uchar> codestream = MakeCodestream(data);
    const std::vector<uchar> jp2 =
        MakeJp2(codestream, data[19], data[23]);
    try {
      cv::Mat decoded = cv::imdecode(jp2, cv::IMREAD_UNCHANGED);
      (void)decoded;
    } catch (const cv::Exception&) {
    }
    try {
      cv::Mat decoded = cv::imdecode(codestream, cv::IMREAD_COLOR_RGB);
      (void)decoded;
    } catch (const cv::Exception&) {
    }
  }

  // Preserve the seed's bytes-to-API mapping: copy the unmodified byte string
  // into the same vector input used by the reference harness.
  const std::string image_string(reinterpret_cast<const char*>(data), size);
  std::vector<uchar> raw_data(image_string.size());
  std::copy(image_string.data(), image_string.data() + image_string.size(),
            raw_data.data());
  try {
    cv::Mat decoded = cv::imdecode(raw_data, cv::IMREAD_UNCHANGED);
    (void)decoded;
  } catch (const cv::Exception&) {
  }
  return 0;
}