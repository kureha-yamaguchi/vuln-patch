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

size_t BeginBox(std::vector<uchar>& out, const char* type) {
  const size_t start = out.size();
  Put32(out, 0);
  for (int i = 0; i < 4; ++i)
    out.push_back(static_cast<uchar>(type[i]));
  return start;
}

void EndBox(std::vector<uchar>& out, size_t start) {
  const uint32_t length = static_cast<uint32_t>(out.size() - start);
  for (int i = 0; i < 4; ++i)
    out[start + i] = static_cast<uchar>(length >> (24 - 8 * i));
}

std::vector<uchar> MakeJp2(const uint8_t* data, size_t size) {
  // Keep the image small, but put the complete fuzz-byte range into each
  // component's horizontal and vertical sampling factors.
  const uint32_t width = 16u + (data[0] & 31u);
  const uint32_t height = 16u + (data[1] & 31u);

  std::vector<uchar> out;
  const uchar signature[] = {
      0, 0, 0, 12, 'j', 'P', ' ', ' ', 13, 10, 135, 10};
  out.insert(out.end(), signature, signature + sizeof(signature));

  size_t box = BeginBox(out, "ftyp");
  out.insert(out.end(), {'j', 'p', '2', ' '});
  Put32(out, 0);
  out.insert(out.end(), {'j', 'p', '2', ' '});
  EndBox(out, box);

  box = BeginBox(out, "jp2h");
  size_t child = BeginBox(out, "ihdr");
  Put32(out, height);
  Put32(out, width);
  Put16(out, 3);
  out.insert(out.end(), {7, 7, 0, 0});  // 8-bit, JPEG 2000 compression.
  EndBox(out, child);

  child = BeginBox(out, "colr");
  out.insert(out.end(), {1, 0, 0});  // Enumerated colour space.
  Put32(out, 16);                    // sRGB.
  EndBox(out, child);
  EndBox(out, box);

  box = BeginBox(out, "jp2c");

  Put16(out, 0xff4f);  // SOC.
  Put16(out, 0xff51);  // SIZ.
  Put16(out, 38 + 3 * 3);
  Put16(out, 0);       // Rsiz.
  Put32(out, width);
  Put32(out, height);
  Put32(out, 0);       // Image origin X.
  Put32(out, 0);       // Image origin Y.
  Put32(out, width);   // Tile width.
  Put32(out, height);  // Tile height.
  Put32(out, 0);       // Tile origin X.
  Put32(out, 0);       // Tile origin Y.
  Put16(out, 3);
  out.insert(out.end(), {7, 1, 1});              // Full-size component.
  out.insert(out.end(), {7, data[2], data[3]});  // Fuzzed component extent.
  out.insert(out.end(), {7, data[4], data[5]});  // Fuzzed component extent.

  Put16(out, 0xff52);  // COD: one layer, no decomposition, 64x64 blocks.
  Put16(out, 12);
  out.insert(out.end(), {0, 0, 0, 1, 0, 0, 4, 4, 0, 1});

  Put16(out, 0xff5c);  // QCD: reversible, no quantization.
  Put16(out, 4);
  out.insert(out.end(), {0x40, 0x40});

  // Carry additional mutations in a length-delimited marker without
  // disrupting the three decodable, empty component packets below.
  const size_t comment_size = std::min<size_t>(size - 6, 64);
  Put16(out, 0xff64);  // COM.
  Put16(out, static_cast<uint16_t>(4 + comment_size));
  Put16(out, 0);       // Binary comment.
  out.insert(out.end(), data + 6, data + 6 + comment_size);

  Put16(out, 0xff90);  // SOT.
  Put16(out, 10);
  Put16(out, 0);       // Tile index.
  Put32(out, 17);      // SOT through three one-byte packet headers.
  out.insert(out.end(), {0, 1});  // Tile-part index and count.
  Put16(out, 0xff93);  // SOD.
  out.insert(out.end(), {0, 0, 0});  // One empty packet per component.
  Put16(out, 0xffd9);  // EOC.

  EndBox(out, box);
  return out;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 6 || size > 262144)
    return 0;

  // Exercise the OpenJPEG copy path before any other decoder.
  const std::vector<uchar> jp2 = MakeJp2(data, size);
  try {
    cv::Mat image = cv::imdecode(jp2, cv::IMREAD_UNCHANGED);
    if (!image.empty())
      (void)cv::imdecode(jp2, cv::IMREAD_COLOR);
  } catch (const cv::Exception&) {
  } catch (...) {
  }

  // Retain the reference target's bytes-to-buffer mapping as a separate
  // entry into imdecode; do not reinterpret or re-encode those bytes.
  FuzzedDataProvider provider(data, size);
  (void)provider.ConsumeIntegral<int>();
  const std::string image_string =
      provider.ConsumeRemainingBytesAsString();
  if (!image_string.empty()) {
    std::vector<uchar> raw_data(image_string.size());
    const char* ptr = image_string.data();
    std::copy(ptr, ptr + image_string.size(), raw_data.data());
    try {
      (void)cv::imdecode(raw_data, cv::IMREAD_UNCHANGED);
    } catch (const cv::Exception&) {
    } catch (...) {
    }
  }

  return 0;
}