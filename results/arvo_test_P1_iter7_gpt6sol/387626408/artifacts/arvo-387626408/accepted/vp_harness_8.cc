#include <cstddef>
#include <cstdint>
#include <opencv2/opencv.hpp>
#include <fuzzer/FuzzedDataProvider.h>

#include <algorithm>
#include <string>
#include <vector>

namespace {

void PutBE32(std::vector<uchar>& bytes, size_t pos, uint32_t value) {
  bytes[pos] = static_cast<uchar>(value >> 24);
  bytes[pos + 1] = static_cast<uchar>(value >> 16);
  bytes[pos + 2] = static_cast<uchar>(value >> 8);
  bytes[pos + 3] = static_cast<uchar>(value);
}

size_t FindSIZ(const std::vector<uchar>& bytes) {
  for (size_t i = 0; i + 49 <= bytes.size(); ++i) {
    if (bytes[i] != 0xff || bytes[i + 1] != 0x4f ||
        bytes[i + 2] != 0xff || bytes[i + 3] != 0x51)
      continue;

    const size_t siz = i + 2;
    const unsigned length = (unsigned(bytes[siz + 2]) << 8) | bytes[siz + 3];
    const unsigned components =
        (unsigned(bytes[siz + 38]) << 8) | bytes[siz + 39];
    if (components == 3 && length == 38 + 3 * components &&
        siz + 40 + 3 * components <= bytes.size())
      return siz;
  }
  return bytes.size();
}

const std::vector<uchar>& BaseJP2() {
  static const std::vector<uchar> encoded = [] {
    std::vector<uchar> result;
    try {
      // A constant image gives the encoder valid, readily decodable tile
      // data. Its component geometry is changed separately below.
      cv::Mat image(32, 32, CV_8UC3, cv::Scalar(0, 0, 0));
      cv::imencode(".jp2", image, result);
    } catch (const cv::Exception&) {
      result.clear();
    }
    return result;
  }();
  return encoded;
}

void ChangeJP2Dimensions(std::vector<uchar>& bytes, size_t siz,
                         uint32_t width, uint32_t height) {
  PutBE32(bytes, siz + 6, width);   // SIZ: Xsiz
  PutBE32(bytes, siz + 10, height); // SIZ: Ysiz

  // Keep the JP2 image-header box consistent with the codestream header.
  for (size_t i = 0; i + 16 <= bytes.size(); ++i) {
    if (bytes[i] == 'i' && bytes[i + 1] == 'h' &&
        bytes[i + 2] == 'd' && bytes[i + 3] == 'r') {
      PutBE32(bytes, i + 4, height);
      PutBE32(bytes, i + 8, width);
      break;
    }
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 8 || size > (1u << 20)) return 0;

  const std::vector<uchar>& base = BaseJP2();
  if (!base.empty()) {
    std::vector<uchar> jp2 = base;
    const size_t siz = FindSIZ(jp2);
    if (siz != jp2.size()) {
      // Leave component zero at full resolution. Exercise both the ordinary
      // and shifted copy paths with independently sized other components.
      // In particular, zero and every other byte value remain possible
      // sampling factors; the harness does not sanitise these fields.
      jp2[siz + 44] = data[0]; // component 1: XRsiz
      jp2[siz + 45] = data[1]; // component 1: YRsiz
      jp2[siz + 47] = data[2]; // component 2: XRsiz
      jp2[siz + 48] = data[3]; // component 2: YRsiz

      // Occasionally vary the image extent while retaining a single tile.
      if ((data[4] & 7) == 0)
        ChangeJP2Dimensions(jp2, siz, 16 + (data[6] & 15),
                            16 + (data[7] & 15));

      // Occasionally vary encoded tile bytes as well as component geometry.
      if ((data[4] & 15) == 1) {
        for (size_t i = siz + 49; i + 3 < jp2.size(); ++i) {
          if (jp2[i] == 0xff && jp2[i + 1] == 0x93) { // SOD
            const size_t count =
                std::min<size_t>(16, std::min(size - 8, jp2.size() - i - 4));
            for (size_t j = 0; j < count; ++j)
              jp2[i + 2 + j] = data[8 + j];
            break;
          }
        }
      }

      try {
        // This RGB option is a separate decode route, before the original
        // PNG seed is passed to the reference decode route.
        cv::Mat rgb = cv::imdecode(jp2, cv::IMREAD_COLOR_RGB);
        cv::Mat native = cv::imdecode(jp2, cv::IMREAD_UNCHANGED);
        (void)rgb;
        (void)native;
      } catch (const cv::Exception&) {
      }
    }
  }

  // Preserve the reference harness's string-to-byte-vector mapping for the
  // entire supplied input. In particular, do not consume a prefix or
  // reinterpret the recorded PNG seed as the constructed JP2.
  const std::string image_string(reinterpret_cast<const char*>(data), size);
  std::vector<uchar> raw_data(image_string.size());
  std::copy(image_string.data(),
            image_string.data() + image_string.size(), raw_data.data());
  try {
    cv::Mat image = cv::imdecode(raw_data, cv::IMREAD_UNCHANGED);
    (void)image;
  } catch (const cv::Exception&) {
  }
  return 0;
}