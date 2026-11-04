#include <cstddef>
#include <cstdint>
#include <opencv2/opencv.hpp>
#include <fuzzer/FuzzedDataProvider.h>

#include <string>
#include <vector>

namespace {

// Same bytes->API mapping as the reference harness: a std::vector<uchar>
// built from the remaining bytes, passed straight into cv::imdecode.
cv::Mat DecodeWithFlags(const std::string& image_string, int flags) {
  cv::Mat out;
  if (image_string.empty()) return out;
  std::vector<uchar> raw_data(image_string.size());
  const char* ptr = image_string.data();
  std::copy(ptr, ptr + image_string.size(), raw_data.data());
  try {
    out = cv::imdecode(raw_data, flags);
  } catch (const cv::Exception&) {
  } catch (...) {
  }
  return out;
}

void TouchMat(const cv::Mat& m) {
  if (m.empty()) return;
  try {
    cv::Mat c = m.clone();
    std::vector<cv::Mat> planes(c.channels());
    cv::split(c, planes);
    if (!planes.empty()) {
      cv::Mat merged;
      cv::merge(planes, merged);
    }
  } catch (const cv::Exception&) {
  } catch (...) {
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  FuzzedDataProvider fdp(data, size);
  // Keep the reference harness's carving exactly (integral from the tail,
  // rest as the image buffer) so the recorded PoC remains a valid seed.
  const int selector = fdp.ConsumeIntegral<int>();
  const std::string image_string = fdp.ConsumeRemainingBytesAsString();
  if (image_string.empty()) return 0;

  // 1) Anchor: identical call to the reference harness.
  cv::Mat unchanged = DecodeWithFlags(image_string, cv::IMREAD_UNCHANGED);
  TouchMat(unchanged);

  // 2) Explore: re-run readHeader()/readData() on the same bytes under a
  //    different decode mode, which changes channel handling in
  //    processing_start (strip alpha / tRNS->alpha, bgr / gray conversions)
  //    and scale handling in imdecode_.
  static const int kFlags[] = {
      cv::IMREAD_COLOR,
      cv::IMREAD_GRAYSCALE,
      cv::IMREAD_ANYDEPTH | cv::IMREAD_ANYCOLOR,
      cv::IMREAD_COLOR | cv::IMREAD_IGNORE_ORIENTATION,
      cv::IMREAD_REDUCED_COLOR_2,
      cv::IMREAD_REDUCED_GRAYSCALE_4,
      cv::IMREAD_COLOR_RGB,
      cv::IMREAD_ANYCOLOR,
  };
  const size_t nflags = sizeof(kFlags) / sizeof(kFlags[0]);
  const unsigned u = static_cast<unsigned>(selector);
  const int flags = kFlags[u % nflags];
  cv::Mat alt = DecodeWithFlags(image_string, flags);
  TouchMat(alt);

  // 3) Re-entrant use: decode once more with the anchor mode to make sure
  //    repeated decoder construction on the same buffer behaves the same.
  if ((u >> 8) & 1) {
    cv::Mat again = DecodeWithFlags(image_string, cv::IMREAD_UNCHANGED);
    // Metamorphic: decoding identical bytes with identical flags must give
    // identical geometry/type.
    if (!unchanged.empty() && !again.empty()) {
      if (unchanged.rows != again.rows || unchanged.cols != again.cols ||
          unchanged.type() != again.type()) {
        __builtin_trap();
      }
    }
  }
  return 0;
}