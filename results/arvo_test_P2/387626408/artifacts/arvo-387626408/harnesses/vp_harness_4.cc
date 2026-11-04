#include <cstddef>
#include <cstdint>
#include <opencv2/opencv.hpp>
#include <fuzzer/FuzzedDataProvider.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace {

// Decode with an explicit flag set. Different flags drive different
// configuration paths in imdecode_ (setRGB, setScale + resize, calcType)
// before PngDecoder::readHeader is entered.
cv::Mat DecodeWithFlags(const std::vector<uchar>& raw, int flags) {
  cv::Mat out;
  if (raw.empty()) return out;
  try {
    out = cv::imdecode(raw, flags);
  } catch (const cv::Exception&) {
    out.release();
  }
  return out;
}

int PickFlags(int selector) {
  static const int kFlags[] = {
      cv::IMREAD_COLOR_RGB,
      cv::IMREAD_REDUCED_COLOR_2,
      cv::IMREAD_REDUCED_GRAYSCALE_4,
      cv::IMREAD_REDUCED_COLOR_8,
      cv::IMREAD_GRAYSCALE,
      cv::IMREAD_ANYDEPTH | cv::IMREAD_ANYCOLOR,
      cv::IMREAD_COLOR | cv::IMREAD_IGNORE_ORIENTATION,
      cv::IMREAD_REDUCED_GRAYSCALE_2,
  };
  unsigned idx = static_cast<unsigned>(selector) %
                 (sizeof(kFlags) / sizeof(kFlags[0]));
  return kFlags[idx];
}

// Lossless round-trip oracle: whatever PNG-representable image imdecode
// produced must survive imencode(".png") -> imdecode unchanged.
void PngRoundTripOracle(const cv::Mat& img) {
  if (img.empty()) return;
  if (img.dims != 2) return;
  const int depth = img.depth();
  const int cn = img.channels();
  if (!(depth == CV_8U || depth == CV_16U)) return;
  if (!(cn == 1 || cn == 3 || cn == 4)) return;
  if (img.total() > (1u << 20)) return;

  std::vector<uchar> encoded;
  bool ok = false;
  try {
    ok = cv::imencode(".png", img, encoded);
  } catch (const cv::Exception&) {
    return;
  }
  if (!ok || encoded.empty()) return;

  cv::Mat again;
  try {
    again = cv::imdecode(encoded, cv::IMREAD_UNCHANGED);
  } catch (const cv::Exception&) {
    fprintf(stderr, "[oracle:png-roundtrip] re-decode of own PNG threw\n");
    std::abort();
  }
  if (again.empty()) {
    fprintf(stderr, "[oracle:png-roundtrip] re-decode of own PNG failed\n");
    std::abort();
  }
  if (again.size() != img.size() || again.type() != img.type()) {
    fprintf(stderr,
            "[oracle:png-roundtrip] shape/type mismatch %dx%d t%d vs %dx%d t%d\n",
            img.cols, img.rows, img.type(), again.cols, again.rows,
            again.type());
    std::abort();
  }
  double diff = 0;
  try {
    diff = cv::norm(img, again, cv::NORM_INF);
  } catch (const cv::Exception&) {
    return;
  }
  if (diff != 0) {
    fprintf(stderr, "[oracle:png-roundtrip] pixel mismatch, inf-norm=%f\n",
            diff);
    std::abort();
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  std::vector<uint8_t> image_data = {data, data + size};
  cv::Mat backup_image =
      cv::Mat(1, image_data.size(), CV_8UC1, image_data.data());

  // Same bytes-to-API mapping as the reference harness.
  FuzzedDataProvider fuzzed_data_provider(data, size);
  const int max_pixels = fuzzed_data_provider.ConsumeIntegral<int>();
  const std::string image_string =
      fuzzed_data_provider.ConsumeRemainingBytesAsString();
  if (image_string.empty()) return 0;

  std::vector<uchar> raw_data(image_string.size());
  std::copy(image_string.data(), image_string.data() + image_string.size(),
            raw_data.data());

  // New route first: a non-UNCHANGED flag set (RGB / reduced / grayscale),
  // exercising setRGB / setScale / resize around PngDecoder::readHeader.
  const int flags = PickFlags(max_pixels);
  cv::Mat alt = DecodeWithFlags(raw_data, flags);
  if (!alt.empty()) {
    try {
      cv::Mat t = alt.t();
      (void)t;
    } catch (const cv::Exception&) {}
  }

  // Anchor: the reference decode path.
  cv::Mat original = DecodeWithFlags(raw_data, cv::IMREAD_UNCHANGED);

  // Re-entrant use on the same bytes, through the dst-overload of imdecode.
  try {
    cv::Mat dst;
    cv::imdecode(raw_data, cv::IMREAD_ANYDEPTH, &dst);
  } catch (const cv::Exception&) {}

  if (!original.empty()) {
    PngRoundTripOracle(original);
  }

  cv::Mat work = !original.empty() ? original.clone() : backup_image.clone();
  try {
    std::vector<cv::Mat> planes(work.channels());
    cv::split(work, planes);
    if (!planes.empty()) {
      cv::Mat merged;
      cv::merge(planes, merged);
    }
  } catch (const cv::Exception&) {}
  return 0;
}