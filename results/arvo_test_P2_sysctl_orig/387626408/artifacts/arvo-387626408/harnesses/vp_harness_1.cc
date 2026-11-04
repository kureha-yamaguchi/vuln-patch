#include <cstddef>
#include <cstdint>
#include <opencv2/opencv.hpp>
#include <fuzzer/FuzzedDataProvider.h>

#include <string>
#include <vector>

namespace {

bool DecodeWithFlags(const std::vector<uchar>& raw, int flags, cv::Mat* out) {
  if (raw.empty()) return false;
  try {
    *out = cv::imdecode(raw, flags);
  } catch (const cv::Exception&) {
  } catch (...) {
  }
  return !out->empty();
}

void Touch(const cv::Mat& m) {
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
  // Same bytes-to-API mapping as the reference harness: an int is consumed
  // (from the tail, as FuzzedDataProvider does), the rest is the image buffer.
  FuzzedDataProvider fdp(data, size);
  const int selector = fdp.ConsumeIntegral<int>();
  const std::string image_string = fdp.ConsumeRemainingBytesAsString();
  if (image_string.empty()) return 0;

  std::vector<uchar> raw(image_string.begin(), image_string.end());

  // 1) Most direct route: imdecode -> imdecode_ -> PngDecoder::readHeader
  //    (buffer source path, read_from_io / read_chunk on m_buf).
  cv::Mat img_unchanged;
  DecodeWithFlags(raw, cv::IMREAD_UNCHANGED, &img_unchanged);
  Touch(img_unchanged);

  // 2) Same input, different decode mode: exercises readData /
  //    processing_start with different channel / transform settings
  //    (strip_alpha vs tRNS_to_alpha, bgr vs gray conversions).
  static const int kFlags[] = {
      cv::IMREAD_COLOR,
      cv::IMREAD_GRAYSCALE,
      cv::IMREAD_ANYDEPTH | cv::IMREAD_ANYCOLOR,
      cv::IMREAD_COLOR | cv::IMREAD_IGNORE_ORIENTATION,
      cv::IMREAD_REDUCED_COLOR_2,
      cv::IMREAD_REDUCED_GRAYSCALE_4,
  };
  const size_t nflags = sizeof(kFlags) / sizeof(kFlags[0]);
  int alt_flags = kFlags[static_cast<unsigned>(selector) % nflags];
  cv::Mat img_alt;
  DecodeWithFlags(raw, alt_flags, &img_alt);
  Touch(img_alt);

  // 3) Multi-frame route: APNG frames (acTL / fcTL handling in readHeader
  //    and the frame loop in readData) via imdecodemulti.
  if ((selector >> 8) & 1) {
    try {
      std::vector<cv::Mat> frames;
      cv::imdecodemulti(raw, cv::IMREAD_UNCHANGED, frames);
      for (size_t i = 0; i < frames.size() && i < 8; ++i) Touch(frames[i]);
    } catch (const cv::Exception&) {
    } catch (...) {
    }
  }

  // 4) Re-entrant use: decode again to make sure state is not carried over.
  //    A deterministic decoder must produce the same result twice.
  cv::Mat img_again;
  DecodeWithFlags(raw, cv::IMREAD_UNCHANGED, &img_again);
  if (!img_unchanged.empty() && !img_again.empty()) {
    if (img_unchanged.size() != img_again.size() ||
        img_unchanged.type() != img_again.type()) {
      __builtin_trap();
    }
  }

  return 0;
}