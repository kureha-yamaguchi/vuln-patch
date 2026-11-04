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

bool IsPng(const std::string& s) {
  static const unsigned char sig[8] = {0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a};
  return s.size() >= 8 && std::memcmp(s.data(), sig, 8) == 0;
}

bool SameMat(const cv::Mat& a, const cv::Mat& b) {
  if (a.size() != b.size() || a.type() != b.type()) return false;
  if (a.empty()) return true;
  return cv::norm(a, b, cv::NORM_INF) == 0.0;
}

cv::Mat SafeDecode(const cv::Mat& buf, int flags) {
  cv::Mat out;
  try {
    out = cv::imdecode(buf, flags);
  } catch (const cv::Exception&) {
    out.release();
  }
  return out;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Same bytes-to-API mapping as the reference harness.
  FuzzedDataProvider fdp(data, size);
  const int selector = fdp.ConsumeIntegral<int>();
  const std::string image_string = fdp.ConsumeRemainingBytesAsString();
  if (image_string.empty()) return 0;

  std::vector<uchar> raw_data(image_string.begin(), image_string.end());

  // Choose buffer shape: row vector (as reference) or column vector, which
  // exercises the reshape(1,1) path in imdecode_.
  cv::Mat row_buf(1, (int)raw_data.size(), CV_8UC1, raw_data.data());
  cv::Mat col_buf((int)raw_data.size(), 1, CV_8UC1, raw_data.data());
  const cv::Mat& buf = (selector & 1) ? col_buf : row_buf;

  // 1) New mode route first: RGB output (setRGB) and reduced-scale modes.
  static const int kModes[] = {
      cv::IMREAD_COLOR_RGB,
      cv::IMREAD_REDUCED_COLOR_2,
      cv::IMREAD_REDUCED_GRAYSCALE_4,
      cv::IMREAD_ANYDEPTH | cv::IMREAD_ANYCOLOR,
      cv::IMREAD_GRAYSCALE,
      cv::IMREAD_COLOR | cv::IMREAD_IGNORE_ORIENTATION,
  };
  const int mode = kModes[((unsigned)selector >> 1) % (sizeof(kModes) / sizeof(kModes[0]))];
  cv::Mat mode_img = SafeDecode(buf, mode);

  // Three-argument overload decoding into a caller-provided Mat.
  cv::Mat dst_img;
  try {
    cv::imdecode(buf, cv::IMREAD_COLOR_RGB, &dst_img);
  } catch (const cv::Exception&) {
    dst_img.release();
  }

  // 2) Anchor: same call as the reference harness.
  cv::Mat unchanged = SafeDecode(row_buf, cv::IMREAD_UNCHANGED);

  // 3) Oracles.
  // Determinism: decoding identical bytes twice must give identical output.
  {
    cv::Mat again = SafeDecode(row_buf, cv::IMREAD_UNCHANGED);
    if (unchanged.empty() != again.empty()) {
      fprintf(stderr, "[oracle:decode-determinism] emptiness differs between two identical decodes\n");
      std::abort();
    }
    if (!unchanged.empty() &&
        (unchanged.depth() == CV_8U || unchanged.depth() == CV_16U) &&
        !SameMat(unchanged, again)) {
      fprintf(stderr, "[oracle:decode-determinism] two identical decodes differ\n");
      std::abort();
    }
  }

  // Row vs column buffer shape must not change the result.
  {
    cv::Mat col_img = SafeDecode(col_buf, cv::IMREAD_UNCHANGED);
    if (!unchanged.empty() && !col_img.empty() &&
        (unchanged.depth() == CV_8U || unchanged.depth() == CV_16U) &&
        !SameMat(unchanged, col_img)) {
      fprintf(stderr, "[oracle:buffer-shape] row and column buffers decode differently\n");
      std::abort();
    }
  }

  // BGR vs RGB decode of a PNG must be a pure channel swap.
  if (IsPng(image_string)) {
    cv::Mat bgr = SafeDecode(row_buf, cv::IMREAD_COLOR);
    cv::Mat rgb = SafeDecode(row_buf, cv::IMREAD_COLOR_RGB);
    if (!bgr.empty() && !rgb.empty() && bgr.type() == CV_8UC3 &&
        rgb.type() == CV_8UC3 && bgr.size() == rgb.size() &&
        bgr.total() <= (size_t)4 * 1024 * 1024) {
      cv::Mat swapped;
      try {
        cv::cvtColor(bgr, swapped, cv::COLOR_BGR2RGB);
        if (!SameMat(swapped, rgb)) {
          fprintf(stderr, "[oracle:png-rgb-swap] IMREAD_COLOR_RGB is not channel-swapped IMREAD_COLOR\n");
          std::abort();
        }
      } catch (const cv::Exception&) {
      }
    }
  }

  // Lossless round trip: PNG encode then decode must reproduce the image.
  if (!unchanged.empty() &&
      (unchanged.depth() == CV_8U || unchanged.depth() == CV_16U) &&
      (unchanged.channels() == 1 || unchanged.channels() == 3 ||
       unchanged.channels() == 4) &&
      unchanged.total() <= (size_t)2 * 1024 * 1024) {
    std::vector<uchar> enc;
    bool ok = false;
    try {
      ok = cv::imencode(".png", unchanged, enc);
    } catch (const cv::Exception&) {
      ok = false;
    }
    if (ok && !enc.empty()) {
      cv::Mat rt = SafeDecode(cv::Mat(1, (int)enc.size(), CV_8UC1, enc.data()),
                              cv::IMREAD_UNCHANGED);
      if (rt.empty()) {
        fprintf(stderr, "[oracle:png-roundtrip] re-encoded PNG failed to decode\n");
        std::abort();
      }
      if (!SameMat(unchanged, rt)) {
        fprintf(stderr, "[oracle:png-roundtrip] PNG encode/decode round trip changed pixels\n");
        std::abort();
      }
    }
  }

  // Light post-processing on whatever decoded, as the reference does.
  const cv::Mat& work = !unchanged.empty() ? unchanged
                        : !mode_img.empty() ? mode_img
                        : dst_img;
  if (!work.empty()) {
    try {
      std::vector<cv::Mat> planes(work.channels());
      cv::split(work, planes);
      cv::Mat merged;
      if (!planes.empty()) cv::merge(planes, merged);
    } catch (const cv::Exception&) {
    }
  }
  return 0;
}