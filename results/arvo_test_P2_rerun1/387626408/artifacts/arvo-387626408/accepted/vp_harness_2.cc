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

// Writes the image bytes to a temp file so the PNG decoder is driven through
// its FILE* branch (fopen/fread/feof/fseek) instead of the in-memory buffer.
bool WriteTemp(const std::string& path, const std::string& bytes) {
  FILE* f = fopen(path.c_str(), "wb");
  if (!f) return false;
  size_t w = fwrite(bytes.data(), 1, bytes.size(), f);
  fclose(f);
  return w == bytes.size();
}

void TouchMat(const cv::Mat& m) {
  if (m.empty()) return;
  try {
    cv::Mat c = m.clone();
    (void)c.t();
  } catch (...) {}
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Same bytes-to-API mapping as the reference harness.
  FuzzedDataProvider fdp(data, size);
  const int max_pixels = fdp.ConsumeIntegral<int>();
  (void)max_pixels;
  const std::string image_string = fdp.ConsumeRemainingBytesAsString();
  if (image_string.empty()) return 0;

  std::vector<uchar> raw_data(image_string.begin(), image_string.end());

  // ---- New route 1: file-based decoding (readHeader's m_f branch). ----
  std::string path;
  try {
    path = cv::tempfile(".png");
  } catch (...) {
    path.clear();
  }
  if (!path.empty() && WriteTemp(path, image_string)) {
    try {
      cv::Mat a = cv::imread(path, cv::IMREAD_UNCHANGED);
      TouchMat(a);
    } catch (...) {}
    try {
      std::vector<cv::Mat> frames;
      cv::imreadmulti(path, frames, cv::IMREAD_ANYCOLOR);
      for (size_t i = 0; i < frames.size() && i < 4; ++i) TouchMat(frames[i]);
    } catch (...) {}
    remove(path.c_str());
  }

  // ---- New route 2: multi-page buffer decoding. ----
  try {
    std::vector<cv::Mat> frames;
    cv::imdecodemulti(raw_data, cv::IMREAD_UNCHANGED, frames);
    for (size_t i = 0; i < frames.size() && i < 4; ++i) TouchMat(frames[i]);
  } catch (...) {}

  // ---- Anchor: same call as the reference harness. ----
  cv::Mat original_image;
  try {
    original_image = cv::imdecode(raw_data, cv::IMREAD_UNCHANGED);
  } catch (...) {}
  TouchMat(original_image);

  // Different flag set: RGB conversion path (setRGB) in the decoder.
  try {
    cv::Mat rgb = cv::imdecode(raw_data, cv::IMREAD_COLOR_RGB);
    if (!rgb.empty()) {
      std::vector<cv::Mat> planes(rgb.channels());
      cv::split(rgb, planes);
    }
  } catch (...) {}

  return 0;
}