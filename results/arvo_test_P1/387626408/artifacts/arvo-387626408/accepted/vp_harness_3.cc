#include <cstddef>
#include <cstdint>
#include <opencv2/opencv.hpp>
#include <fuzzer/FuzzedDataProvider.h>

#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

namespace {

bool WriteFile(const std::string& path, const std::string& bytes) {
  FILE* f = fopen(path.c_str(), "wb");
  if (!f) return false;
  size_t n = bytes.empty() ? 0 : fwrite(bytes.data(), 1, bytes.size(), f);
  bool ok = (n == bytes.size());
  if (fclose(f) != 0) ok = false;
  return ok;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Same byte mapping as the reference harness: an int, then image bytes.
  FuzzedDataProvider fdp(data, size);
  const int selector = fdp.ConsumeIntegral<int>();
  const std::string image_string = fdp.ConsumeRemainingBytesAsString();
  if (image_string.empty()) return 0;

  std::string path;
  try {
    path = cv::tempfile(".png");
  } catch (...) {
    return 0;
  }
  if (!WriteFile(path, image_string)) {
    std::remove(path.c_str());
    return 0;
  }

  static const int kFlags[] = {
      cv::IMREAD_UNCHANGED,       cv::IMREAD_ANYCOLOR,
      cv::IMREAD_COLOR,           cv::IMREAD_GRAYSCALE,
      cv::IMREAD_ANYDEPTH,        cv::IMREAD_REDUCED_COLOR_2,
      cv::IMREAD_REDUCED_GRAYSCALE_4,
      cv::IMREAD_COLOR | cv::IMREAD_IGNORE_ORIENTATION};
  const unsigned sel = static_cast<unsigned>(selector);
  const int flags = kFlags[sel % (sizeof(kFlags) / sizeof(kFlags[0]))];

  // 1) New route: file-based multi-page header parsing via ImageCollection.
  size_t page_count = 0;
  try {
    page_count = cv::imcount(path, cv::IMREAD_UNCHANGED);
  } catch (...) {
  }

  // 2) New route: ranged multi-page file read.
  try {
    std::vector<cv::Mat> pages;
    int start = static_cast<int>((sel >> 8) % 3);
    int count = 1 + static_cast<int>((sel >> 16) % 4);
    if (page_count > 0 && static_cast<size_t>(start) >= page_count) start = 0;
    cv::imreadmulti(path, pages, start, count, flags);
    for (auto& m : pages) {
      if (!m.empty()) (void)m.channels();
    }
  } catch (...) {
  }

  // 3) Buffer-based decode (in-memory read path) with a fuzzed flag.
  std::vector<uchar> raw(image_string.begin(), image_string.end());
  cv::Mat from_buf;
  try {
    from_buf = cv::imdecode(raw, cv::IMREAD_UNCHANGED);
  } catch (...) {
  }
  try {
    cv::Mat tmp = cv::imdecode(raw, flags);
    if (!tmp.empty()) (void)tmp.clone();
  } catch (...) {
  }

  // 4) File-based decode; compare with buffer-based decode.
  cv::Mat from_file;
  try {
    from_file = cv::imread(path, cv::IMREAD_UNCHANGED);
  } catch (...) {
  }

  if (!from_buf.empty() && !from_file.empty()) {
    if (from_buf.rows != from_file.rows || from_buf.cols != from_file.cols ||
        from_buf.type() != from_file.type()) {
      fprintf(stderr,
              "[oracle:imdecode_vs_imread] buffer %dx%d type %d vs file %dx%d "
              "type %d\n",
              from_buf.cols, from_buf.rows, from_buf.type(), from_file.cols,
              from_file.rows, from_file.type());
      std::remove(path.c_str());
      std::abort();
    }
  }

  std::remove(path.c_str());
  return 0;
}