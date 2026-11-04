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

// Write the fuzzed image bytes to a temporary file so that the decoder is
// driven through its FILE* path (m_f / fread / png_init_io branch of
// PngDecoder::readHeader and read_from_io), which the in-memory imdecode
// route never exercises.
bool WriteTemp(const std::string& bytes, std::string* out_name) {
  std::string name;
  try {
    name = cv::tempfile(".png");
  } catch (...) {
    return false;
  }
  if (name.empty()) return false;
  FILE* f = fopen(name.c_str(), "wb");
  if (!f) return false;
  size_t w = bytes.empty() ? 0 : fwrite(bytes.data(), 1, bytes.size(), f);
  fclose(f);
  if (w != bytes.size()) {
    std::remove(name.c_str());
    return false;
  }
  *out_name = name;
  return true;
}

void FileRoute(const std::string& image_string, int selector) {
  std::string fname;
  if (!WriteTemp(image_string, &fname)) return;

  // haveImageReader: findDecoder on the file signature.
  try {
    (void)cv::haveImageReader(fname);
  } catch (...) {}

  // imcount: opens the decoder on a file and runs readHeader (file-mode path)
  // then iterates pages/frames via nextPage.
  const int count_flags[] = {cv::IMREAD_ANYCOLOR, cv::IMREAD_UNCHANGED,
                             cv::IMREAD_GRAYSCALE, cv::IMREAD_COLOR};
  try {
    (void)cv::imcount(fname, count_flags[selector & 3]);
  } catch (...) {}

  std::remove(fname.c_str());
}

bool GetCVImage(const std::string& image_string, int flags,
                cv::Mat* original_image) {
  if (image_string.empty()) return false;
  std::vector<uchar> raw_data(image_string.size());
  const char* ptr = image_string.data();
  std::copy(ptr, ptr + image_string.size(), raw_data.data());
  try {
    *original_image = cv::imdecode(raw_data, flags);
  } catch (cv::Exception& e) {
  } catch (...) {
  }
  return !original_image->empty();
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  std::vector<uint8_t> image_data = {data, data + size};
  cv::Mat backup_image =
      cv::Mat(1, image_data.size(), CV_8UC1, image_data.data());

  FuzzedDataProvider fuzzed_data_provider(data, size);
  const int max_pixels = fuzzed_data_provider.ConsumeIntegral<int>();
  const std::string image_string =
      fuzzed_data_provider.ConsumeRemainingBytesAsString();
  if (image_string.empty()) return 0;

  // New route first: the same bytes through the file-based decoder path
  // (imcount / haveImageReader -> PngDecoder::readHeader with m_f set).
  FileRoute(image_string, max_pixels);

  // Anchor: in-memory decode, same byte mapping as the reference harness.
  cv::Mat original_image;
  bool ok = GetCVImage(image_string, cv::IMREAD_UNCHANGED, &original_image);

  // Additional decode modes on the in-memory path (different flag paths in
  // imdecode_: RGB, grayscale, reduced scale).
  const int extra_flags[] = {cv::IMREAD_COLOR, cv::IMREAD_GRAYSCALE,
                             cv::IMREAD_REDUCED_COLOR_2, cv::IMREAD_ANYDEPTH | cv::IMREAD_ANYCOLOR};
  {
    cv::Mat other;
    GetCVImage(image_string, extra_flags[(max_pixels >> 2) & 3], &other);
  }

  cv::Mat cloned_image = ok ? original_image.clone() : backup_image.clone();
  try {
    cv::Mat t = cloned_image.t();
    (void)t;
  } catch (...) {}
  try {
    std::vector<cv::Mat> split_image(cloned_image.channels());
    cv::split(cloned_image, split_image);
    if (!split_image.empty()) {
      cv::Mat merged;
      cv::merge(split_image, merged);
    }
  } catch (...) {}
  return 0;
}