#include <cstddef>
#include <cstdint>
#include <opencv2/opencv.hpp>
#include <fuzzer/FuzzedDataProvider.h>

#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

namespace {

// New route: write the same bytes to a file and decode them through the
// animation reader, which drives PngDecoder::readHeader along the FILE*
// branch (fopen/png_init_io/fread) instead of the in-memory buffer branch.
void TryAnimationRoute(const std::string& image_string) {
  if (image_string.empty()) return;
  std::string fname;
  try {
    fname = cv::tempfile(".png");
  } catch (...) {
    return;
  }
  FILE* f = fopen(fname.c_str(), "wb");
  if (!f) return;
  size_t w = fwrite(image_string.data(), 1, image_string.size(), f);
  fclose(f);
  if (w != image_string.size()) {
    std::remove(fname.c_str());
    return;
  }

  try {
    cv::Animation anim;
    bool ok = cv::imreadanimation(fname, anim);
    if (ok) {
      if (anim.frames.size() != anim.durations.size()) {
        fprintf(stderr,
                "[oracle:anim-frames-durations] frames=%zu durations=%zu\n",
                anim.frames.size(), anim.durations.size());
        std::remove(fname.c_str());
        std::abort();
      }
      for (const cv::Mat& fr : anim.frames) {
        if (!fr.empty()) {
          cv::Mat c = fr.clone();
          (void)c.channels();
        }
      }
    }
  } catch (const cv::Exception&) {
  } catch (...) {
  }

  // A partial-range read of the same file (start offset into the frames).
  try {
    cv::Animation anim2;
    (void)cv::imreadanimation(fname, anim2, 1, 2);
  } catch (const cv::Exception&) {
  } catch (...) {
  }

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
  (void)max_pixels;
  const std::string image_string =
      fuzzed_data_provider.ConsumeRemainingBytesAsString();

  // New route first (file-based APNG animation reader).
  TryAnimationRoute(image_string);

  // Anchor: same bytes-to-API mapping as the reference harness.
  cv::Mat original_image;
  cv::Mat cloned_image =
      GetCVImage(image_string, cv::IMREAD_UNCHANGED, &original_image)
          ? original_image.clone()
          : backup_image.clone();

  // Different mode: RGB colour conversion path (setRGB in imdecode_).
  cv::Mat rgb_image;
  GetCVImage(image_string, cv::IMREAD_COLOR_RGB, &rgb_image);

  try {
    std::vector<cv::Mat> split_image(cloned_image.channels());
    cv::split(cloned_image, split_image);
    if (!split_image.empty()) {
      cv::Mat merged;
      cv::merge(split_image, merged);
    }
  } catch (cv::Exception& e) {
  }
  return 0;
}