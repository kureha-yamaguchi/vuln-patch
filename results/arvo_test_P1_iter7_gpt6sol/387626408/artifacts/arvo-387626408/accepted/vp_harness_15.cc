#include <cstddef>
#include <cstdint>
#include <opencv2/opencv.hpp>
#include <fuzzer/FuzzedDataProvider.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 8 || size > 65536) return 0;

  // Preserve the reference harness's byte-for-byte input construction.
  const std::string image_string(reinterpret_cast<const char*>(data), size);
  std::vector<uchar> raw_data(image_string.size());
  std::copy(image_string.data(), image_string.data() + image_string.size(),
            raw_data.data());

  try {
    const int width = 64 + (data[4] & 31);
    const int height = 64 + (data[5] & 31);
    cv::Mat source(height, width, CV_8UC3);
    uchar* pixels = source.ptr<uchar>(0);
    for (size_t i = 0; i < source.total() * source.elemSize(); ++i)
      pixels[i] = raw_data[i % raw_data.size()];

    std::vector<uchar> jp2;
    if (cv::imencode(".jp2", source, jp2)) {
      // Exercise a complete JPEG 2000 decode and the RGB option path first.
      cv::Mat baseline = cv::imdecode(jp2, cv::IMREAD_COLOR_RGB);
      (void)baseline;

      // In the codestream SIZ marker, each component has an unrestricted
      // XRsiz/YRsiz pair. Change the second and third components while
      // retaining the encoder's container and compressed image data.
      for (size_t i = 0; i + 51 <= jp2.size(); ++i) {
        if (jp2[i] != 0xff || jp2[i + 1] != 0x4f ||
            jp2[i + 2] != 0xff || jp2[i + 3] != 0x51 ||
            jp2[i + 40] != 0 || jp2[i + 41] != 3)
          continue;

        jp2[i + 46] = data[0];
        jp2[i + 47] = data[1];
        jp2[i + 49] = data[2];
        jp2[i + 50] = data[3];

        cv::Mat subsampled = cv::imdecode(jp2, cv::IMREAD_UNCHANGED);
        (void)subsampled;
        break;
      }
    }
  } catch (const cv::Exception&) {
  }

  // Keep the recorded input's original, unmodified decode mapping as the
  // final call, after the JPEG 2000 routes have run.
  try {
    cv::Mat anchored = cv::imdecode(raw_data, cv::IMREAD_UNCHANGED);
    (void)anchored;
  } catch (const cv::Exception&) {
  }
  return 0;
}