#include <cstddef>
#include <cstdint>
#include <opencv2/opencv.hpp>
#include <fuzzer/FuzzedDataProvider.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <unistd.h>

namespace {

// Writes the payload to a private temp file so that the file-backed
// decoder path (PngDecoder::readHeader with m_f / png_init_io) is used.
bool WriteTempFile(const std::string& path, const std::string& payload) {
  FILE* f = fopen(path.c_str(), "wb");
  if (!f) return false;
  size_t w = fwrite(payload.data(), 1, payload.size(), f);
  fclose(f);
  return w == payload.size();
}

// New route: cv::ImageCollection -> findDecoder(filename) -> setSource(filename)
// -> PngDecoder::readHeader (file branch) -> read_chunk / read_from_io,
// then at(i) -> readData -> processing_start for each frame.
void DriveImageCollection(const std::string& path, int flags) {
  try {
    cv::ImageCollection collection(path, flags);
    size_t n = collection.size();
    if (n > 8) n = 8;
    for (size_t i = 0; i < n; ++i) {
      try {
        const cv::Mat& m = collection.at(static_cast<int>(i));
        if (!m.empty()) {
          volatile int c = m.channels();
          (void)c;
          cv::Mat cl = m.clone();
          (void)cl;
        }
      } catch (const cv::Exception&) {
      } catch (...) {
      }
    }
    // Re-entrant use: iterate again via operator[] (cached / re-read path).
    for (size_t i = 0; i < n; ++i) {
      try {
        const cv::Mat& m = collection[static_cast<int>(i)];
        (void)m;
        collection.releaseCache(static_cast<int>(i));
      } catch (const cv::Exception&) {
      } catch (...) {
      }
    }
  } catch (const cv::Exception&) {
  } catch (...) {
  }
}

bool GetCVImage(const std::string& image_string, cv::Mat* original_image) {
  if (image_string.empty()) return false;
  std::vector<uchar> raw_data(image_string.size());
  const char* ptr = image_string.data();
  std::copy(ptr, ptr + image_string.size(), raw_data.data());
  try {
    *original_image = cv::imdecode(raw_data, cv::IMREAD_UNCHANGED);
  } catch (const cv::Exception&) {
  } catch (...) {
  }
  return !original_image->empty();
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Same bytes-to-API mapping as the reference harness: an int is consumed
  // (from the tail) and the remainder is the image payload.
  FuzzedDataProvider fdp(data, size);
  const int max_pixels = fdp.ConsumeIntegral<int>();
  const std::string image_string = fdp.ConsumeRemainingBytesAsString();
  if (image_string.empty()) return 0;

  // 1) New route first: file-based ImageCollection decoding.
  static std::string path;
  if (path.empty()) {
    char buf[128];
    snprintf(buf, sizeof(buf), "/tmp/cv_imgcoll_fuzz_%d.png",
             static_cast<int>(getpid()));
    path = buf;
  }
  if (WriteTempFile(path, image_string)) {
    int flags = (max_pixels & 1) ? cv::IMREAD_COLOR : cv::IMREAD_UNCHANGED;
    DriveImageCollection(path, flags);
    remove(path.c_str());
  }

  // 2) Anchor: in-memory imdecode path, as the reference harness does.
  cv::Mat original_image;
  if (GetCVImage(image_string, &original_image)) {
    cv::Mat cloned = original_image.clone();
    try {
      std::vector<cv::Mat> planes(cloned.channels());
      cv::split(cloned, planes);
      if (!planes.empty()) {
        cv::Mat merged;
        cv::merge(planes, merged);
      }
    } catch (const cv::Exception&) {
    } catch (...) {
    }
  }
  return 0;
}