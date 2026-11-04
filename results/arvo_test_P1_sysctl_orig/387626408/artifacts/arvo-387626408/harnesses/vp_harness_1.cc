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

// Same bytes-to-API mapping as the reference harness: the remaining bytes
// are copied verbatim into a std::vector<uchar> and handed to cv::imdecode.
bool DecodeWithFlags(const std::vector<uchar>& raw, int flags, cv::Mat* out) {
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
  FuzzedDataProvider fdp(data, size);
  const int selector = fdp.ConsumeIntegral<int>();
  const std::string image_string = fdp.ConsumeRemainingBytesAsString();
  if (image_string.empty()) return 0;

  std::vector<uchar> raw(image_string.size());
  std::copy(image_string.data(), image_string.data() + image_string.size(),
            raw.data());

  // 1) Most direct route: exactly what the reference harness does.
  cv::Mat img;
  DecodeWithFlags(raw, cv::IMREAD_UNCHANGED, &img);
  Touch(img);

  // 2) Same buffer, other decode modes. Each call constructs a fresh
  //    PngDecoder and re-runs readHeader's chunk walk, then diverges in
  //    readData / colour conversion paths.
  static const int kFlags[] = {
      cv::IMREAD_COLOR,
      cv::IMREAD_GRAYSCALE,
      cv::IMREAD_ANYDEPTH | cv::IMREAD_ANYCOLOR,
      cv::IMREAD_REDUCED_COLOR_2,
      cv::IMREAD_REDUCED_GRAYSCALE_4,
      cv::IMREAD_COLOR | cv::IMREAD_IGNORE_ORIENTATION,
  };
  const unsigned sel = static_cast<unsigned>(selector);
  const size_t nflags = sizeof(kFlags) / sizeof(kFlags[0]);
  {
    cv::Mat m;
    DecodeWithFlags(raw, kFlags[sel % nflags], &m);
    Touch(m);
  }

  // 3) Multi-page decode entry point over the same buffer (APNG frames).
  if (sel & 0x100) {
    try {
      std::vector<cv::Mat> pages;
      cv::imdecodemulti(raw, cv::IMREAD_UNCHANGED, pages);
      for (size_t i = 0; i < pages.size() && i < 4; ++i) Touch(pages[i]);
    } catch (const cv::Exception&) {
    } catch (...) {
    }
  }

  // 4) File-backed route: readHeader's m_f branch (fopen + png_init_io +
  //    fread of signature + read_chunk over FILE*), a different I/O path
  //    feeding the same chunk-size assumptions.
  if ((sel & 0x200) && raw.size() < (1u << 20)) {
    std::string fname;
    try {
      fname = cv::tempfile(".png");
    } catch (...) {
      fname.clear();
    }
    if (!fname.empty()) {
      FILE* f = fopen(fname.c_str(), "wb");
      if (f) {
        size_t w = fwrite(raw.data(), 1, raw.size(), f);
        fclose(f);
        if (w == raw.size()) {
          try {
            cv::Mat fm = cv::imread(fname, cv::IMREAD_UNCHANGED);
            Touch(fm);
          } catch (const cv::Exception&) {
          } catch (...) {
          }
        }
        remove(fname.c_str());
      }
    }
  }

  return 0;
}