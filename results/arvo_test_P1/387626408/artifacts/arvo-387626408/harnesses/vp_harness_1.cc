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

// Same byte -> buffer mapping as the reference harness's GetCVImage.
bool DecodeWithFlags(const std::string& image_string, int flags, cv::Mat* out) {
  if (image_string.empty()) return false;
  std::vector<uchar> raw_data(image_string.size());
  const char* ptr = image_string.data();
  std::copy(ptr, ptr + image_string.size(), raw_data.data());
  try {
    *out = cv::imdecode(raw_data, flags);
  } catch (const cv::Exception&) {
  } catch (...) {
  }
  return !out->empty();
}

void Touch(const cv::Mat& m) {
  if (m.empty()) return;
  try {
    cv::Mat c = m.clone();
    (void)c.t();
    std::vector<cv::Mat> planes(c.channels());
    cv::split(c, planes);
  } catch (const cv::Exception&) {
  } catch (...) {
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Keep the reference harness's carving: an int from FDP, rest is the image.
  FuzzedDataProvider fdp(data, size);
  const int selector = fdp.ConsumeIntegral<int>();
  const std::string image_string = fdp.ConsumeRemainingBytesAsString();
  if (image_string.empty()) return 0;

  // 1) Primary anchor: exactly what the reference harness does.
  cv::Mat img;
  DecodeWithFlags(image_string, cv::IMREAD_UNCHANGED, &img);
  Touch(img);

  // 2) Re-enter PngDecoder::readHeader with other flag combinations; each
  //    imdecode builds a fresh decoder and re-walks the chunk loop
  //    (acTL / fcTL / bKGD / PLTE / tRNS reads on chunk.p).
  static const int kFlags[] = {
      cv::IMREAD_COLOR,
      cv::IMREAD_GRAYSCALE,
      cv::IMREAD_ANYDEPTH | cv::IMREAD_ANYCOLOR,
      cv::IMREAD_REDUCED_COLOR_2,
      cv::IMREAD_REDUCED_GRAYSCALE_4,
      cv::IMREAD_COLOR | cv::IMREAD_IGNORE_ORIENTATION,
  };
  const size_t nflags = sizeof(kFlags) / sizeof(kFlags[0]);
  unsigned sel = static_cast<unsigned>(selector);
  {
    cv::Mat m;
    DecodeWithFlags(image_string, kFlags[sel % nflags], &m);
    Touch(m);
  }

  // 3) Multi-page decode entry point -> also reaches the PNG readHeader.
  if (sel & 0x100) {
    try {
      std::vector<uchar> buf(image_string.begin(), image_string.end());
      std::vector<cv::Mat> mats;
      cv::imdecodemulti(buf, cv::IMREAD_UNCHANGED, mats);
      for (const auto& m : mats) Touch(m);
    } catch (const cv::Exception&) {
    } catch (...) {
    }
  }

  // 4) File-backed route: readHeader's m_f branch (fread sig + read_chunk
  //    from FILE*) instead of the memory-buffer branch.
  if (sel & 0x200) {
    std::string fname;
    try {
      fname = cv::tempfile(".png");
    } catch (...) {
      fname.clear();
    }
    if (!fname.empty()) {
      FILE* f = fopen(fname.c_str(), "wb");
      if (f) {
        size_t w = fwrite(image_string.data(), 1, image_string.size(), f);
        fclose(f);
        if (w == image_string.size()) {
          try {
            cv::Mat m = cv::imread(fname, (sel & 0x400) ? cv::IMREAD_COLOR
                                                       : cv::IMREAD_UNCHANGED);
            Touch(m);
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