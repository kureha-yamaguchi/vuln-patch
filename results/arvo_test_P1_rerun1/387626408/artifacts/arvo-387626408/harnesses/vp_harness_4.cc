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

// Route 1: file-based signature probe via haveImageReader (findDecoder(filename)).
void ProbeViaFile(const std::vector<uchar>& buf) {
  if (buf.empty()) return;
  std::string fname;
  try {
    fname = cv::tempfile(".png");
  } catch (...) {
    return;
  }
  FILE* f = fopen(fname.c_str(), "wb");
  if (!f) return;
  size_t w = fwrite(buf.data(), 1, buf.size(), f);
  fclose(f);
  if (w == buf.size()) {
    try {
      (void)cv::haveImageReader(fname);
    } catch (...) {
    }
  }
  remove(fname.c_str());
}

int PickFlags(int selector) {
  switch (static_cast<unsigned>(selector) % 5) {
    case 0: return cv::IMREAD_COLOR_RGB;
    case 1: return cv::IMREAD_REDUCED_COLOR_2;
    case 2: return cv::IMREAD_ANYDEPTH | cv::IMREAD_ANYCOLOR;
    case 3: return cv::IMREAD_GRAYSCALE;
    default: return cv::IMREAD_UNCHANGED;
  }
}

bool SameMat(const cv::Mat& a, const cv::Mat& b) {
  if (a.rows != b.rows || a.cols != b.cols || a.type() != b.type()) return false;
  size_t rowBytes = a.cols * a.elemSize();
  for (int r = 0; r < a.rows; ++r) {
    if (memcmp(a.ptr(r), b.ptr(r), rowBytes) != 0) return false;
  }
  return true;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  FuzzedDataProvider fdp(data, size);
  const int selector = fdp.ConsumeIntegral<int>();
  const std::string image_string = fdp.ConsumeRemainingBytesAsString();
  if (image_string.empty()) return 0;

  std::vector<uchar> raw(image_string.begin(), image_string.end());

  // New route: probe the decoder registry from a file.
  ProbeViaFile(raw);

  // Decode with a non-default flag set (setRGB / setScale / ANYDEPTH paths)
  // using the Mat* dst overload.
  const int flags = PickFlags(selector);
  cv::Mat decoded;
  try {
    cv::imdecode(raw, flags, &decoded);
  } catch (const cv::Exception&) {
    return 0;
  }
  if (decoded.empty()) return 0;

  // Metamorphic oracle: PNG is lossless, so encode->decode must round-trip.
  const int depth = decoded.depth();
  const int ch = decoded.channels();
  if ((depth != CV_8U && depth != CV_16U) || !(ch == 1 || ch == 3 || ch == 4))
    return 0;
  if (decoded.dims != 2) return 0;
  if ((size_t)decoded.rows * (size_t)decoded.cols > (1u << 22)) return 0;

  std::vector<uchar> encoded;
  bool ok = false;
  try {
    ok = cv::imencode(".png", decoded, encoded);
  } catch (const cv::Exception&) {
    return 0;
  }
  if (!ok || encoded.empty()) return 0;

  cv::Mat redecoded;
  try {
    redecoded = cv::imdecode(encoded, cv::IMREAD_UNCHANGED);
  } catch (const cv::Exception&) {
    fprintf(stderr, "[oracle:png-roundtrip-throw] re-decode of own encoding threw\n");
    std::abort();
  }
  if (redecoded.empty()) {
    fprintf(stderr, "[oracle:png-roundtrip-empty] re-decode of own encoding failed\n");
    std::abort();
  }
  if (!SameMat(decoded, redecoded)) {
    fprintf(stderr,
            "[oracle:png-roundtrip-mismatch] %dx%d type %d vs %dx%d type %d\n",
            decoded.cols, decoded.rows, decoded.type(), redecoded.cols,
            redecoded.rows, redecoded.type());
    std::abort();
  }
  return 0;
}