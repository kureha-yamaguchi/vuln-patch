#include <cstddef>
#include <cstdint>
#include <opencv2/opencv.hpp>
#include <fuzzer/FuzzedDataProvider.h>

#include <cstdio>
#include <string>
#include <vector>

namespace {

bool WriteFile(const std::string& path, const uint8_t* p, size_t n) {
  FILE* f = fopen(path.c_str(), "wb");
  if (!f) return false;
  bool ok = (n == 0) || (fwrite(p, 1, n, f) == n);
  if (fclose(f) != 0) ok = false;
  return ok;
}

const std::string& GifPath() {
  static const std::string p = cv::tempfile(".gif");
  return p;
}

const std::string& PngPath() {
  static const std::string p = cv::tempfile(".png");
  return p;
}

void PutLE16(std::vector<uint8_t>& v, uint16_t x) {
  v.push_back(static_cast<uint8_t>(x & 0xFF));
  v.push_back(static_cast<uint8_t>(x >> 8));
}

// Build a GIF89a whose bgColor / transparentColor indices are fuzz-owned,
// with a small global color table and Background disposal on frames.
std::vector<uint8_t> BuildGif(const uint8_t* data, size_t size) {
  FuzzedDataProvider g(data, size);
  std::vector<uint8_t> out;
  const char hdr[] = "GIF89a";
  out.insert(out.end(), hdr, hdr + 6);

  const uint16_t sw = static_cast<uint16_t>(1 + g.ConsumeIntegralInRange<uint16_t>(0, 63));
  const uint16_t sh = static_cast<uint16_t>(1 + g.ConsumeIntegralInRange<uint16_t>(0, 63));
  uint8_t lsdPacked = g.ConsumeIntegral<uint8_t>();
  lsdPacked |= 0x80;  // global color table present
  const uint8_t bgColor = g.ConsumeIntegral<uint8_t>();  // full range, unclamped
  PutLE16(out, sw);
  PutLE16(out, sh);
  out.push_back(lsdPacked);
  out.push_back(bgColor);
  out.push_back(0);  // aspect

  const size_t gctBytes = 3u * (1u << ((lsdPacked & 7) + 1));
  {
    std::vector<uint8_t> t = g.ConsumeBytes<uint8_t>(gctBytes);
    t.resize(gctBytes, 0);
    out.insert(out.end(), t.begin(), t.end());
  }

  const int frames = 1 + (g.ConsumeIntegral<uint8_t>() & 1) + 1;  // 2..3 frames
  for (int fr = 0; fr < frames; ++fr) {
    // Graphic Control Extension
    uint8_t gceRaw = g.ConsumeIntegral<uint8_t>();
    uint8_t disposal = (gceRaw >> 2) & 7;
    if (!(gceRaw & 0x80)) disposal = 2;  // usually Background disposal
    uint8_t gcePacked = static_cast<uint8_t>((disposal << 2) | ((gceRaw & 0x40) ? 0 : 1));
    const uint8_t transColor = g.ConsumeIntegral<uint8_t>();  // full range
    out.push_back(0x21);
    out.push_back(0xF9);
    out.push_back(0x04);
    out.push_back(gcePacked);
    PutLE16(out, g.ConsumeIntegral<uint8_t>());
    out.push_back(transColor);
    out.push_back(0x00);

    // Image descriptor
    out.push_back(0x2C);
    const uint16_t left = g.ConsumeIntegralInRange<uint16_t>(0, 63);
    const uint16_t top = g.ConsumeIntegralInRange<uint16_t>(0, 63);
    const uint16_t iw = static_cast<uint16_t>(1 + g.ConsumeIntegralInRange<uint16_t>(0, 63));
    const uint16_t ih = static_cast<uint16_t>(1 + g.ConsumeIntegralInRange<uint16_t>(0, 63));
    PutLE16(out, left);
    PutLE16(out, top);
    PutLE16(out, iw);
    PutLE16(out, ih);
    const uint8_t imgPacked = g.ConsumeIntegral<uint8_t>();
    out.push_back(imgPacked);
    if (imgPacked & 0x80) {
      const size_t lctBytes = 3u * (1u << ((imgPacked & 7) + 1));
      std::vector<uint8_t> t = g.ConsumeBytes<uint8_t>(lctBytes);
      t.resize(lctBytes, 0);
      out.insert(out.end(), t.begin(), t.end());
    }
    out.push_back(g.ConsumeIntegral<uint8_t>());  // LZW min code size (unclamped)

    size_t payload = g.ConsumeIntegralInRange<size_t>(0, 1024);
    std::vector<uint8_t> body = g.ConsumeBytes<uint8_t>(payload);
    size_t off = 0;
    while (off < body.size()) {
      size_t n = body.size() - off;
      if (n > 255) n = 255;
      out.push_back(static_cast<uint8_t>(n));
      out.insert(out.end(), body.begin() + off, body.begin() + off + n);
      off += n;
    }
    out.push_back(0x00);  // block terminator
  }
  out.push_back(0x3B);  // trailer
  return out;
}

void ExerciseGifFileRoute(const uint8_t* data, size_t size) {
  std::vector<uint8_t> gif = BuildGif(data, size);
  const std::string& path = GifPath();
  if (!WriteFile(path, gif.data(), gif.size())) return;
  try {
    (void)cv::haveImageReader(path);
  } catch (...) {}
  try {
    (void)cv::imcount(path, cv::IMREAD_UNCHANGED);
  } catch (...) {}
  try {
    cv::Mat m = cv::imread(path, cv::IMREAD_UNCHANGED);
    (void)m.empty();
  } catch (...) {}
  try {
    std::vector<cv::Mat> pages;
    (void)cv::imreadmulti(path, pages, cv::IMREAD_COLOR);
  } catch (...) {}
}

// File-backed decode of the same bytes the anchor uses: takes the fopen /
// png_init_io branch of PngDecoder::readHeader via imread_ instead of imdecode_.
void ExerciseFileRoute(const std::string& image_string) {
  if (image_string.empty()) return;
  const std::string& path = PngPath();
  if (!WriteFile(path, reinterpret_cast<const uint8_t*>(image_string.data()),
                 image_string.size()))
    return;
  try {
    cv::Mat m = cv::imread(path, cv::IMREAD_UNCHANGED);
    (void)m.empty();
  } catch (...) {}
}

bool GetCVImage(const std::string& image_string, const int max_pixels,
                cv::Mat* original_image) {
  (void)max_pixels;
  if (image_string.empty()) return false;
  std::vector<uchar> raw_data(image_string.size());
  const char* ptr = image_string.data();
  std::copy(ptr, ptr + image_string.size(), raw_data.data());
  try {
    *original_image = cv::imdecode(raw_data, cv::IMREAD_UNCHANGED);
  } catch (cv::Exception& e) {
  } catch (...) {}
  return !original_image->empty();
}

void TestInternalMethods(const cv::Mat& mat) {
  try { mat.t(); } catch (...) {}
  try { mat.diag(); } catch (...) {}
}

void TestSplitAndMerge(const cv::Mat& image) {
  try {
    std::vector<cv::Mat> split_image(image.channels());
    cv::split(image, split_image);
    if (!split_image.empty()) {
      cv::Mat new_image;
      cv::merge(split_image, new_image);
    }
  } catch (...) {}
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

  // New route 1: GIF89a with fuzz-owned bgColor / transparent index and
  // Background disposal, decoded from file through imread/imreadmulti/imcount.
  ExerciseGifFileRoute(data, size);

  // New route 2: same bytes as the anchor, decoded from a file (imread_).
  ExerciseFileRoute(image_string);

  // Anchor: identical mapping to the reference harness.
  cv::Mat original_image;
  cv::Mat cloned_image = GetCVImage(image_string, max_pixels, &original_image)
                             ? original_image.clone()
                             : backup_image.clone();

  TestInternalMethods(cloned_image);
  TestSplitAndMerge(cloned_image);
  return 0;
}