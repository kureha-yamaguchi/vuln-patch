#include <cstddef>
#include <cstdint>

#include <opencv2/opencv.hpp>
#include <fuzzer/FuzzedDataProvider.h>

#include <string>
#include <vector>

namespace {

// Build a crafted paletted BMP where biBitCount / biWidth / palette-size come
// straight from the fuzz bytes (unclamped), so BmpDecoder::readData sees header
// values inconsistent with the actual palette / pixel payload.
std::vector<uint8_t> BuildBmp(FuzzedDataProvider& fdp) {
  // Controlling fields carved directly from the fuzzer.
  const uint8_t  bpp_sel   = fdp.ConsumeIntegral<uint8_t>();   // selects bit depth
  const int32_t  width     = fdp.ConsumeIntegral<int32_t>();   // biWidth (unclamped)
  const int32_t  height    = fdp.ConsumeIntegral<int32_t>();   // biHeight (unclamped)
  const uint8_t  pal_count = fdp.ConsumeIntegral<uint8_t>();   // palette entries emitted

  // Allowed paletted bit depths (<=8bpp) plus some invalid noise values so the
  // fuzzer can explore the whole range of biBitCount.
  static const uint16_t bpps[] = {1, 2, 4, 8, 16, 24, 0, 3};
  const uint16_t biBitCount = bpps[bpp_sel % (sizeof(bpps) / sizeof(bpps[0]))];

  std::vector<uint8_t> pixels = fdp.ConsumeRemainingBytes<uint8_t>();

  auto put16 = [](std::vector<uint8_t>& v, uint16_t x) {
    v.push_back(x & 0xFF);
    v.push_back((x >> 8) & 0xFF);
  };
  auto put32 = [](std::vector<uint8_t>& v, uint32_t x) {
    v.push_back(x & 0xFF);
    v.push_back((x >> 8) & 0xFF);
    v.push_back((x >> 16) & 0xFF);
    v.push_back((x >> 24) & 0xFF);
  };

  const uint32_t palette_bytes = static_cast<uint32_t>(pal_count) * 4u;
  const uint32_t header_size   = 14u + 40u;           // file hdr + BITMAPINFOHEADER
  const uint32_t pixel_offset  = header_size + palette_bytes;

  std::vector<uint8_t> bmp;
  bmp.reserve(pixel_offset + pixels.size());

  // -- BITMAPFILEHEADER (14 bytes) --
  bmp.push_back('B');
  bmp.push_back('M');
  put32(bmp, pixel_offset + static_cast<uint32_t>(pixels.size())); // bfSize
  put16(bmp, 0);                                                   // reserved1
  put16(bmp, 0);                                                   // reserved2
  put32(bmp, pixel_offset);                                        // bfOffBits

  // -- BITMAPINFOHEADER (40 bytes) --
  put32(bmp, 40);                                   // biSize
  put32(bmp, static_cast<uint32_t>(width));         // biWidth
  put32(bmp, static_cast<uint32_t>(height));        // biHeight
  put16(bmp, 1);                                     // biPlanes
  put16(bmp, biBitCount);                            // biBitCount
  put32(bmp, 0);                                     // biCompression (BI_RGB)
  put32(bmp, 0);                                     // biSizeImage
  put32(bmp, 0);                                     // biXPelsPerMeter
  put32(bmp, 0);                                     // biYPelsPerMeter
  put32(bmp, pal_count);                             // biClrUsed
  put32(bmp, 0);                                     // biClrImportant

  // -- Palette (truncated / inconsistent with biBitCount on purpose) --
  for (uint32_t i = 0; i < pal_count; ++i) {
    uint8_t b = static_cast<uint8_t>(i);
    bmp.push_back(b);           // blue
    bmp.push_back(b);           // green
    bmp.push_back(b);           // red
    bmp.push_back(0);           // reserved
  }

  // -- Pixel data (possibly far shorter than width*height requires) --
  bmp.insert(bmp.end(), pixels.begin(), pixels.end());

  return bmp;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0) return 0;

  FuzzedDataProvider fdp(data, size);

  // ---- NEW ROUTE: crafted paletted BMP into BmpDecoder::readData (H6) ----
  // We build a BMP whose biBitCount/biWidth/palette size are carved from the
  // fuzz bytes, then drive it through imdecode with grayscale + color modes so
  // the <=8bpp CvtPaletteToGray / getBytes(src_pitch) path executes.
  {
    std::vector<uint8_t> bmp = BuildBmp(fdp);
    if (!bmp.empty()) {
      try {
        cv::Mat m1 = cv::imdecode(bmp, cv::IMREAD_GRAYSCALE);
        (void)m1;
      } catch (const cv::Exception&) {}
      try {
        cv::Mat m2 = cv::imdecode(bmp, cv::IMREAD_COLOR);
        (void)m2;
      } catch (const cv::Exception&) {}
      try {
        cv::Mat m3 = cv::imdecode(bmp, cv::IMREAD_UNCHANGED);
        (void)m3;
      } catch (const cv::Exception&) {}
    }
  }

  // ---- ANCHOR: feed the raw (data,size) bytes to imdecode exactly like the
  // reference harness, so the recorded PoC still exercises the PNG path. ----
  {
    std::vector<uint8_t> raw(data, data + size);
    try {
      cv::Mat orig = cv::imdecode(raw, cv::IMREAD_UNCHANGED);
      if (!orig.empty()) {
        cv::Mat cloned = orig.clone();
        try { cloned.t(); } catch (const cv::Exception&) {}
        std::vector<cv::Mat> ch(orig.channels());
        cv::split(orig, ch);
        if (!ch.empty()) {
          cv::Mat merged;
          cv::merge(ch, merged);
        }
      }
    } catch (const cv::Exception&) {}
  }

  return 0;
}