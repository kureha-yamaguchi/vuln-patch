#include <cstddef>
#include <cstdint>

#include <opencv2/opencv.hpp>
#include <fuzzer/FuzzedDataProvider.h>

// H6: cv::BmpDecoder::readData — paletted (<=8bpp) BMP with inconsistent
// bpp / width / palette-size.  Same root-cause family as the PNG chunk
// over-read: a decoder trusts header-derived sizes (m_bpp, m_width) to
// size a fixed buffer and index a palette, without verifying the actual
// file content is long enough.
//
// We build a BITMAPINFOHEADER BMP in the harness, splicing fuzzed bytes
// into biWidth / biHeight / biBitCount / biClrUsed and truncating the
// palette + pixel data.  Then imdecode(IMREAD_GRAYSCALE) drives
// BmpDecoder::readHeader + readData.
//
// IMPORTANT: to keep the recorded PoC (a PNG) a valid seed that still
// reproduces at the anchored site, we ALSO call imdecode on the raw fuzz
// bytes the exact same way the reference harness does, first.

namespace {

void put_u16le(std::vector<uint8_t>& v, uint16_t x) {
  v.push_back((uint8_t)(x & 0xFF));
  v.push_back((uint8_t)((x >> 8) & 0xFF));
}
void put_u32le(std::vector<uint8_t>& v, uint32_t x) {
  v.push_back((uint8_t)(x & 0xFF));
  v.push_back((uint8_t)((x >> 8) & 0xFF));
  v.push_back((uint8_t)((x >> 16) & 0xFF));
  v.push_back((uint8_t)((x >> 24) & 0xFF));
}
void put_i32le(std::vector<uint8_t>& v, int32_t x) { put_u32le(v, (uint32_t)x); }

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // ---- 1) Keep the reference harness byte-to-API mapping exactly, so the
  //         recorded PoC still reaches its anchored site via imdecode. ----
  {
    std::vector<uint8_t> raw(data, data + size);
    if (!raw.empty()) {
      try {
        cv::Mat m = cv::imdecode(raw, cv::IMREAD_UNCHANGED);
      } catch (const cv::Exception&) {
      }
    }
  }

  // ---- 2) New route: construct a paletted BMP from the fuzz bytes and
  //         drive BmpDecoder::readData with inconsistent header fields. ----
  if (size < 16) return 0;

  FuzzedDataProvider fdp(data, size);

  // Carve the controlling header fields. Give the fuzzer the whole range;
  // do NOT clamp to "safe" values.
  const int32_t  biWidth   = fdp.ConsumeIntegral<int32_t>();
  const int32_t  biHeight  = fdp.ConsumeIntegral<int32_t>();
  const uint16_t biBitCount = fdp.ConsumeIntegral<uint16_t>();  // bpp field
  const uint32_t biClrUsed  = fdp.ConsumeIntegral<uint32_t>();  // palette entry count
  const uint32_t declOffBits = fdp.ConsumeIntegral<uint32_t>(); // bfOffBits
  const std::vector<uint8_t> tail = fdp.ConsumeRemainingBytes();

  // Fixed BITMAPINFOHEADER (40 bytes).
  const uint32_t infoHeaderSize = 40;
  const uint32_t fileHeaderSize = 14;

  std::vector<uint8_t> bmp;
  bmp.reserve(fileHeaderSize + infoHeaderSize + tail.size() + 1024);

  // BITMAPFILEHEADER
  bmp.push_back('B');
  bmp.push_back('M');
  put_u32le(bmp, 0);              // bfSize (ignored by decoder)
  put_u16le(bmp, 0);             // bfReserved1
  put_u16le(bmp, 0);             // bfReserved2
  put_u32le(bmp, declOffBits);    // bfOffBits (fuzzer-controlled -> m_offset)

  // BITMAPINFOHEADER
  put_u32le(bmp, infoHeaderSize); // biSize = 40
  put_i32le(bmp, biWidth);        // biWidth  (fuzzer-controlled)
  put_i32le(bmp, biHeight);       // biHeight (fuzzer-controlled; sign -> origin)
  put_u16le(bmp, 1);             // biPlanes
  put_u16le(bmp, biBitCount);     // biBitCount (fuzzer-controlled -> m_bpp)
  put_u32le(bmp, 0);             // biCompression = BI_RGB
  put_u32le(bmp, 0);             // biSizeImage
  put_i32le(bmp, 0);             // biXPelsPerMeter
  put_i32le(bmp, 0);             // biYPelsPerMeter
  put_u32le(bmp, biClrUsed);      // biClrUsed (fuzzer-controlled palette count)
  put_u32le(bmp, 0);             // biClrImportant

  // Palette + pixel data: splice remaining fuzz bytes verbatim, deliberately
  // (likely) truncated with respect to what the header claims. This is the
  // "truncated palette / pixel data" the H6 scaffold calls for.
  bmp.insert(bmp.end(), tail.begin(), tail.end());

  // IMREAD_GRAYSCALE drives the !color path in BmpDecoder::readData, which
  // triggers CvtPaletteToGray(m_palette, gray_palette, 1 << m_bpp) and the
  // getBytes(src, src_pitch) reads sized from m_width/m_bpp.
  try {
    cv::Mat g = cv::imdecode(bmp, cv::IMREAD_GRAYSCALE);
  } catch (const cv::Exception&) {
  }

  // Also exercise the color path (nch == 3) for a second route through the
  // same header-trust arithmetic.
  try {
    cv::Mat c = cv::imdecode(bmp, cv::IMREAD_COLOR);
  } catch (const cv::Exception&) {
  }

  return 0;
}