#include <cstddef>
#include <cstdint>

#include <opencv2/opencv.hpp>
#include <fuzzer/FuzzedDataProvider.h>

// H6: cv::BmpDecoder::readData
//
// Route: cv::imdecode(buf, IMREAD_GRAYSCALE) on a crafted BMP whose
// BITMAPINFOHEADER advertises a small/odd biBitCount (<= 8 => paletted) and a
// biWidth that drives src_pitch, while the palette and pixel data are truncated.
// BmpDecoder::readData computes src_pitch from m_width/m_bpp, allocates
// _src(src_pitch + 32), builds gray_palette from (1 << m_bpp) palette entries,
// and then streams rows via m_strm.getBytes(src, src_pitch). All sizes are
// header-trusted; a mismatched bpp/width/palette-size/pixel-data over-reads.
//
// We build the BMP container in the harness so the fuzzer starts inside the
// right dialect: fixed "BM" magic, a BITMAPFILEHEADER and a 40-byte
// BITMAPINFOHEADER, with the controlling fields (biWidth, biHeight, biBitCount,
// biClrUsed, bfOffBits) carved from the fuzz bytes and left unclamped. The
// remainder of the fuzz input is spliced in as palette + pixel bytes.
//
// New route vs. the accepted PNG harnesses: this drives imdecode into
// BmpDecoder::readHeader / BmpDecoder::readData instead of PngDecoder, and uses
// IMREAD_GRAYSCALE (color==false) to exercise the CvtPaletteToGray /
// FillColorRow* paths.

namespace {

void put_u16(std::vector<uint8_t>& v, size_t off, uint16_t x) {
  v[off + 0] = (uint8_t)(x & 0xFF);
  v[off + 1] = (uint8_t)((x >> 8) & 0xFF);
}
void put_u32(std::vector<uint8_t>& v, size_t off, uint32_t x) {
  v[off + 0] = (uint8_t)(x & 0xFF);
  v[off + 1] = (uint8_t)((x >> 8) & 0xFF);
  v[off + 2] = (uint8_t)((x >> 16) & 0xFF);
  v[off + 3] = (uint8_t)((x >> 24) & 0xFF);
}
void put_i32(std::vector<uint8_t>& v, size_t off, int32_t x) {
  put_u32(v, off, (uint32_t)x);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  FuzzedDataProvider fdp(data, size);

  // Carve the controlling header fields from the fuzz bytes. Give the fuzzer
  // the whole range; do NOT clamp to "safe" values.
  const int32_t  biWidth    = fdp.ConsumeIntegral<int32_t>();
  const int32_t  biHeight   = fdp.ConsumeIntegral<int32_t>();
  const uint16_t biBitCount = fdp.ConsumeIntegral<uint16_t>();
  const uint32_t biClrUsed  = fdp.ConsumeIntegral<uint32_t>();
  // bfOffBits controls where pixel data starts; mismatch vs palette size
  // exercises the m_offset / palette layout trust.
  const uint32_t bfOffBitsRaw = fdp.ConsumeIntegral<uint32_t>();

  // Remainder becomes palette + pixel payload.
  std::vector<uint8_t> payload = fdp.ConsumeRemainingBytes<uint8_t>();

  const size_t kFileHdr = 14;  // BITMAPFILEHEADER
  const size_t kInfoHdr = 40;  // BITMAPINFOHEADER

  std::vector<uint8_t> bmp;
  bmp.resize(kFileHdr + kInfoHdr + payload.size(), 0);

  // BITMAPFILEHEADER
  bmp[0] = 'B';
  bmp[1] = 'M';
  put_u32(bmp, 2, (uint32_t)bmp.size());  // bfSize
  put_u16(bmp, 6, 0);                     // bfReserved1
  put_u16(bmp, 8, 0);                     // bfReserved2
  // bfOffBits: either fuzzer-chosen or default just past headers.
  uint32_t bfOffBits = bfOffBitsRaw;
  if (bfOffBits == 0)
    bfOffBits = (uint32_t)(kFileHdr + kInfoHdr);
  put_u32(bmp, 10, bfOffBits);

  // BITMAPINFOHEADER (40 bytes)
  const size_t ih = kFileHdr;
  put_u32(bmp, ih + 0, (uint32_t)kInfoHdr);  // biSize = 40
  put_i32(bmp, ih + 4, biWidth);             // biWidth
  put_i32(bmp, ih + 8, biHeight);            // biHeight (sign => origin)
  put_u16(bmp, ih + 12, 1);                  // biPlanes
  put_u16(bmp, ih + 14, biBitCount);         // biBitCount (paletted if <= 8)
  put_u32(bmp, ih + 16, 0);                  // biCompression = BI_RGB
  put_u32(bmp, ih + 20, 0);                  // biSizeImage
  put_i32(bmp, ih + 24, 0);                  // biXPelsPerMeter
  put_i32(bmp, ih + 28, 0);                  // biYPelsPerMeter
  put_u32(bmp, ih + 32, biClrUsed);          // biClrUsed (palette entry count)
  put_u32(bmp, ih + 36, 0);                  // biClrImportant

  // Splice payload (palette + pixel data) after the headers.
  if (!payload.empty())
    std::memcpy(bmp.data() + kFileHdr + kInfoHdr, payload.data(),
                payload.size());

  // Drive the BMP through the real public API, grayscale path first (color ==
  // false -> CvtPaletteToGray / FillColorRow* / icvCvt_BGR2Gray_8u).
  try {
    cv::Mat gray = cv::imdecode(bmp, cv::IMREAD_GRAYSCALE);
    if (!gray.empty()) {
      // Light touch so the decoded buffer is actually read on the fixed build.
      volatile double s = cv::sum(gray)[0];
      (void)s;
    }
  } catch (const cv::Exception&) {
  } catch (...) {
  }

  // Also exercise the color / unchanged paths over the same crafted container,
  // so the fuzzer explores the paletted->BGR and reduced-size branches too.
  try {
    cv::Mat color = cv::imdecode(bmp, cv::IMREAD_COLOR);
    (void)color;
  } catch (const cv::Exception&) {
  } catch (...) {
  }

  try {
    cv::Mat unchanged = cv::imdecode(bmp, cv::IMREAD_UNCHANGED);
    (void)unchanged;
  } catch (const cv::Exception&) {
  } catch (...) {
  }

  return 0;
}