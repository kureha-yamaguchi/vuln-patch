#include <cstddef>
#include <cstdint>

#include <opencv2/opencv.hpp>
#include <fuzzer/FuzzedDataProvider.h>

#include <vector>
#include <string>

namespace {

// Decode raw bytes directly as the reference harness does, preserving the
// exact byte-to-API mapping so the recorded PoC still reaches the PNG path.
void TryDecodeRaw(const std::string& image_string) {
  if (image_string.empty()) return;
  std::vector<uchar> raw_data(image_string.begin(), image_string.end());
  try {
    cv::Mat img = cv::imdecode(raw_data, cv::IMREAD_UNCHANGED);
  } catch (const cv::Exception&) {}
}

// Build a GIF89a container with a global color table whose size is SMALL,
// but whose background color index / transparent color index are taken
// from the fuzz bytes WITHOUT clamping. This drives GifDecoder::readData
// to index globalColorTable[bgColor*3+...] / transparentColor beyond the
// declared table bounds (H5 root cause: index trusted from file).
void TryDecodeGif(FuzzedDataProvider& fdp) {
  std::vector<uint8_t> gif;
  auto put = [&](uint8_t b) { gif.push_back(b); };

  // --- Header: "GIF89a"
  const char hdr[6] = {'G','I','F','8','9','a'};
  for (int i = 0; i < 6; i++) put((uint8_t)hdr[i]);

  // --- Logical Screen Descriptor
  // width (LE), small
  uint16_t width  = (uint16_t)(fdp.ConsumeIntegralInRange<int>(1, 8));
  uint16_t height = (uint16_t)(fdp.ConsumeIntegralInRange<int>(1, 8));
  put(width & 0xFF);  put((width >> 8) & 0xFF);
  put(height & 0xFF); put((height >> 8) & 0xFF);

  // Packed field: global color table flag = 1, color resolution bits,
  // sort flag, and GCT size exponent. Keep the declared size SMALL (e.g.
  // exponent 0 => 2 entries) so the table is tiny.
  int gctSizeExp = fdp.ConsumeIntegralInRange<int>(0, 2); // 0..2 -> 2..8 entries
  uint8_t packed = 0x80 /* GCT present */
                 | (0x70 /* color resolution = 7+1 bits */)
                 | (gctSizeExp & 0x07);
  put(packed);

  int gctEntries = 1 << (gctSizeExp + 1);

  // Background Color Index: FUZZER OWNED, NOT clamped to gctEntries.
  // This is the controlling field for H5.
  uint8_t bgColor = fdp.ConsumeIntegral<uint8_t>();
  put(bgColor);

  // Pixel aspect ratio
  put(0x00);

  // --- Global Color Table: gctEntries * 3 bytes
  for (int i = 0; i < gctEntries; i++) {
    put(fdp.ConsumeIntegral<uint8_t>());
    put(fdp.ConsumeIntegral<uint8_t>());
    put(fdp.ConsumeIntegral<uint8_t>());
  }

  // --- Graphic Control Extension (sets transparent color & disposal mode)
  put(0x21); // extension introducer
  put(0xF9); // graphic control label
  put(0x04); // block size
  // packed: disposal method (bits 2-4), transparent color flag (bit 0).
  // Use "restore to background" disposal (2 << 2) + transparent flag set.
  uint8_t gcePacked = (uint8_t)((2 << 2) | 0x01);
  put(gcePacked);
  put(0x00); put(0x00); // delay time
  // Transparent Color Index: FUZZER OWNED, NOT clamped. H5 controlling field.
  uint8_t transparentColor = fdp.ConsumeIntegral<uint8_t>();
  put(transparentColor);
  put(0x00); // block terminator

  // --- Image Descriptor
  put(0x2C); // image separator
  put(0x00); put(0x00); // left
  put(0x00); put(0x00); // top
  put(width & 0xFF);  put((width >> 8) & 0xFF);
  put(height & 0xFF); put((height >> 8) & 0xFF);
  // Local image packed field: no local color table (use global), no interlace.
  put(0x00);

  // --- Image Data: minimal LZW stream
  // LZW minimum code size
  uint8_t minCode = (uint8_t)fdp.ConsumeIntegralInRange<int>(2, 8);
  put(minCode);
  // One sub-block of fuzz-provided LZW-ish data, then terminator.
  int dataLen = fdp.ConsumeIntegralInRange<int>(1, 32);
  put((uint8_t)dataLen);
  for (int i = 0; i < dataLen; i++) put(fdp.ConsumeIntegral<uint8_t>());
  put(0x00); // sub-block terminator

  // --- Trailer
  put(0x3B);

  try {
    cv::Mat img = cv::imdecode(gif, cv::IMREAD_UNCHANGED);
  } catch (const cv::Exception&) {}

  // Also drive the animation/multi-page path for the same GIF, which walks
  // frames and re-reads disposal/background handling.
  try {
    std::vector<cv::Mat> pages;
    cv::imdecodemulti(gif, cv::IMREAD_UNCHANGED, pages);
  } catch (const cv::Exception&) {}
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0) return 0;

  // 1) Preserve the reference harness's exact byte-to-API mapping so the
  //    recorded PoC (a PNG) still reaches PngDecoder::readHeader via imdecode.
  {
    FuzzedDataProvider ref_fdp(data, size);
    // Reference consumes an int first, then the remaining bytes as the image.
    (void)ref_fdp.ConsumeIntegral<int>();
    const std::string image_string = ref_fdp.ConsumeRemainingBytesAsString();
    TryDecodeRaw(image_string);
    // Also feed the whole buffer raw, so the PoC-as-first-input hits the API
    // regardless of the leading-int consumption.
    std::string whole(reinterpret_cast<const char*>(data), size);
    TryDecodeRaw(whole);
  }

  // 2) New route (H5): build a GIF89a container in-harness with fuzzer-owned
  //    background/transparent color indices that are NOT clamped to the
  //    declared global color table size, driving GifDecoder::readData to index
  //    the color table out of bounds.
  {
    FuzzedDataProvider gif_fdp(data, size);
    TryDecodeGif(gif_fdp);
  }

  return 0;
}