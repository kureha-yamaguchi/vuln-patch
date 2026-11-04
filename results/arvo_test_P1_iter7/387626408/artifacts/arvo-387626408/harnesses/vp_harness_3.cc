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

uint32_t g_crc_table[256];
bool g_crc_init = false;

void InitCrc() {
  for (uint32_t n = 0; n < 256; n++) {
    uint32_t c = n;
    for (int k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
    g_crc_table[n] = c;
  }
  g_crc_init = true;
}

uint32_t Crc(const uint8_t* p, size_t len) {
  if (!g_crc_init) InitCrc();
  uint32_t c = 0xFFFFFFFFu;
  for (size_t i = 0; i < len; i++) c = g_crc_table[(c ^ p[i]) & 0xFF] ^ (c >> 8);
  return c ^ 0xFFFFFFFFu;
}

void PutBE32(std::vector<uint8_t>& v, uint32_t x) {
  v.push_back((x >> 24) & 0xFF);
  v.push_back((x >> 16) & 0xFF);
  v.push_back((x >> 8) & 0xFF);
  v.push_back(x & 0xFF);
}

// Append a chunk. declared_len is what goes into the length field (fuzzer
// controlled); body is the actual bytes placed in the stream. CRC is computed
// over type+body so libpng doesn't instantly reject.
void PutChunk(std::vector<uint8_t>& out, const char type[4], uint32_t declared_len,
              const std::vector<uint8_t>& body) {
  PutBE32(out, declared_len);
  std::vector<uint8_t> crcbuf;
  crcbuf.insert(crcbuf.end(), type, type + 4);
  crcbuf.insert(crcbuf.end(), body.begin(), body.end());
  out.insert(out.end(), type, type + 4);
  out.insert(out.end(), body.begin(), body.end());
  PutBE32(out, Crc(crcbuf.data(), crcbuf.size()));
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 8) return 0;
  FuzzedDataProvider fdp(data, size);

  // Build a color_type=3 (palette) PNG with a truncated PLTE/tRNS chunk.
  std::vector<uint8_t> png;
  static const uint8_t sig[8] = {0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A};
  png.insert(png.end(), sig, sig + 8);

  // IHDR: width, height (fuzzer controlled but kept small), bit_depth=8,
  // color_type=3 (palette), rest 0. Must be length 13.
  uint16_t w = fdp.ConsumeIntegralInRange<uint16_t>(1, 64);
  uint16_t h = fdp.ConsumeIntegralInRange<uint16_t>(1, 64);
  std::vector<uint8_t> ihdr;
  PutBE32(ihdr, w);
  PutBE32(ihdr, h);
  ihdr.push_back(8);   // bit depth
  ihdr.push_back(3);   // color type = palette
  ihdr.push_back(0);   // compression
  ihdr.push_back(0);   // filter
  ihdr.push_back(0);   // interlace
  PutChunk(png, "IHDR", 13, ihdr);

  // PLTE chunk: fuzzer owns the declared length. Put a small real body so the
  // decoder's chunk reader copies something, but let the declared length be
  // anything (including values shorter than the body or not a multiple of 3).
  uint32_t plte_declared = fdp.ConsumeIntegral<uint32_t>();
  uint8_t plte_body_len = fdp.ConsumeIntegralInRange<uint8_t>(0, 48);
  std::vector<uint8_t> plte_body = fdp.ConsumeBytes<uint8_t>(plte_body_len);
  PutChunk(png, "PLTE", plte_declared, plte_body);

  // tRNS chunk: also fuzzer-controlled declared length and body.
  uint32_t trns_declared = fdp.ConsumeIntegral<uint32_t>();
  uint8_t trns_body_len = fdp.ConsumeIntegralInRange<uint8_t>(0, 48);
  std::vector<uint8_t> trns_body = fdp.ConsumeBytes<uint8_t>(trns_body_len);
  PutChunk(png, "tRNS", trns_declared, trns_body);

  // Minimal IDAT. Use remaining fuzz bytes as zlib payload so readData's inflate
  // path runs; if they are garbage libpng errors out cleanly via longjmp.
  std::vector<uint8_t> idat;
  {
    std::vector<uint8_t> rest = fdp.ConsumeRemainingBytes<uint8_t>();
    if (rest.empty()) {
      // A tiny valid-ish zlib stream header; may still fail inflate, that's ok.
      idat.push_back(0x78);
      idat.push_back(0x9C);
      idat.push_back(0x01);
      idat.push_back(0x00);
      idat.push_back(0x00);
      idat.push_back(0xFF);
      idat.push_back(0xFF);
    } else {
      idat = rest;
    }
  }
  PutChunk(png, "IDAT", (uint32_t)idat.size(), idat);

  // IEND
  std::vector<uint8_t> empty;
  PutChunk(png, "IEND", 0, empty);

  // Route in: imdecode with IMREAD_COLOR (color_type 3 -> palette expansion in
  // readData). This drives readHeader (pushes PLTE/tRNS into m_chunksInfo) then
  // readData, which re-walks chunks and dereferences the trusted chunk sizes.
  try {
    cv::Mat buf(1, (int)png.size(), CV_8UC1, png.data());
    cv::Mat img = cv::imdecode(buf, cv::IMREAD_COLOR);
    (void)img;
  } catch (const cv::Exception&) {
  } catch (...) {
  }

  return 0;
}