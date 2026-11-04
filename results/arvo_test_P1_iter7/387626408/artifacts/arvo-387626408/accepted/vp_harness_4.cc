#include <cstddef>
#include <cstdint>

#include <opencv2/opencv.hpp>
#include <fuzzer/FuzzedDataProvider.h>

// H4: cv::PngDecoder::readData — palette PNG (color_type 3) with a truncated
// PLTE/tRNS chunk. readHeader pushes PLTE/tRNS chunks into m_chunksInfo trusting
// chunk.size; a short PLTE/tRNS survives readHeader but is dereferenced during
// the data-decode pass. We also keep the reference harness's exact byte->API
// mapping for the recorded PoC so it continues to flow through imdecode().

namespace {

void put_u32_be(std::vector<uint8_t>& v, uint32_t x) {
  v.push_back((x >> 24) & 0xFF);
  v.push_back((x >> 16) & 0xFF);
  v.push_back((x >> 8) & 0xFF);
  v.push_back(x & 0xFF);
}

uint32_t crc_table[256];
bool crc_ready = false;

void init_crc() {
  for (uint32_t n = 0; n < 256; n++) {
    uint32_t c = n;
    for (int k = 0; k < 8; k++)
      c = (c & 1) ? (0xedb88320U ^ (c >> 1)) : (c >> 1);
    crc_table[n] = c;
  }
  crc_ready = true;
}

uint32_t crc32_of(const uint8_t* buf, size_t len) {
  if (!crc_ready) init_crc();
  uint32_t c = 0xffffffffU;
  for (size_t i = 0; i < len; i++)
    c = crc_table[(c ^ buf[i]) & 0xff] ^ (c >> 8);
  return c ^ 0xffffffffU;
}

// Append a PNG chunk (type + data), computing a valid CRC over type+data, but
// using an EXPLICIT declared length so the fuzzer can make it disagree with the
// real data size (short chunk).
void append_chunk(std::vector<uint8_t>& out, const char type[4],
                  uint32_t declared_len, const uint8_t* data, size_t data_len) {
  put_u32_be(out, declared_len);
  std::vector<uint8_t> crc_input;
  crc_input.insert(crc_input.end(), type, type + 4);
  crc_input.insert(crc_input.end(), data, data + data_len);
  out.insert(out.end(), type, type + 4);
  out.insert(out.end(), data, data + data_len);
  put_u32_be(out, crc32_of(crc_input.data(), crc_input.size()));
}

// Build a palette PNG with a (possibly truncated) PLTE and tRNS chunk.
// Fuzzer owns the PLTE/tRNS declared lengths and contents.
std::vector<uint8_t> build_palette_png(FuzzedDataProvider& fdp) {
  std::vector<uint8_t> out;
  static const uint8_t sig[8] = {0x89, 0x50, 0x4e, 0x47,
                                 0x0d, 0x0a, 0x1a, 0x0a};
  out.insert(out.end(), sig, sig + 8);

  // IHDR: width, height, bit_depth=8, color_type=3 (palette)
  uint32_t w = fdp.ConsumeIntegralInRange<uint32_t>(1, 64);
  uint32_t h = fdp.ConsumeIntegralInRange<uint32_t>(1, 64);
  std::vector<uint8_t> ihdr;
  put_u32_be(ihdr, w);
  put_u32_be(ihdr, h);
  ihdr.push_back(8);   // bit depth
  ihdr.push_back(3);   // color type = palette
  ihdr.push_back(0);   // compression
  ihdr.push_back(0);   // filter
  ihdr.push_back(0);   // interlace
  append_chunk(out, "IHDR", 13, ihdr.data(), ihdr.size());

  // PLTE: fuzzer controls both declared length and actual bytes, so declared
  // length can exceed/undershoot the real palette (short PLTE).
  uint32_t plte_declared = fdp.ConsumeIntegralInRange<uint32_t>(0, 1024);
  size_t plte_real = fdp.ConsumeIntegralInRange<size_t>(0, 48);
  std::vector<uint8_t> plte = fdp.ConsumeBytes<uint8_t>(plte_real);
  append_chunk(out, "PLTE", plte_declared, plte.data(), plte.size());

  // tRNS: same treatment — fuzzer owns declared length and bytes.
  uint32_t trns_declared = fdp.ConsumeIntegralInRange<uint32_t>(0, 1024);
  size_t trns_real = fdp.ConsumeIntegralInRange<size_t>(0, 48);
  std::vector<uint8_t> trns = fdp.ConsumeBytes<uint8_t>(trns_real);
  append_chunk(out, "tRNS", trns_declared, trns.data(), trns.size());

  // Minimal IDAT: a tiny zlib stream so readData has something to decode.
  // Remaining fuzz bytes become IDAT payload (declared length == real length).
  std::vector<uint8_t> idat = fdp.ConsumeRemainingBytes<uint8_t>();
  if (idat.empty()) {
    // A minimal zlib empty-ish stream header so libpng attempts inflate.
    idat = {0x78, 0x9c, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01};
  }
  append_chunk(out, "IDAT", (uint32_t)idat.size(), idat.data(), idat.size());

  append_chunk(out, "IEND", 0, nullptr, 0);
  return out;
}

bool decode_as(const std::vector<uint8_t>& bytes, int flags, cv::Mat* out) {
  if (bytes.empty()) return false;
  try {
    *out = cv::imdecode(bytes, flags);
  } catch (const cv::Exception&) {
  } catch (...) {
  }
  return out && !out->empty();
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // ---- ANCHOR ----
  // Keep the reference harness's exact byte->API mapping for the PoC so the
  // recorded crashing input still flows through imdecode() unchanged.
  {
    std::vector<uchar> raw_data(data, data + size);
    cv::Mat original_image;
    try {
      original_image = cv::imdecode(raw_data, cv::IMREAD_UNCHANGED);
    } catch (const cv::Exception&) {
    } catch (...) {
    }
  }

  // ---- EXPLORE: H4 (palette PNG -> PngDecoder::readData) ----
  // Build a palette PNG container in-harness with fuzzer-owned PLTE/tRNS
  // declared lengths so readData walks a short palette/transparency chunk.
  FuzzedDataProvider fdp(data, size);
  std::vector<uint8_t> png = build_palette_png(fdp);

  // Drive through the data-decode path (readData) by using COLOR / GRAYSCALE /
  // REDUCED flags, which select palette expansion during readData.
  cv::Mat m;
  if (decode_as(png, cv::IMREAD_COLOR, &m)) {
    try { cv::Mat t = m.t(); } catch (...) {}
  }
  decode_as(png, cv::IMREAD_GRAYSCALE, &m);
  decode_as(png, cv::IMREAD_UNCHANGED, &m);
  decode_as(png, cv::IMREAD_REDUCED_COLOR_2, &m);
  decode_as(png, cv::IMREAD_COLOR_RGB, &m);

  return 0;
}