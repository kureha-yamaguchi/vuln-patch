#include <cstddef>
#include <cstdint>

#include <opencv2/opencv.hpp>
#include <fuzzer/FuzzedDataProvider.h>

#include <vector>

// H4: cv::PngDecoder::readData — palette PNG (color_type 3) with truncated
// PLTE / tRNS chunk.
//
// Root cause: readHeader pushes PLTE/tRNS chunks into m_chunksInfo trusting
// chunk.size, and readData re-walks those chunks on the data pass, applying the
// palette/transparency bytes with the same unchecked offsets. A PLTE whose
// declared length is shorter than 3*entries (or a tRNS shorter than expected)
// survives readHeader but is dereferenced during the second (readData) pass.
//
// This harness emits a valid color_type==3 PNG so that imdecode(IMREAD_COLOR)
// proceeds past readHeader and runs readData (the data pass that no earlier
// harness reached), with the PLTE / tRNS chunk lengths carved directly from the
// fuzz bytes — given to the fuzzer unclamped.

namespace {

static uint32_t crc_table[256];
static bool crc_table_ready = false;

static void make_crc_table() {
  for (uint32_t n = 0; n < 256; n++) {
    uint32_t c = n;
    for (int k = 0; k < 8; k++)
      c = (c & 1) ? (0xedb88320u ^ (c >> 1)) : (c >> 1);
    crc_table[n] = c;
  }
  crc_table_ready = true;
}

static uint32_t crc32_bytes(const uint8_t* buf, size_t len) {
  if (!crc_table_ready) make_crc_table();
  uint32_t c = 0xffffffffu;
  for (size_t i = 0; i < len; i++)
    c = crc_table[(c ^ buf[i]) & 0xff] ^ (c >> 8);
  return c ^ 0xffffffffu;
}

static void put_be32(std::vector<uint8_t>& v, uint32_t x) {
  v.push_back((x >> 24) & 0xff);
  v.push_back((x >> 16) & 0xff);
  v.push_back((x >> 8) & 0xff);
  v.push_back(x & 0xff);
}

// Append a chunk with an explicit declared length that MAY differ from the
// number of payload bytes actually written -- that mismatch is the point.
static void put_chunk(std::vector<uint8_t>& v, const char type[4],
                      uint32_t declared_len, const uint8_t* payload,
                      size_t payload_len) {
  put_be32(v, declared_len);
  size_t crc_start = v.size();
  v.push_back((uint8_t)type[0]);
  v.push_back((uint8_t)type[1]);
  v.push_back((uint8_t)type[2]);
  v.push_back((uint8_t)type[3]);
  for (size_t i = 0; i < payload_len; i++) v.push_back(payload[i]);
  uint32_t crc = crc32_bytes(v.data() + crc_start, v.size() - crc_start);
  put_be32(v, crc);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  FuzzedDataProvider fdp(data, size);

  // Carve the controlling fields.
  // Image dimensions (small, kept positive so a Mat is created and readData
  // runs), bit depth from a small set valid for palette PNGs.
  uint16_t width = (uint16_t)(fdp.ConsumeIntegralInRange<int>(1, 64));
  uint16_t height = (uint16_t)(fdp.ConsumeIntegralInRange<int>(1, 64));
  const int bit_depths[] = {1, 2, 4, 8};
  int bit_depth = bit_depths[fdp.ConsumeIntegralInRange<int>(0, 3)];

  // Declared PLTE / tRNS lengths — unclamped relative to the actual payload we
  // write. These are the fields that make readData over-read the palette.
  uint32_t plte_decl = fdp.ConsumeIntegral<uint32_t>();
  uint32_t trns_decl = fdp.ConsumeIntegral<uint32_t>();

  // Up to a few palette bytes actually present (may be shorter than declared).
  uint8_t num_plte_bytes = fdp.ConsumeIntegralInRange<uint8_t>(0, 32);
  std::vector<uint8_t> plte_payload =
      fdp.ConsumeBytes<uint8_t>(num_plte_bytes);

  uint8_t num_trns_bytes = fdp.ConsumeIntegralInRange<uint8_t>(0, 16);
  std::vector<uint8_t> trns_payload =
      fdp.ConsumeBytes<uint8_t>(num_trns_bytes);

  // Remaining bytes feed the IDAT payload (treated as raw zlib stream).
  std::vector<uint8_t> idat_payload = fdp.ConsumeRemainingBytes<uint8_t>();
  // Give a minimal stored-block zlib stream if nothing left, so the decoder
  // actually reaches the data loop.
  if (idat_payload.empty()) {
    // zlib header + empty stored block + adler
    static const uint8_t minimal[] = {0x78, 0x01, 0x01, 0x00, 0x00,
                                      0xff, 0xff, 0x00, 0x00, 0x00, 0x01};
    idat_payload.assign(minimal, minimal + sizeof(minimal));
  }

  // --- Build the PNG container ---
  std::vector<uint8_t> png;
  png.reserve(128 + plte_payload.size() + trns_payload.size() +
              idat_payload.size());

  // Signature
  static const uint8_t sig[8] = {137, 80, 78, 71, 13, 10, 26, 10};
  png.insert(png.end(), sig, sig + 8);

  // IHDR (length must be 13 so m_chunkIHDR.size == 25)
  {
    uint8_t ihdr[13];
    ihdr[0] = (width >> 24) & 0xff;
    ihdr[1] = (width >> 16) & 0xff;
    ihdr[2] = (width >> 8) & 0xff;
    ihdr[3] = width & 0xff;
    ihdr[4] = (height >> 24) & 0xff;
    ihdr[5] = (height >> 16) & 0xff;
    ihdr[6] = (height >> 8) & 0xff;
    ihdr[7] = height & 0xff;
    ihdr[8] = (uint8_t)bit_depth;
    ihdr[9] = 3;  // color_type = 3 (palette)
    ihdr[10] = 0; // compression
    ihdr[11] = 0; // filter
    ihdr[12] = 0; // interlace
    put_chunk(png, "IHDR", 13, ihdr, sizeof(ihdr));
  }

  // PLTE with possibly-truncated declared length (fuzzer-controlled).
  put_chunk(png, "PLTE", plte_decl, plte_payload.data(), plte_payload.size());

  // tRNS with possibly-truncated declared length (fuzzer-controlled).
  put_chunk(png, "tRNS", trns_decl, trns_payload.data(), trns_payload.size());

  // IDAT (raw zlib stream from fuzzer bytes)
  put_chunk(png, "IDAT", (uint32_t)idat_payload.size(), idat_payload.data(),
            idat_payload.size());

  // IEND
  put_chunk(png, "IEND", 0, nullptr, 0);

  // --- Drive the real public API into readHeader + readData ---
  // IMREAD_COLOR selects the color/palette data path (color_type 3 palette
  // expansion), exercising readData's reuse of the chunk info.
  try {
    cv::Mat m(1, (int)png.size(), CV_8UC1, png.data());
    cv::Mat img = cv::imdecode(m, cv::IMREAD_COLOR);
    (void)img;
  } catch (const cv::Exception&) {
  } catch (...) {
  }

  // Also exercise the RGB variant to open a slightly different data path.
  try {
    cv::Mat m2(1, (int)png.size(), CV_8UC1, png.data());
    cv::Mat img2 = cv::imdecode(m2, cv::IMREAD_COLOR_RGB);
    (void)img2;
  } catch (const cv::Exception&) {
  } catch (...) {
  }

  return 0;
}