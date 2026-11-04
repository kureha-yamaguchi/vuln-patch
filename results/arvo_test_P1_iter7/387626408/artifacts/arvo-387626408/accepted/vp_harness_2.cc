#include <cstddef>
#include <cstdint>
#include <opencv2/opencv.hpp>
#include <fuzzer/FuzzedDataProvider.h>

#include <cstring>
#include <string>
#include <vector>

namespace {

uint32_t Crc32(const uint8_t* p, size_t n, uint32_t crc = 0xFFFFFFFFu) {
  static uint32_t table[256];
  static bool init = false;
  if (!init) {
    for (uint32_t i = 0; i < 256; ++i) {
      uint32_t c = i;
      for (int k = 0; k < 8; ++k) c = (c & 1) ? 0xEDB88320u ^ (c >> 1) : c >> 1;
      table[i] = c;
    }
    init = true;
  }
  for (size_t i = 0; i < n; ++i) crc = table[(crc ^ p[i]) & 0xFF] ^ (crc >> 8);
  return crc;
}

void PutBE32(std::vector<uchar>& v, uint32_t x) {
  v.push_back((uchar)(x >> 24));
  v.push_back((uchar)(x >> 16));
  v.push_back((uchar)(x >> 8));
  v.push_back((uchar)x);
}

// Emit a chunk whose length field is `declared_len`, but whose actual body is
// `body` (may be shorter or longer than declared).
void PutChunk(std::vector<uchar>& v, uint32_t declared_len, const char* type,
              const uint8_t* body, size_t body_len) {
  PutBE32(v, declared_len);
  size_t type_off = v.size();
  v.insert(v.end(), type, type + 4);
  if (body_len) v.insert(v.end(), body, body + body_len);
  uint32_t crc = Crc32(&v[type_off], 4 + body_len) ^ 0xFFFFFFFFu;
  PutBE32(v, crc);
}

const int kFlags[] = {
    cv::IMREAD_UNCHANGED,
    cv::IMREAD_COLOR,
    cv::IMREAD_GRAYSCALE,
    cv::IMREAD_REDUCED_COLOR_2,
    cv::IMREAD_REDUCED_GRAYSCALE_4,
    cv::IMREAD_ANYDEPTH | cv::IMREAD_ANYCOLOR,
};

const char* const kTypes[] = {"bKGD", "fcTL", "acTL", "PLTE", "tRNS",
                              "IDAT", "IEND", "tEXt", "iTXt", "fdAT",
                              "CgBI", "zTXt"};

void Decode(const std::vector<uchar>& buf, int flags) {
  if (buf.empty()) return;
  try {
    cv::Mat m = cv::imdecode(buf, flags);
    if (!m.empty()) {
      cv::Mat c = m.clone();
      (void)c;
    }
  } catch (const cv::Exception&) {
  } catch (...) {
  }
}

void DecodeMulti(const std::vector<uchar>& buf, int flags) {
  if (buf.empty()) return;
  try {
    std::vector<cv::Mat> mats;
    cv::imdecodemulti(buf, flags, mats);
  } catch (const cv::Exception&) {
  } catch (...) {
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // ---- 1) Anchor: identical byte mapping to the reference harness. ----
  FuzzedDataProvider fdp(data, size);
  const int max_pixels = fdp.ConsumeIntegral<int>();
  const std::string image_string = fdp.ConsumeRemainingBytesAsString();
  if (!image_string.empty()) {
    std::vector<uchar> raw(image_string.begin(), image_string.end());
    Decode(raw, cv::IMREAD_UNCHANGED);
    // Explore the same buffer through the multi-page entry point.
    const int f = kFlags[(static_cast<unsigned>(max_pixels) >> 8) %
                         (sizeof(kFlags) / sizeof(kFlags[0]))];
    if (max_pixels & 1) DecodeMulti(raw, f);
  }

  // ---- 2) H3: synthetic PNG with fuzz-owned chunk length fields. ----
  if (size < 8) return 0;
  size_t pos = 0;
  auto take = [&](size_t n) -> const uint8_t* {
    if (pos + n > size) return nullptr;
    const uint8_t* p = data + pos;
    pos += n;
    return p;
  };

  const uint8_t* ctl = take(3);
  if (!ctl) return 0;
  const int flags = kFlags[ctl[0] % (sizeof(kFlags) / sizeof(kFlags[0]))];
  const bool append_idat = (ctl[1] & 1) != 0;
  const bool use_multi = (ctl[1] & 2) != 0;
  const uint8_t color_type_sel = ctl[2];

  std::vector<uchar> png;
  static const uchar sig[8] = {0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a};
  png.insert(png.end(), sig, sig + 8);

  // Valid IHDR (length 13) so readHeader enters the chunk loop.
  uint8_t ihdr[13] = {0, 0, 0, 1, 0, 0, 0, 1, 8, 0, 0, 0, 0};
  {
    static const uint8_t cts[] = {0, 2, 3, 4, 6};
    ihdr[9] = cts[color_type_sel % 5];
    if (color_type_sel & 0x80) ihdr[12] = 1;  // interlaced
  }
  PutChunk(png, 13, "IHDR", ihdr, 13);

  // Up to 8 chunk records: [len u32 BE][type sel][body len][body...]
  for (int i = 0; i < 8; ++i) {
    const uint8_t* hdr = take(6);
    if (!hdr) break;
    uint32_t declared = ((uint32_t)hdr[0] << 24) | ((uint32_t)hdr[1] << 16) |
                        ((uint32_t)hdr[2] << 8) | (uint32_t)hdr[3];
    uint8_t tsel = hdr[4];
    size_t blen = hdr[5];
    if (pos + blen > size) blen = size - pos;
    const uint8_t* body = data + pos;
    pos += blen;

    char type[4];
    if (tsel >= 0xF0 && pos + 4 <= size) {
      std::memcpy(type, data + pos, 4);
      pos += 4;
    } else {
      std::memcpy(type, kTypes[tsel % (sizeof(kTypes) / sizeof(kTypes[0]))], 4);
    }
    PutChunk(png, declared, type, body, blen);
  }

  if (append_idat) {
    // Minimal zlib stream for a 1x1 8-bit grayscale scanline.
    static const uint8_t idat[] = {0x78, 0x9c, 0x63, 0x60, 0x00,
                                   0x00, 0x00, 0x02, 0x00, 0x01};
    PutChunk(png, sizeof(idat), "IDAT", idat, sizeof(idat));
    PutChunk(png, 0, "IEND", nullptr, 0);
  }

  // Remaining fuzz bytes become a raw, unframed tail (truncation / trailing data).
  if (pos < size) png.insert(png.end(), data + pos, data + size);

  Decode(png, flags);
  if (use_multi) DecodeMulti(png, flags);
  return 0;
}