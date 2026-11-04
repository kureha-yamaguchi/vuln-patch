#include <cstddef>
#include <cstdint>
#include <opencv2/opencv.hpp>
#include <fuzzer/FuzzedDataProvider.h>

#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

namespace {

// Byte source over the raw input; does not consume it (the anchor mapping
// below still sees the original bytes untouched).
struct ByteTap {
  const uint8_t* d;
  size_t n;
  size_t pos;
  uint8_t next() {
    uint8_t v = d[pos % n];
    pos++;
    return v;
  }
};

struct BitWriter {
  std::vector<uint8_t> out;
  uint32_t acc = 0;
  int nbits = 0;
  void put(uint32_t code, int width) {
    acc |= (code << nbits);
    nbits += width;
    while (nbits >= 8) {
      out.push_back(static_cast<uint8_t>(acc & 0xFF));
      acc >>= 8;
      nbits -= 8;
    }
  }
  void flush() {
    if (nbits > 0) out.push_back(static_cast<uint8_t>(acc & 0xFF));
    acc = 0;
    nbits = 0;
  }
};

void put16(std::vector<uint8_t>& g, unsigned v) {
  g.push_back(static_cast<uint8_t>(v & 0xFF));
  g.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
}

// Emit an LZW image-data block: clear, pixel, clear, pixel, ..., EOI.
// Each pixel is a literal right after a clear code, so the code width never
// grows; the pixel index itself is fuzz-owned (full range of the code size).
void emitImageData(std::vector<uint8_t>& g, ByteTap& t, int minCode,
                   unsigned npix, bool rawPayload) {
  g.push_back(static_cast<uint8_t>(minCode));
  std::vector<uint8_t> payload;
  if (rawPayload) {
    unsigned len = t.next();
    for (unsigned i = 0; i < len; i++) payload.push_back(t.next());
  } else {
    BitWriter bw;
    const int width = minCode + 1;
    const uint32_t clear = 1u << minCode;
    const uint32_t eoi = clear + 1;
    const uint32_t mask = clear - 1;
    for (unsigned i = 0; i < npix; i++) {
      bw.put(clear, width);
      bw.put(t.next() & mask, width);
    }
    bw.put(eoi, width);
    bw.flush();
    payload.swap(bw.out);
  }
  size_t off = 0;
  while (off < payload.size()) {
    size_t chunk = payload.size() - off;
    if (chunk > 255) chunk = 255;
    g.push_back(static_cast<uint8_t>(chunk));
    g.insert(g.end(), payload.begin() + off, payload.begin() + off + chunk);
    off += chunk;
  }
  g.push_back(0x00);
}

void emitGCE(std::vector<uint8_t>& g, int disposal, bool transFlag,
             uint8_t transIndex) {
  g.push_back(0x21);
  g.push_back(0xF9);
  g.push_back(0x04);
  g.push_back(static_cast<uint8_t>(((disposal & 7) << 2) | (transFlag ? 1 : 0)));
  put16(g, 1);  // delay
  g.push_back(transIndex);
  g.push_back(0x00);
}

std::vector<uint8_t> BuildGif(const uint8_t* data, size_t size) {
  ByteTap t{data, size, 0};
  std::vector<uint8_t> g;
  const char* magic = "GIF89a";
  g.insert(g.end(), magic, magic + 6);

  const uint8_t ctl = t.next();
  const int gctBits = ctl & 7;  // table holds 2^(gctBits+1) entries
  const unsigned W = (t.next() % 32) + 1;
  const unsigned H = (t.next() % 32) + 1;
  const uint8_t bgColor = t.next();     // fuzz-owned, full range
  put16(g, W);
  put16(g, H);
  g.push_back(static_cast<uint8_t>(0x80 | (((ctl >> 3) & 7) << 4) | gctBits));
  g.push_back(bgColor);
  g.push_back(0x00);
  const unsigned gctEntries = 1u << (gctBits + 1);
  for (unsigned i = 0; i < gctEntries * 3; i++) g.push_back(t.next());

  int minCode = gctBits + 1;
  if (minCode < 2) minCode = 2;

  const unsigned nframes = 2 + (t.next() & 1);
  for (unsigned f = 0; f < nframes; f++) {
    const uint8_t sel = t.next();
    int disposal = (sel & 0x80) ? 2 : ((sel >> 2) & 7);  // bias to Background
    const bool transFlag = (sel & 0x03) != 0;
    const uint8_t transIndex = t.next();  // fuzz-owned, full range
    emitGCE(g, disposal, transFlag, transIndex);

    unsigned left = 0, top = 0, w = W, h = H;
    if (f > 0) {
      left = t.next() % W;
      top = t.next() % H;
      w = (t.next() % (W - left)) + 1;
      h = (t.next() % (H - top)) + 1;
    }
    g.push_back(0x2C);
    put16(g, left);
    put16(g, top);
    put16(g, w);
    put16(g, h);
    const uint8_t lsel = t.next();
    int fMinCode = minCode;
    if (lsel & 0x80) {
      const int lctBits = lsel & 7;
      g.push_back(static_cast<uint8_t>(0x80 | lctBits));
      for (unsigned i = 0; i < (3u << (lctBits + 1)); i++) g.push_back(t.next());
      fMinCode = lctBits + 1 < 2 ? 2 : lctBits + 1;
    } else {
      g.push_back(0x00);
    }
    emitImageData(g, t, fMinCode, w * h, (lsel & 0x40) != 0);
  }
  g.push_back(0x3B);
  return g;
}

void RoundTripOracle(const cv::Mat& img) {
  if (img.empty() || img.depth() != CV_8U) return;
  const int ch = img.channels();
  if (ch != 1 && ch != 3 && ch != 4) return;
  std::vector<uchar> enc;
  if (!cv::imencode(".png", img, enc) || enc.empty()) return;
  cv::Mat back = cv::imdecode(enc, cv::IMREAD_UNCHANGED);
  if (back.empty()) return;
  if (back.size() != img.size() || back.type() != img.type()) return;
  if (cv::norm(img, back, cv::NORM_INF) != 0) {
    fprintf(stderr, "[oracle:gif-png-roundtrip] PNG round trip of decoded GIF frame differs\n");
    std::abort();
  }
}

void DriveGif(const uint8_t* data, size_t size) {
  std::vector<uchar> gif = BuildGif(data, size);
  try {
    std::vector<cv::Mat> pages;
    cv::imdecodemulti(gif, cv::IMREAD_UNCHANGED, pages);
    for (size_t i = 0; i < pages.size() && i < 4; i++) RoundTripOracle(pages[i]);
  } catch (const cv::Exception&) {
  }
  try {
    cv::Mat first = cv::imdecode(gif, cv::IMREAD_COLOR);
    RoundTripOracle(first);
  } catch (const cv::Exception&) {
  }
}

bool GetCVImage(const std::string& image_string, cv::Mat* original_image) {
  if (image_string.empty()) return false;
  std::vector<uchar> raw_data(image_string.begin(), image_string.end());
  try {
    *original_image = cv::imdecode(raw_data, cv::IMREAD_UNCHANGED);
  } catch (const cv::Exception&) {
  }
  return !original_image->empty();
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0) return 0;

  // New route first: synthesized GIF89a with fuzz-owned bgColor /
  // transparent index / table sizes, decoded multi-page and single-page,
  // plus a PNG encode/decode round-trip oracle.
  DriveGif(data, size);

  // Anchor: same bytes-to-API mapping as the reference harness.
  FuzzedDataProvider fdp(data, size);
  (void)fdp.ConsumeIntegral<int>();
  const std::string image_string = fdp.ConsumeRemainingBytesAsString();
  cv::Mat original_image;
  if (GetCVImage(image_string, &original_image)) {
    try {
      cv::Mat cloned = original_image.clone();
      std::vector<cv::Mat> parts(cloned.channels());
      cv::split(cloned, parts);
    } catch (const cv::Exception&) {
    }
  }
  return 0;
}