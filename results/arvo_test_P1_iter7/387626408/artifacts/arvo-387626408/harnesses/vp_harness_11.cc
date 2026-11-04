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

// ---------------------------------------------------------------------------
// Minimal ISOBMFF / AVIF writer used to put the fuzzer straight into the
// AVIF dialect (ftyp + meta{hdlr,pitm,iloc,iinf,iprp{ipco{ispe,av1C,pixi},ipma}}
// + mdat). The dimension fields of `ispe`, the av1C configuration bytes and
// the pixi channel/depth description are all owned by the fuzzer.
// ---------------------------------------------------------------------------
struct BoxWriter {
  std::vector<uint8_t> b;
  void u8(uint8_t v) { b.push_back(v); }
  void u16(uint16_t v) { u8(uint8_t(v >> 8)); u8(uint8_t(v)); }
  void u32(uint32_t v) {
    u8(uint8_t(v >> 24)); u8(uint8_t(v >> 16));
    u8(uint8_t(v >> 8));  u8(uint8_t(v));
  }
  void fourcc(const char* s) { for (int i = 0; i < 4; ++i) u8(uint8_t(s[i])); }
  size_t begin(const char* type) {
    size_t pos = b.size();
    u32(0);
    fourcc(type);
    return pos;
  }
  size_t beginFull(const char* type, uint8_t version, uint32_t flags) {
    size_t pos = begin(type);
    u8(version);
    u8(uint8_t(flags >> 16)); u8(uint8_t(flags >> 8)); u8(uint8_t(flags));
    return pos;
  }
  void end(size_t pos) { patch32(pos, uint32_t(b.size() - pos)); }
  void patch32(size_t pos, uint32_t v) {
    b[pos] = uint8_t(v >> 24); b[pos + 1] = uint8_t(v >> 16);
    b[pos + 2] = uint8_t(v >> 8); b[pos + 3] = uint8_t(v);
  }
};

uint32_t rd32(const uint8_t* p) {
  return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
         (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

std::vector<uint8_t> BuildAvif(uint32_t width, uint32_t height, uint8_t av1c1,
                               uint8_t av1c2, uint8_t pixi_nch,
                               uint8_t pixi_depth, bool with_pixi,
                               const uint8_t* payload, size_t payload_len) {
  BoxWriter w;
  // ftyp
  size_t ftyp = w.begin("ftyp");
  w.fourcc("avif");
  w.u32(0);
  w.fourcc("avif");
  w.fourcc("mif1");
  w.fourcc("miaf");
  w.end(ftyp);

  // meta
  size_t meta = w.beginFull("meta", 0, 0);
  {
    size_t hdlr = w.beginFull("hdlr", 0, 0);
    w.u32(0);
    w.fourcc("pict");
    w.u32(0); w.u32(0); w.u32(0);
    w.u8(0);
    w.end(hdlr);

    size_t pitm = w.beginFull("pitm", 0, 0);
    w.u16(1);
    w.end(pitm);

    size_t iloc = w.beginFull("iloc", 0, 0);
    w.u8(0x44);  // offset_size=4, length_size=4
    w.u8(0x00);  // base_offset_size=0
    w.u16(1);    // item_count
    w.u16(1);    // item_ID
    w.u16(0);    // data_reference_index
    w.u16(1);    // extent_count
    size_t extent_offset_pos = w.b.size();
    w.u32(0);    // extent_offset (patched later)
    w.u32(uint32_t(payload_len));
    w.end(iloc);

    size_t iinf = w.beginFull("iinf", 0, 0);
    w.u16(1);
    size_t infe = w.beginFull("infe", 2, 0);
    w.u16(1);
    w.u16(0);
    w.fourcc("av01");
    w.u8(0);
    w.end(infe);
    w.end(iinf);

    size_t iprp = w.begin("iprp");
    size_t ipco = w.begin("ipco");
    size_t ispe = w.beginFull("ispe", 0, 0);
    w.u32(width);
    w.u32(height);
    w.end(ispe);
    size_t av1C = w.begin("av1C");
    w.u8(0x81);
    w.u8(av1c1);
    w.u8(av1c2);
    w.u8(0);
    w.end(av1C);
    if (with_pixi) {
      size_t pixi = w.beginFull("pixi", 0, 0);
      w.u8(pixi_nch);
      for (uint8_t i = 0; i < pixi_nch; ++i) w.u8(pixi_depth);
      w.end(pixi);
    }
    w.end(ipco);
    size_t ipma = w.beginFull("ipma", 0, 0);
    w.u32(1);
    w.u16(1);
    w.u8(with_pixi ? 3 : 2);
    w.u8(0x01);         // ispe
    w.u8(0x80 | 0x02);  // av1C (essential)
    if (with_pixi) w.u8(0x03);
    w.end(ipma);
    w.end(iprp);

    w.end(meta);

    // mdat
    size_t mdat = w.begin("mdat");
    uint32_t payload_off = uint32_t(w.b.size());
    w.b.insert(w.b.end(), payload, payload + payload_len);
    w.end(mdat);
    w.patch32(extent_offset_pos, payload_off);
  }
  return w.b;
}

void DriveAvifRoute(const std::string& s) {
  // Only meaningful if the AVIF codec is compiled into this build.
  static const bool have_avif = [] {
    try {
      return cv::haveImageWriter(".avif");
    } catch (...) {
      return false;
    }
  }();
  if (!have_avif) return;
  if (s.size() < 16) return;

  const uint8_t* p = reinterpret_cast<const uint8_t*>(s.data());
  const uint32_t width = rd32(p);
  const uint32_t height = rd32(p + 4);
  const uint8_t av1c1 = p[8];
  const uint8_t av1c2 = p[9];
  const uint8_t pixi_nch = uint8_t(p[10] & 0x07);
  const uint8_t pixi_depth = p[11];
  const bool with_pixi = (p[12] & 1) == 0;
  const uint8_t flag_sel = p[13];
  const uint8_t* payload = p + 16;
  const size_t payload_len = s.size() - 16;

  // Avoid allocating more than the fuzzer RSS budget for the output Mat;
  // libavif itself rejects anything beyond its own dimension limits anyway.
  if (uint64_t(width) * uint64_t(height) > (uint64_t(1) << 26)) return;

  std::vector<uint8_t> avif = BuildAvif(width, height, av1c1, av1c2, pixi_nch,
                                        pixi_depth, with_pixi, payload,
                                        payload_len);

  static const int kFlags[] = {
      cv::IMREAD_UNCHANGED,
      cv::IMREAD_GRAYSCALE,
      cv::IMREAD_COLOR,
      cv::IMREAD_ANYDEPTH,
      cv::IMREAD_ANYDEPTH | cv::IMREAD_ANYCOLOR,
      cv::IMREAD_REDUCED_COLOR_2,
      cv::IMREAD_REDUCED_GRAYSCALE_4,
      cv::IMREAD_COLOR | cv::IMREAD_ANYDEPTH,
  };
  const int flags = kFlags[flag_sel % (sizeof(kFlags) / sizeof(kFlags[0]))];

  cv::Mat img;
  try {
    img = cv::imdecode(avif, flags);
  } catch (...) {
  }
  if (!img.empty()) {
    try {
      std::vector<cv::Mat> ch;
      cv::split(img, ch);
    } catch (...) {
    }
  }

  // Multi-page path through the same AVIF decoder (readData called per page).
  try {
    std::vector<cv::Mat> pages;
    cv::imdecodemulti(avif, flags, pages);
  } catch (...) {
  }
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
  } catch (const cv::Exception&) {
  } catch (...) {
  }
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
  } catch (...) {
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  std::vector<uint8_t> image_data = {data, data + size};
  cv::Mat backup_image =
      cv::Mat(1, (int)image_data.size(), CV_8UC1, image_data.data());

  FuzzedDataProvider fuzzed_data_provider(data, size);
  const int max_pixels = fuzzed_data_provider.ConsumeIntegral<int>();
  const std::string image_string =
      fuzzed_data_provider.ConsumeRemainingBytesAsString();

  // New route first: same bytes, re-wrapped as an AVIF container whose ispe
  // dimensions / av1C / pixi fields come from the fuzz input.
  DriveAvifRoute(image_string);

  // Anchor: identical byte mapping to the reference harness.
  cv::Mat original_image;
  cv::Mat cloned_image = GetCVImage(image_string, max_pixels, &original_image)
                             ? original_image.clone()
                             : backup_image.clone();

  TestInternalMethods(cloned_image);
  TestSplitAndMerge(cloned_image);
  return 0;
}