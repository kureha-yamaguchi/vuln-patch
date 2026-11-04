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

const char* kTuplTypes[] = {
    "BLACKANDWHITE", "GRAYSCALE", "GRAYSCALE_ALPHA", "RGB", "RGB_ALPHA",
    "BLACKANDWHITE_ALPHA", "", "FOO"};

const int kFlags[] = {
    cv::IMREAD_UNCHANGED,
    cv::IMREAD_GRAYSCALE,
    cv::IMREAD_COLOR,
    cv::IMREAD_ANYDEPTH,
    cv::IMREAD_ANYDEPTH | cv::IMREAD_ANYCOLOR,
    cv::IMREAD_ANYCOLOR,
    cv::IMREAD_REDUCED_GRAYSCALE_2,
    cv::IMREAD_REDUCED_COLOR_2,
    cv::IMREAD_REDUCED_GRAYSCALE_4,
    cv::IMREAD_REDUCED_COLOR_8,
    cv::IMREAD_COLOR | cv::IMREAD_IGNORE_ORIENTATION,
};

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 20) return 0;
  FuzzedDataProvider fdp(data, size);

  // Header numeric fields: full uint32 range, fuzzer-owned.
  uint32_t width = fdp.ConsumeIntegral<uint32_t>();
  uint32_t height = fdp.ConsumeIntegral<uint32_t>();
  uint32_t depth = fdp.ConsumeIntegral<uint32_t>();
  uint32_t maxval = fdp.ConsumeIntegral<uint32_t>();
  uint8_t tupl = fdp.ConsumeIntegral<uint8_t>();
  uint8_t layout = fdp.ConsumeIntegral<uint8_t>();
  uint8_t flagSel = fdp.ConsumeIntegral<uint8_t>();

  // Avoid pure resource exhaustion (Mat allocations of many GB) — skip, don't clamp.
  {
    uint64_t d = depth ? depth : 1;
    if (d > 64) d = 64;  // estimate only
    uint64_t bytes = (uint64_t)width * (uint64_t)height * d * 2ull;
    if (bytes > (64ull << 20)) return 0;
  }

  std::string hdr = "P7\n";
  char line[64];
  // Optionally drop/reorder fields to exercise header parsing.
  if (!(layout & 1)) { snprintf(line, sizeof(line), "WIDTH %u\n", width); hdr += line; }
  if (!(layout & 2)) { snprintf(line, sizeof(line), "HEIGHT %u\n", height); hdr += line; }
  if (layout & 16) hdr += "# comment\n";
  if (!(layout & 4)) { snprintf(line, sizeof(line), "DEPTH %u\n", depth); hdr += line; }
  if (!(layout & 8)) { snprintf(line, sizeof(line), "MAXVAL %u\n", maxval); hdr += line; }
  const char* tt = kTuplTypes[tupl % (sizeof(kTuplTypes) / sizeof(kTuplTypes[0]))];
  if (!(layout & 32)) { hdr += "TUPLTYPE "; hdr += tt; hdr += "\n"; }
  if (layout & 64) { snprintf(line, sizeof(line), "WIDTH %u\n", width ^ 1u); hdr += line; }
  hdr += "ENDHDR\n";

  std::string payload = fdp.ConsumeRemainingBytesAsString();

  std::vector<uchar> buf;
  buf.reserve(hdr.size() + payload.size());
  buf.insert(buf.end(), hdr.begin(), hdr.end());
  buf.insert(buf.end(), payload.begin(), payload.end());

  // 1) IMREAD_UNCHANGED decode into a caller-provided Mat (dst-pointer overload).
  cv::Mat out;
  bool ok = false;
  try {
    cv::Mat r = cv::imdecode(buf, cv::IMREAD_UNCHANGED, &out);
    ok = !r.empty();
  } catch (const cv::Exception&) {
  } catch (...) {
  }

  if (ok && !(layout & 3) && !(layout & 64)) {
    // Oracle: an unchanged decode must yield exactly the header dimensions.
    if ((uint64_t)out.cols != width || (uint64_t)out.rows != height) {
      fprintf(stderr, "[oracle:pam-dims] header %ux%u decoded %dx%d\n",
              width, height, out.cols, out.rows);
      std::abort();
    }
    if (out.total() > 0) {
      try {
        cv::Scalar s = cv::sum(out);
        (void)s;
      } catch (const cv::Exception&) {
      }
    }
  }

  // 2) Fuzzer-selected conversion flags drive other readData/convert paths.
  int flags = kFlags[flagSel % (sizeof(kFlags) / sizeof(kFlags[0]))];
  try {
    cv::Mat m = cv::imdecode(buf, flags);
    if (!m.empty()) {
      cv::Mat c = m.clone();
      (void)c;
    }
  } catch (const cv::Exception&) {
  } catch (...) {
  }

  return 0;
}