#include <cstddef>
#include <cstdint>

#include <opencv2/opencv.hpp>
#include <fuzzer/FuzzedDataProvider.h>

#include <string>
#include <vector>

namespace {

// Try to decode a raw buffer via imdecode, exactly like the reference harness
// drives the recorded PoC (raw bytes -> imdecode(IMREAD_UNCHANGED)).
void DecodeRaw(const std::vector<uint8_t>& bytes, int flag) {
  if (bytes.empty()) return;
  try {
    cv::Mat img = cv::imdecode(bytes, flag);
    if (!img.empty()) {
      // Touch the data a little so a short/over-read decode is actually used.
      try { (void)cv::sum(img); } catch (const cv::Exception&) {}
      try {
        std::vector<cv::Mat> ch(img.channels());
        cv::split(img, ch);
      } catch (const cv::Exception&) {}
    }
  } catch (const cv::Exception&) {
  } catch (...) {
  }
}

// Build a PAM (P7) container with fuzzer-controlled numeric header fields and
// a (typically short) pixel payload. The PAM decoder derives buffer sizes and
// palette indices from these header fields and then reads getBytes() of a
// header-sized amount -- exactly the "trust header for buffer size" family.
std::vector<uint8_t> BuildPam(uint32_t width, uint32_t height,
                              uint32_t depth, uint32_t maxval,
                              uint32_t tupltype_sel,
                              const std::vector<uint8_t>& payload) {
  std::string hdr = "P7\n";
  hdr += "WIDTH " + std::to_string(width) + "\n";
  hdr += "HEIGHT " + std::to_string(height) + "\n";
  hdr += "DEPTH " + std::to_string(depth) + "\n";
  hdr += "MAXVAL " + std::to_string(maxval) + "\n";

  const char* tt;
  switch (tupltype_sel & 0x7) {
    case 0: tt = "BLACKANDWHITE"; break;
    case 1: tt = "GRAYSCALE"; break;
    case 2: tt = "RGB"; break;
    case 3: tt = "RGB_ALPHA"; break;
    case 4: tt = "GRAYSCALE_ALPHA"; break;
    case 5: tt = "BLACKANDWHITE_ALPHA"; break;
    default: tt = "RGB"; break;
  }
  hdr += std::string("TUPLTYPE ") + tt + "\n";
  hdr += "ENDHDR\n";

  std::vector<uint8_t> out(hdr.begin(), hdr.end());
  out.insert(out.end(), payload.begin(), payload.end());
  return out;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // --- Route 1: keep the reference harness's exact byte->API mapping so the
  // recorded PoC (a PNG) still reaches PngDecoder::readHeader via imdecode. ---
  {
    std::vector<uint8_t> raw(data, data + size);
    DecodeRaw(raw, cv::IMREAD_UNCHANGED);
  }

  // --- Route 2 (H7): construct a PAM/P7 container whose header numeric fields
  // are carved directly from the fuzz bytes (full range, no clamping) and whose
  // pixel payload is deliberately short vs. what those fields imply.           ---
  FuzzedDataProvider fdp(data, size);

  // Give the fuzzer the whole 32-bit range for the controlling fields.
  const uint32_t width    = fdp.ConsumeIntegral<uint32_t>();
  const uint32_t height   = fdp.ConsumeIntegral<uint32_t>();
  const uint32_t depth    = fdp.ConsumeIntegral<uint32_t>();
  const uint32_t maxval   = fdp.ConsumeIntegral<uint32_t>();
  const uint32_t tupltype = fdp.ConsumeIntegral<uint32_t>();

  std::vector<uint8_t> payload = fdp.ConsumeRemainingBytes<uint8_t>();

  {
    std::vector<uint8_t> pam =
        BuildPam(width, height, depth, maxval, tupltype, payload);

    // IMREAD_UNCHANGED selects the native PAM path that trusts header sizes.
    DecodeRaw(pam, cv::IMREAD_UNCHANGED);

    // Also drive a couple of other read paths (GRAYSCALE / COLOR) which take
    // different conversion/palette branches inside PAMDecoder::readData,
    // widening the sibling route while keeping work small.
    DecodeRaw(pam, cv::IMREAD_GRAYSCALE);
    DecodeRaw(pam, cv::IMREAD_COLOR);
  }

  return 0;
}