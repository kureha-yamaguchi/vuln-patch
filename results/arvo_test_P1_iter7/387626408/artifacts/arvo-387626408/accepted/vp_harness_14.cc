#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <string>

#include <opencv2/opencv.hpp>
#include <fuzzer/FuzzedDataProvider.h>

namespace {

// Append a big-endian u32.
void put_be32(std::vector<uint8_t>& v, uint32_t x) {
  v.push_back((x >> 24) & 0xFF);
  v.push_back((x >> 16) & 0xFF);
  v.push_back((x >> 8) & 0xFF);
  v.push_back(x & 0xFF);
}

// Emit a PNG chunk: length (payload length), 4-byte type, payload, dummy CRC.
// We deliberately let the declared length be independent of the payload bytes
// supplied, so a short/mismatched chunk reaches readHeader's fixed-offset reads.
void put_chunk(std::vector<uint8_t>& v, uint32_t declared_len,
               const char type[4], const uint8_t* payload, size_t payload_len) {
  put_be32(v, declared_len);
  v.push_back((uint8_t)type[0]);
  v.push_back((uint8_t)type[1]);
  v.push_back((uint8_t)type[2]);
  v.push_back((uint8_t)type[3]);
  for (size_t i = 0; i < payload_len; i++) v.push_back(payload[i]);
  // dummy CRC (not validated by this decoder path)
  put_be32(v, 0);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 8) return 0;

  FuzzedDataProvider fdp(data, size);

  // --- Controlling fields carved from fuzz bytes (full range, unclamped) ---
  // fcTL declared length: the assumption is that it is >= 26 so that reads
  // through p+33 are valid. Give the fuzzer the whole 32-bit range.
  uint32_t fctl_len = fdp.ConsumeIntegral<uint32_t>();
  // How many payload bytes we actually splice in for the fcTL chunk.
  uint8_t fctl_payload_n = fdp.ConsumeIntegral<uint8_t>();
  // IHDR dimensions (must be reasonable to let libpng accept the header,
  // but driven by the fuzzer).
  uint32_t ihdr_w = fdp.ConsumeIntegralInRange<uint32_t>(1, 64);
  uint32_t ihdr_h = fdp.ConsumeIntegralInRange<uint32_t>(1, 64);
  uint8_t bit_depth = 8;
  uint8_t color_type = fdp.ConsumeIntegralInRange<uint8_t>(0, 6);

  // Remaining bytes become the fcTL payload material and a trailing blob.
  std::vector<uint8_t> rest = fdp.ConsumeRemainingBytes<uint8_t>();

  // --- Build the APNG container in-harness ---
  std::vector<uint8_t> png;
  // PNG signature
  static const uint8_t sig[8] = {0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a};
  for (int i = 0; i < 8; i++) png.push_back(sig[i]);

  // IHDR (must be exactly 13 bytes -> m_chunkIHDR.size == 25).
  {
    std::vector<uint8_t> ihdr;
    put_be32(ihdr, ihdr_w);
    put_be32(ihdr, ihdr_h);
    ihdr.push_back(bit_depth);
    ihdr.push_back(color_type);
    ihdr.push_back(0);  // compression
    ihdr.push_back(0);  // filter
    ihdr.push_back(0);  // interlace
    put_chunk(png, 13, "IHDR", ihdr.data(), ihdr.size());
  }

  // acTL (animation control) so the stream looks like APNG; declared 20.
  {
    std::vector<uint8_t> actl;
    put_be32(actl, 1);  // num_frames
    put_be32(actl, 0);  // num_plays
    // Give it fewer than 8 payload bytes sometimes by truncating later; here keep full.
    // (acTL branch is guarded by chunk.size==20 but allocation uses declared length.)
    // We'll emit it with declared length controlled slightly by fuzzer below.
    uint32_t actl_len = fdp.ConsumeBool() ? 20 : fctl_len;
    put_chunk(png, actl_len, "acTL", actl.data(), actl.size());
  }

  // fcTL (frame control) BEFORE IDAT — THIS SITE.
  // readHeader reads chunk.p+12..p+33 with no size check. The declared length
  // is the controlling field; payload actually written may be shorter.
  {
    std::vector<uint8_t> payload;
    size_t want = fctl_payload_n;
    for (size_t i = 0; i < want && i < rest.size(); i++) payload.push_back(rest[i]);
    put_chunk(png, fctl_len, "fcTL", payload.data(), payload.size());
  }

  // IDAT terminates the chunk loop (so fcTL gets processed first).
  {
    std::vector<uint8_t> idat;
    // Append whatever remains of the fuzz blob as "image data".
    for (size_t i = fctl_payload_n < rest.size() ? fctl_payload_n : rest.size();
         i < rest.size(); i++) {
      idat.push_back(rest[i]);
    }
    put_chunk(png, (uint32_t)idat.size(), "IDAT", idat.data(), idat.size());
  }

  // IEND
  put_chunk(png, 0, "IEND", nullptr, 0);

  // --- Drive the real public API, same bytes-to-API mapping as reference ---
  cv::Mat buf(1, (int)png.size(), CV_8UC1, png.data());

  // Primary route: single-image decode (anchor into readHeader via imdecode).
  try {
    cv::Mat img = cv::imdecode(buf, cv::IMREAD_UNCHANGED);
    (void)img;
  } catch (const cv::Exception&) {
  } catch (...) {
  }

  // NEW ROUTE: multi-page / animation decode. imdecodemulti exercises the
  // APNG-aware path through the same decoder and chunk state, a sibling entry
  // point not driven by the reference harness.
  try {
    std::vector<cv::Mat> pages;
    cv::imdecodemulti(buf, cv::IMREAD_UNCHANGED, pages);
    (void)pages;
  } catch (const cv::Exception&) {
  } catch (...) {
  }

  return 0;
}