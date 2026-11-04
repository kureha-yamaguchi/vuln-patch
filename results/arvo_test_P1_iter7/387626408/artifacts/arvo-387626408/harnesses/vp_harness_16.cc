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

void put_be32(std::vector<uint8_t>& v, uint32_t x) {
  v.push_back((x >> 24) & 0xFF);
  v.push_back((x >> 16) & 0xFF);
  v.push_back((x >> 8) & 0xFF);
  v.push_back(x & 0xFF);
}

// Build a PNG: signature + valid IHDR (length==13 so m_chunkIHDR.size==25,
// which is required to enter the chunk loop in readHeader), then one
// ancillary chunk whose DECLARED length is carved from the fuzz input and
// given the entire 32-bit range (including values far larger than the real
// body we splice after it). read_chunk() sizes its buffer from this 32-bit
// field and performs a short read; downstream fixed-offset readers then
// over-read. This is the H3 route: the allocator frame trusting the length.
void build_png(std::vector<uint8_t>& out,
               uint32_t chunk_len_field,
               uint32_t chunk_type,
               const uint8_t* body, size_t body_len,
               uint32_t ihdr_w, uint32_t ihdr_h,
               uint8_t bit_depth, uint8_t color_type) {
  static const uint8_t sig[8] = {0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a};
  out.insert(out.end(), sig, sig + 8);

  // IHDR chunk, length must be exactly 13.
  put_be32(out, 13);
  out.push_back('I'); out.push_back('H'); out.push_back('D'); out.push_back('R');
  put_be32(out, ihdr_w);
  put_be32(out, ihdr_h);
  out.push_back(bit_depth);
  out.push_back(color_type);
  out.push_back(0);  // compression
  out.push_back(0);  // filter
  out.push_back(0);  // interlace
  // CRC (not validated by this reader path for entry into loop)
  put_be32(out, 0x93e1c829);

  // The controlled ancillary chunk: declared length from fuzzer, short body.
  put_be32(out, chunk_len_field);
  out.push_back((chunk_type >> 24) & 0xFF);
  out.push_back((chunk_type >> 16) & 0xFF);
  out.push_back((chunk_type >> 8) & 0xFF);
  out.push_back(chunk_type & 0xFF);
  if (body && body_len) out.insert(out.end(), body, body + body_len);
  // deliberately no CRC / truncated here so declared length >> actual bytes
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  FuzzedDataProvider fdp(data, size);

  // Carve the controlling fields explicitly, full range (no clamping).
  const uint32_t chunk_len_field = fdp.ConsumeIntegral<uint32_t>();

  // Pick which ancillary chunk type to drive read_chunk with. All of these
  // are read at fixed offsets in readHeader after read_chunk returns.
  static const uint32_t types[] = {
      0x624b4744u,  // bKGD  (reads p+8)
      0x6663544cu,  // fcTL  (reads up to p+33)
      0x6163544cu,  // acTL  (reads p+8, p+12)
      0x504c5445u,  // PLTE  (pushed to m_chunksInfo)
      0x74524e53u,  // tRNS  (pushed to m_chunksInfo)
  };
  const uint32_t chunk_type = types[fdp.ConsumeIntegralInRange<size_t>(0, 4)];

  // IHDR dimension/format fields — also carved so later readData paths vary.
  const uint32_t ihdr_w = fdp.ConsumeIntegralInRange<uint32_t>(1, 64);
  const uint32_t ihdr_h = fdp.ConsumeIntegralInRange<uint32_t>(1, 64);
  const uint8_t bit_depth = fdp.ConsumeIntegralInRange<uint8_t>(1, 16);
  const uint8_t color_type = fdp.ConsumeIntegralInRange<uint8_t>(0, 6);

  // Remaining bytes become the (short / truncated) chunk body so that the
  // declared length can massively exceed what is actually present.
  std::vector<uint8_t> body = fdp.ConsumeRemainingBytes<uint8_t>();

  std::vector<uint8_t> png;
  png.reserve(body.size() + 64);
  build_png(png, chunk_len_field, chunk_type,
            body.empty() ? nullptr : body.data(), body.size(),
            ihdr_w, ihdr_h, bit_depth, color_type);

  // Drive the anchored call: imdecode -> imdecode_ -> PngDecoder::readHeader
  // -> read_chunk. The chunk length field is fully fuzzer-controlled, so the
  // allocator frame (grfmt_png.cpp:676) sees out-of-range lengths.
  cv::Mat img;
  try {
    img = cv::imdecode(png, cv::IMREAD_UNCHANGED);
  } catch (const cv::Exception&) {
    return 0;
  } catch (...) {
    return 0;
  }

  if (img.empty()) return 0;

  // Metamorphic / relational oracle: any correct decoder that SUCCEEDS must
  // report dimensions consistent with the IHDR we wrote. read_chunk /
  // readHeader derives the Mat size from decoder->width()/height(); a decode
  // that silently produced a mismatched size despite a truncated/oversized
  // ancillary chunk indicates the chunk-length trust leaked into geometry.
  // (We only assert when decode claimed success.)
  if (img.cols != static_cast<int>(ihdr_w) ||
      img.rows != static_cast<int>(ihdr_h)) {
    fprintf(stderr,
            "[oracle:png_dim_mismatch] IHDR=%ux%u but decoded=%dx%d "
            "(chunk_len_field=%u type=0x%08x)\n",
            ihdr_w, ihdr_h, img.cols, img.rows, chunk_len_field, chunk_type);
    std::abort();
  }

  // Exercise a few downstream ops on the decoded Mat (cheap, same input).
  try {
    std::vector<cv::Mat> planes;
    cv::split(img, planes);
    if (!planes.empty()) {
      cv::Mat merged;
      cv::merge(planes, merged);
    }
  } catch (const cv::Exception&) {
  } catch (...) {
  }

  return 0;
}