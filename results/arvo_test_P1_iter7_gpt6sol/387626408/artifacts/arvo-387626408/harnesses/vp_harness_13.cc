#include <cstddef>
#include <cstdint>
#include <opencv2/opencv.hpp>
#include <fuzzer/FuzzedDataProvider.h>

#include <algorithm>
#include <string>
#include <vector>

namespace {

using Bytes = std::vector<uchar>;

void Put16(Bytes& out, uint16_t value) {
  out.push_back(static_cast<uchar>(value >> 8));
  out.push_back(static_cast<uchar>(value));
}

void Put32(Bytes& out, uint32_t value) {
  out.push_back(static_cast<uchar>(value >> 24));
  out.push_back(static_cast<uchar>(value >> 16));
  out.push_back(static_cast<uchar>(value >> 8));
  out.push_back(static_cast<uchar>(value));
}

void Box(Bytes& out, const char type[4], const Bytes& body) {
  Put32(out, static_cast<uint32_t>(body.size() + 8));
  out.insert(out.end(), type, type + 4);
  out.insert(out.end(), body.begin(), body.end());
}

Bytes MakeCodestream(uint32_t width, uint32_t height,
                     uchar dx1, uchar dy1, uchar dx2, uchar dy2,
                     const Bytes& packets) {
  Bytes out;
  out.push_back(0xff); out.push_back(0x4f);  // SOC

  out.push_back(0xff); out.push_back(0x51);  // SIZ
  Put16(out, 47);
  Put16(out, 0);                              // Rsiz
  Put32(out, width); Put32(out, height);
  Put32(out, 0); Put32(out, 0);               // Image origin
  Put32(out, width); Put32(out, height);     // One tile
  Put32(out, 0); Put32(out, 0);               // Tile origin
  Put16(out, 3);
  out.push_back(7); out.push_back(1);   out.push_back(1);
  out.push_back(7); out.push_back(dx1); out.push_back(dy1);
  out.push_back(7); out.push_back(dx2); out.push_back(dy2);

  out.push_back(0xff); out.push_back(0x52);  // COD
  Put16(out, 12);
  out.push_back(0);       // Default precincts
  out.push_back(0);       // LRCP progression
  Put16(out, 1);          // One quality layer
  out.push_back(0);       // No multi-component transform
  out.push_back(0);       // No wavelet decomposition levels
  out.push_back(4); out.push_back(4);  // Code-block dimensions
  out.push_back(0);       // Code-block style
  out.push_back(1);       // Reversible wavelet

  out.push_back(0xff); out.push_back(0x5c);  // QCD
  Put16(out, 4);
  out.push_back(0); out.push_back(0x40);

  out.push_back(0xff); out.push_back(0x90);  // SOT
  Put16(out, 10);
  Put16(out, 0);
  Put32(out, static_cast<uint32_t>(14 + packets.size()));
  out.push_back(0); out.push_back(1);
  out.push_back(0xff); out.push_back(0x93);  // SOD
  out.insert(out.end(), packets.begin(), packets.end());
  out.push_back(0xff); out.push_back(0xd9);  // EOC
  return out;
}

Bytes MakeJP2(const Bytes& codestream, uint32_t width, uint32_t height) {
  Bytes out = {0, 0, 0, 12, 'j', 'P', ' ', ' ',
               13, 10, 0x87, 10};

  Box(out, "ftyp", {'j', 'p', '2', ' ', 0, 0, 0, 0,
                    'j', 'p', '2', ' '});

  Bytes header;
  Bytes ihdr;
  Put32(ihdr, height);
  Put32(ihdr, width);
  Put16(ihdr, 3);
  ihdr.push_back(7);  // Eight-bit components
  ihdr.push_back(7);  // JPEG 2000 compression
  ihdr.push_back(0);
  ihdr.push_back(0);
  Box(header, "ihdr", ihdr);
  Box(header, "colr", {1, 0, 0, 0, 0, 0, 16});  // sRGB
  Box(out, "jp2h", header);
  Box(out, "jp2c", codestream);
  return out;
}

void Decode(const Bytes& encoded, int flags) {
  try {
    cv::Mat image = cv::imdecode(encoded, flags);
    (void)image;
  } catch (const cv::Exception&) {
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 6 || size > 65536) return 0;

  // Keep image allocations bounded while giving each component sampling
  // factor its full nonzero eight-bit range.
  const uint32_t width = data[0] ? data[0] : 1;
  const uint32_t height = data[1] ? data[1] : 1;
  const uchar dx1 = data[2] ? data[2] : 1;
  const uchar dy1 = data[3] ? data[3] : 1;
  const uchar dx2 = data[4] ? data[4] : 1;
  const uchar dy2 = data[5] ? data[5] : 1;

  // Three empty, decodable component packets first: the first component
  // has full extents, while the others use fuzz-controlled sampling.
  const Bytes empty_packets = {0, 0, 0};
  const Bytes codestream =
      MakeCodestream(width, height, dx1, dy1, dx2, dy2, empty_packets);
  const Bytes jp2 = MakeJP2(codestream, width, height);
  Decode(jp2, cv::IMREAD_COLOR_RGB);

  // Also exercise raw-codestream recognition and the unchanged-output path.
  Decode(codestream, cv::IMREAD_UNCHANGED);

  // Let mutations control packet headers and tile data as well as SIZ fields.
  if (size >= 9) {
    Bytes packets(data + 6, data + std::min(size, size_t{41}));
    const Bytes varied = MakeCodestream(width, height, dx1, dy1,
                                       dx2, dy2, packets);
    Decode(MakeJP2(varied, width, height), cv::IMREAD_UNCHANGED);
  }

  // Preserve the recorded input's direct bytes-to-imdecode mapping, after
  // exercising the JPEG 2000 routes.
  const std::string image_string(
      reinterpret_cast<const char*>(data), size);
  Bytes raw_data(image_string.size());
  std::copy(image_string.data(),
            image_string.data() + image_string.size(), raw_data.data());
  Decode(raw_data, cv::IMREAD_UNCHANGED);
  return 0;
}