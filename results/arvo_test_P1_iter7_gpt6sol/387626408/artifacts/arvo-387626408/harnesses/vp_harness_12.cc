#include <cstddef>
#include <cstdint>
#include <opencv2/opencv.hpp>
#include <fuzzer/FuzzedDataProvider.h>

#include <algorithm>
#include <string>
#include <vector>

namespace {

void Put16(std::vector<uchar>& out, uint16_t value) {
  out.push_back(static_cast<uchar>(value >> 8));
  out.push_back(static_cast<uchar>(value));
}

void Put32(std::vector<uchar>& out, uint32_t value) {
  out.push_back(static_cast<uchar>(value >> 24));
  out.push_back(static_cast<uchar>(value >> 16));
  out.push_back(static_cast<uchar>(value >> 8));
  out.push_back(static_cast<uchar>(value));
}

// Build a JP2 containing a three-component, single-tile J2K codestream.
// Each component has one empty packet, which decodes to zero samples even
// when the components have different sampling factors.
std::vector<uchar> MakeJP2(const uint8_t* data, size_t size,
                           uint32_t width, uint32_t height) {
  std::vector<uchar> codestream;
  codestream.reserve(180);

  codestream.insert(codestream.end(), {0xff, 0x4f, 0xff, 0x51}); // SOC, SIZ
  Put16(codestream, 47);                 // Lsiz: three components
  Put16(codestream, 0);                  // Rsiz
  Put32(codestream, width);              // Xsiz
  Put32(codestream, height);             // Ysiz
  Put32(codestream, 0);                  // XOsiz
  Put32(codestream, 0);                  // YOsiz
  Put32(codestream, width);              // XTsiz
  Put32(codestream, height);             // YTsiz
  Put32(codestream, 0);                  // XTOsiz
  Put32(codestream, 0);                  // YTOsiz
  Put16(codestream, 3);                  // Csiz
  codestream.insert(codestream.end(), {7, 1, 1}); // 8-bit component 0
  codestream.insert(codestream.end(), {7, data[0], data[1]});
  codestream.insert(codestream.end(), {7, data[2], data[3]});

  codestream.insert(codestream.end(), {
      0xff, 0x52, 0x00, 0x0c, // COD, Lcod
      0, 0, 0, 1,             // Scod, LRCP progression, one layer
      0, 0,                   // no MCT, no decomposition
      4, 4, 0, 1              // code-block dimensions, style, reversible
  });
  codestream.insert(codestream.end(), {
      0xff, 0x5c, 0x00, 0x04, 0x40, 0x40 // QCD, no quantization
  });

  // Keep additional mutated bytes in a length-delimited codestream marker;
  // they cannot accidentally disturb the three decodable empty packets.
  const size_t comment_size = std::min<size_t>(size - 8, 64);
  codestream.insert(codestream.end(), {0xff, 0x64}); // COM
  Put16(codestream, static_cast<uint16_t>(4 + comment_size));
  Put16(codestream, 0); // binary comment
  codestream.insert(codestream.end(), data + 8, data + 8 + comment_size);

  codestream.insert(codestream.end(), {
      0xff, 0x90, 0x00, 0x0a, // SOT, Lsot
      0, 0,                   // tile index
      0, 0, 0, 17,            // Psot: SOT through three packet bytes
      0, 1,                   // tile-part index and count
      0xff, 0x93,             // SOD
      0, 0, 0,                // one empty packet per component
      0xff, 0xd9              // EOC
  });

  std::vector<uchar> jp2 = {
      0, 0, 0, 12, 'j', 'P', ' ', ' ', 0x0d, 0x0a, 0x87, 0x0a,
      0, 0, 0, 20, 'f', 't', 'y', 'p',
      'j', 'p', '2', ' ', 0, 0, 0, 0, 'j', 'p', '2', ' '
  };
  Put32(jp2, 45);
  jp2.insert(jp2.end(), {'j', 'p', '2', 'h'});
  Put32(jp2, 22);
  jp2.insert(jp2.end(), {'i', 'h', 'd', 'r'});
  Put32(jp2, height);
  Put32(jp2, width);
  Put16(jp2, 3);
  jp2.insert(jp2.end(), {7, 7, 0, 0}); // bit depth, compression, flags
  Put32(jp2, 15);
  jp2.insert(jp2.end(), {'c', 'o', 'l', 'r', 1, 0, 0});
  Put32(jp2, 16);                       // enumerated sRGB
  Put32(jp2, static_cast<uint32_t>(codestream.size() + 8));
  jp2.insert(jp2.end(), {'j', 'p', '2', 'c'});
  jp2.insert(jp2.end(), codestream.begin(), codestream.end());
  return jp2;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 8 || size > 65536) return 0;

  const uint32_t width = 32 + (data[4] & 31);
  const uint32_t height = 32 + (data[5] & 31);

  // Take the JPEG 2000 route before decoding the original seed: on a
  // vulnerable build, the seed's PNG may otherwise terminate this call.
  try {
    std::vector<uchar> jp2 = MakeJP2(data, size, width, height);
    cv::Mat decoded = cv::imdecode(jp2, cv::IMREAD_COLOR_RGB);
    (void)decoded;
  } catch (const cv::Exception&) {
  }

  // Also exercise actual encoded sample data. The encoder supplies valid
  // packet data; the input then changes the component extents in its SIZ.
  if (data[6] & 0x80) {
    try {
      cv::Mat samples(static_cast<int>(height), static_cast<int>(width),
                      CV_8UC3);
      size_t sample_index = 8;
      for (int y = 0; y < samples.rows; ++y) {
        uchar* row = samples.ptr<uchar>(y);
        for (int x = 0; x < samples.cols * 3; ++x)
          row[x] = data[(sample_index++) % size];
      }

      std::vector<uchar> encoded;
      if (cv::imencode(".jp2", samples, encoded)) {
        for (size_t p = 0; p + 49 <= encoded.size(); ++p) {
          if (encoded[p] == 0xff && encoded[p + 1] == 0x51 &&
              encoded[p + 2] == 0 && encoded[p + 3] == 47 &&
              encoded[p + 38] == 0 && encoded[p + 39] == 3) {
            encoded[p + 44] = data[0];
            encoded[p + 45] = data[1];
            encoded[p + 47] = data[2];
            encoded[p + 48] = data[3];
            cv::Mat decoded = cv::imdecode(encoded, cv::IMREAD_UNCHANGED);
            (void)decoded;
            break;
          }
        }
      }
    } catch (const cv::Exception&) {
    }
  }

  // Preserve the seed's unmodified bytes-to-decoder mapping.
  const std::string image_string(reinterpret_cast<const char*>(data), size);
  std::vector<uchar> raw_data(image_string.size());
  std::copy(image_string.data(),
            image_string.data() + image_string.size(), raw_data.data());
  try {
    cv::Mat original = cv::imdecode(raw_data, cv::IMREAD_UNCHANGED);
    (void)original;
  } catch (const cv::Exception&) {
  }
  return 0;
}