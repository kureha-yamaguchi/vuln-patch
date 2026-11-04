#include <cstddef>
#include <cstdint>
#include <opencv2/opencv.hpp>
#include <fuzzer/FuzzedDataProvider.h>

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

void Box(std::vector<uchar>& out, const char* type,
         const std::vector<uchar>& body) {
  Put32(out, static_cast<uint32_t>(body.size() + 8));
  for (int i = 0; i < 4; ++i)
    out.push_back(static_cast<uchar>(type[i]));
  out.insert(out.end(), body.begin(), body.end());
}

void Marker(std::vector<uchar>& out, uchar code) {
  out.push_back(0xff);
  out.push_back(code);
}

std::vector<uchar> MakeJP2(const uint8_t* data) {
  const uint32_t width = static_cast<uint32_t>(data[0]) + 1;
  const uint32_t height = static_cast<uint32_t>(data[1]) + 1;

  // Preserve every nonzero sampling factor, including factors larger than
  // the image. JPEG 2000 requires zero factors to be represented as one.
  const uchar dx1 = data[4] ? data[4] : 1;
  const uchar dy1 = data[5] ? data[5] : 1;
  const uchar dx2 = data[6] ? data[6] : 1;
  const uchar dy2 = data[7] ? data[7] : 1;

  std::vector<uchar> codestream;
  Marker(codestream, 0x4f);  // SOC
  Marker(codestream, 0x51);  // SIZ
  Put16(codestream, 47);    // 38 + three bytes per component
  Put16(codestream, 0);     // Rsiz
  Put32(codestream, width);
  Put32(codestream, height);
  Put32(codestream, 0);     // XOsiz
  Put32(codestream, 0);     // YOsiz
  Put32(codestream, width);
  Put32(codestream, height);
  Put32(codestream, 0);     // XTOsiz
  Put32(codestream, 0);     // YTOsiz
  Put16(codestream, 3);     // Csiz
  for (int c = 0; c < 3; ++c) {
    codestream.push_back(7);  // Unsigned, eight-bit component.
    codestream.push_back(c == 0 ? 1 : (c == 1 ? dx1 : dx2));
    codestream.push_back(c == 0 ? 1 : (c == 1 ? dy1 : dy2));
  }

  Marker(codestream, 0x52);  // COD: one layer, one resolution, no MCT.
  Put16(codestream, 12);
  codestream.push_back(0);
  codestream.push_back(0);
  Put16(codestream, 1);
  codestream.push_back(0);
  codestream.push_back(0);
  codestream.push_back(4);
  codestream.push_back(4);
  codestream.push_back(0);
  codestream.push_back(1);  // Reversible transform.

  Marker(codestream, 0x5c);  // QCD
  Put16(codestream, 4);
  codestream.push_back(0);
  codestream.push_back(0x40);

  Marker(codestream, 0x90);  // SOT
  Put16(codestream, 10);
  Put16(codestream, 0);
  Put32(codestream, 17);     // SOT, SOD, three packet octets.
  codestream.push_back(0);
  codestream.push_back(1);
  Marker(codestream, 0x93);  // SOD
  codestream.push_back(data[8]);
  codestream.push_back(data[9]);
  codestream.push_back(data[10]);
  Marker(codestream, 0xd9);  // EOC

  std::vector<uchar> jp2 = {
      0, 0, 0, 12, 'j', 'P', ' ', ' ', 13, 10, 0x87, 10};

  std::vector<uchar> ftyp = {'j', 'p', '2', ' ', 0, 0, 0, 0,
                             'j', 'p', '2', ' '};
  Box(jp2, "ftyp", ftyp);

  std::vector<uchar> ihdr;
  Put32(ihdr, height);
  Put32(ihdr, width);
  Put16(ihdr, 3);
  ihdr.push_back(7);
  ihdr.push_back(7);
  ihdr.push_back(0);
  ihdr.push_back(0);

  std::vector<uchar> colr = {1, 0, 0, 0, 0, 0, 16};
  std::vector<uchar> jp2h;
  Box(jp2h, "ihdr", ihdr);
  Box(jp2h, "colr", colr);
  Box(jp2, "jp2h", jp2h);
  Box(jp2, "jp2c", codestream);
  return jp2;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 11 || size > 16384) return 0;

  // Exercise the OpenJPEG component-copy path before the original PNG path.
  const std::vector<uchar> jp2 = MakeJP2(data);
  try {
    cv::Mat image = cv::imdecode(jp2, cv::IMREAD_COLOR_RGB);
    image = cv::imdecode(jp2, cv::IMREAD_UNCHANGED);
  } catch (const cv::Exception&) {
  }

  // Preserve the seed's raw bytes-to-imdecode mapping; do not reinterpret
  // or re-encode the recorded input.
  const std::string image_string(reinterpret_cast<const char*>(data), size);
  std::vector<uchar> raw_data(image_string.size());
  std::copy(image_string.data(),
            image_string.data() + image_string.size(), raw_data.data());
  try {
    cv::Mat image = cv::imdecode(raw_data, cv::IMREAD_COLOR_RGB);
    image = cv::imdecode(raw_data, cv::IMREAD_UNCHANGED);
  } catch (const cv::Exception&) {
  }
  return 0;
}