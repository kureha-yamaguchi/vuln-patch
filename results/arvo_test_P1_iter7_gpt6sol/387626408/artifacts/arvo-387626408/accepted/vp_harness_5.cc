#include <cstddef>
#include <cstdint>
#include <opencv2/opencv.hpp>
#include <fuzzer/FuzzedDataProvider.h>

namespace {

void Append16(std::vector<uchar>& out, uint16_t value) {
  out.push_back(static_cast<uchar>(value >> 8));
  out.push_back(static_cast<uchar>(value));
}

void Append32(std::vector<uchar>& out, uint32_t value) {
  out.push_back(static_cast<uchar>(value >> 24));
  out.push_back(static_cast<uchar>(value >> 16));
  out.push_back(static_cast<uchar>(value >> 8));
  out.push_back(static_cast<uchar>(value));
}

void AppendBytes(std::vector<uchar>& out, const uchar* bytes, size_t count) {
  out.insert(out.end(), bytes, bytes + count);
}

// A small JP2 containing one tile, three components, and one packet per
// component. An empty packet is a valid encoding of an all-zero component.
std::vector<uchar> MakeJP2(uint32_t width, uint32_t height,
                           const uint8_t* sampling,
                           const std::vector<uchar>& packets) {
  std::vector<uchar> codestream;
  const uchar soc[] = {0xff, 0x4f, 0xff, 0x51};
  AppendBytes(codestream, soc, sizeof(soc));
  Append16(codestream, 47);  // SIZ: 38 bytes plus three component definitions.
  Append16(codestream, 0);   // Rsiz
  Append32(codestream, width);
  Append32(codestream, height);
  Append32(codestream, 0);  // XOsiz
  Append32(codestream, 0);  // YOsiz
  Append32(codestream, width);
  Append32(codestream, height);
  Append32(codestream, 0);  // XTOsiz
  Append32(codestream, 0);  // YTOsiz
  Append16(codestream, 3);
  const uchar first_component[] = {7, 1, 1};
  AppendBytes(codestream, first_component, sizeof(first_component));
  codestream.push_back(7);
  codestream.push_back(sampling[0]);
  codestream.push_back(sampling[1]);
  codestream.push_back(7);
  codestream.push_back(sampling[2]);
  codestream.push_back(sampling[3]);

  const uchar coding[] = {
      0xff, 0x52, 0x00, 0x0c,  // COD
      0x00, 0x00, 0x00, 0x01,  // LRCP, one layer
      0x00, 0x00, 0x04, 0x04, 0x00, 0x01,  // No MCT, reversible transform
      0xff, 0x5c, 0x00, 0x04, 0x00, 0x40   // QCD
  };
  AppendBytes(codestream, coding, sizeof(coding));

  const uchar sot[] = {0xff, 0x90, 0x00, 0x0a, 0x00, 0x00};
  AppendBytes(codestream, sot, sizeof(sot));
  Append32(codestream, static_cast<uint32_t>(14 + packets.size()));
  codestream.push_back(0);
  codestream.push_back(1);
  codestream.push_back(0xff);
  codestream.push_back(0x93);  // SOD
  codestream.insert(codestream.end(), packets.begin(), packets.end());
  codestream.push_back(0xff);
  codestream.push_back(0xd9);  // EOC

  std::vector<uchar> jp2;
  const uchar signature_and_file_type[] = {
      0x00, 0x00, 0x00, 0x0c, 'j', 'P', ' ', ' ',
      0x0d, 0x0a, 0x87, 0x0a,
      0x00, 0x00, 0x00, 0x14, 'f', 't', 'y', 'p',
      'j', 'p', '2', ' ', 0x00, 0x00, 0x00, 0x00,
      'j', 'p', '2', ' '
  };
  AppendBytes(jp2, signature_and_file_type,
              sizeof(signature_and_file_type));

  Append32(jp2, 45);  // jp2h: ihdr and enumerated sRGB colr boxes.
  const uchar jp2h[] = {'j', 'p', '2', 'h'};
  AppendBytes(jp2, jp2h, sizeof(jp2h));
  Append32(jp2, 22);
  const uchar ihdr[] = {'i', 'h', 'd', 'r'};
  AppendBytes(jp2, ihdr, sizeof(ihdr));
  Append32(jp2, height);
  Append32(jp2, width);
  Append16(jp2, 3);
  const uchar ihdr_tail[] = {7, 7, 0, 0};
  AppendBytes(jp2, ihdr_tail, sizeof(ihdr_tail));
  const uchar colr[] = {
      0x00, 0x00, 0x00, 0x0f, 'c', 'o', 'l', 'r',
      0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10
  };
  AppendBytes(jp2, colr, sizeof(colr));
  const uchar jp2c[] = {0, 0, 0, 0, 'j', 'p', '2', 'c'};
  AppendBytes(jp2, jp2c, sizeof(jp2c));
  jp2.insert(jp2.end(), codestream.begin(), codestream.end());
  return jp2;
}

void Decode(const std::vector<uchar>& bytes, int flags) {
  try {
    cv::Mat image = cv::imdecode(bytes, flags);
  } catch (const cv::Exception&) {
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 9 || size > (1u << 20)) return 0;

  // Preserve the recorded input as an unmodified in-memory image buffer.
  const std::string image_string(reinterpret_cast<const char*>(data), size);
  std::vector<uchar> raw_data(image_string.size());
  std::copy(image_string.data(),
            image_string.data() + image_string.size(), raw_data.data());

  // The full byte range of each subsampled component's XRsiz/YRsiz fields
  // reaches OpenJPEG; in particular, values much larger than one produce
  // component planes smaller than the destination Mat.
  const uint32_t width = 16u + (data[4] & 31u);
  const uint32_t height = 16u + (data[5] & 31u);
  const std::vector<uchar> empty_packets = {0, 0, 0};
  Decode(MakeJP2(width, height, data, empty_packets), cv::IMREAD_UNCHANGED);

  // Also fuzz packet headers and bounded packet data, without changing the
  // JP2 identification, component definitions, or tile-part length validity.
  std::vector<uchar> varied_packets = {data[6], data[7], data[8]};
  const size_t extra = size - 9 < 48 ? size - 9 : 48;
  varied_packets.insert(varied_packets.end(), data + 9, data + 9 + extra);
  Decode(MakeJP2(width, height, data, varied_packets), cv::IMREAD_COLOR_RGB);

  // Exercise the distinct RGB option path on the original bytes before the
  // reference harness's unchanged decode of those same bytes.
  Decode(raw_data, cv::IMREAD_COLOR_RGB);
  Decode(raw_data, cv::IMREAD_UNCHANGED);
  return 0;
}