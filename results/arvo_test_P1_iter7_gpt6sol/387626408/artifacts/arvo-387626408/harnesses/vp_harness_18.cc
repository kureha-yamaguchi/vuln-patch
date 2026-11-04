#include <cstddef>
#include <cstdint>
#include <opencv2/opencv.hpp>
#include <fuzzer/FuzzedDataProvider.h>

#include <algorithm>
#include <cstring>
#include <string>
#include <vector>

namespace {

using Bytes = std::vector<uchar>;

void U16(Bytes& out, uint16_t value) {
  out.push_back(static_cast<uchar>(value >> 8));
  out.push_back(static_cast<uchar>(value));
}

void U32(Bytes& out, uint32_t value) {
  out.push_back(static_cast<uchar>(value >> 24));
  out.push_back(static_cast<uchar>(value >> 16));
  out.push_back(static_cast<uchar>(value >> 8));
  out.push_back(static_cast<uchar>(value));
}

uint32_t ReadU32(const Bytes& bytes, size_t offset) {
  return (uint32_t(bytes[offset]) << 24) |
         (uint32_t(bytes[offset + 1]) << 16) |
         (uint32_t(bytes[offset + 2]) << 8) |
         uint32_t(bytes[offset + 3]);
}

void FourCC(Bytes& out, const char* name) {
  out.insert(out.end(), name, name + 4);
}

void Box(Bytes& out, const char* name, const Bytes& body) {
  U32(out, static_cast<uint32_t>(body.size() + 8));
  FourCC(out, name);
  out.insert(out.end(), body.begin(), body.end());
}

Bytes ExtractMdat(const Bytes& file) {
  for (size_t pos = 0; pos + 8 <= file.size();) {
    const uint32_t length = ReadU32(file, pos);
    if (length < 8 || length > file.size() - pos) break;
    if (std::memcmp(file.data() + pos + 4, "mdat", 4) == 0)
      return Bytes(file.begin() + pos + 8, file.begin() + pos + length);
    pos += length;
  }
  return {};
}

Bytes ExtractAv1C(const Bytes& file) {
  for (size_t pos = 4; pos + 4 <= file.size(); ++pos) {
    if (std::memcmp(file.data() + pos, "av1C", 4) != 0) continue;
    const uint32_t length = ReadU32(file, pos - 4);
    if (length >= 12 && length <= file.size() - (pos - 4))
      return Bytes(file.begin() + pos - 4,
                   file.begin() + pos - 4 + length);
  }
  return {};
}

struct EncodedFrames {
  Bytes first_sample, second_sample;
  Bytes first_config, second_config;
};

EncodedFrames MakeFrames() {
  EncodedFrames result;
  try {
    cv::Mat first, second;
    first.create(2, 2, CV_8UC3);
    second.create(4, 4, CV_8UC3);
    for (int y = 0; y < first.rows; ++y) {
      uchar* row = first.ptr<uchar>(y);
      for (int x = 0; x < first.cols * 3; ++x)
        row[x] = static_cast<uchar>(17 + y * 13 + x * 7);
    }
    for (int y = 0; y < second.rows; ++y) {
      uchar* row = second.ptr<uchar>(y);
      for (int x = 0; x < second.cols * 3; ++x)
        row[x] = static_cast<uchar>(39 + y * 19 + x * 11);
    }

    Bytes first_file, second_file;
    if (!cv::imencode(".avif", first, first_file) ||
        !cv::imencode(".avif", second, second_file))
      return {};
    result.first_sample = ExtractMdat(first_file);
    result.second_sample = ExtractMdat(second_file);
    result.first_config = ExtractAv1C(first_file);
    result.second_config = ExtractAv1C(second_file);
  } catch (const cv::Exception&) {
    return {};
  }
  return result;
}

void Matrix(Bytes& out) {
  U32(out, 0x00010000); U32(out, 0); U32(out, 0);
  U32(out, 0); U32(out, 0x00010000); U32(out, 0);
  U32(out, 0); U32(out, 0); U32(out, 0x40000000);
}

Bytes SampleEntry(uint16_t width, uint16_t height, const Bytes& config) {
  Bytes body(6, 0);
  U16(body, 1);                         // data_reference_index
  U16(body, 0); U16(body, 0);           // pre_defined, reserved
  for (int i = 0; i < 3; ++i) U32(body, 0);
  U16(body, width);
  U16(body, height);
  U32(body, 0x00480000); U32(body, 0x00480000);
  U32(body, 0);
  U16(body, 1);
  body.insert(body.end(), 32, 0);
  U16(body, 24);
  U16(body, 0xffff);
  body.insert(body.end(), config.begin(), config.end());

  Bytes entry;
  Box(entry, "av01", body);
  return entry;
}

Bytes MakeMoov(const EncodedFrames& frames, uint16_t second_width,
               uint16_t second_height, uint32_t sample_offset) {
  Bytes mvhd;
  U32(mvhd, 0); U32(mvhd, 0); U32(mvhd, 0);
  U32(mvhd, 1000); U32(mvhd, 2000);
  U32(mvhd, 0x00010000); U16(mvhd, 0x0100); U16(mvhd, 0);
  U32(mvhd, 0); U32(mvhd, 0);
  Matrix(mvhd);
  for (int i = 0; i < 6; ++i) U32(mvhd, 0);
  U32(mvhd, 2);

  Bytes tkhd;
  U32(tkhd, 7); U32(tkhd, 0); U32(tkhd, 0);
  U32(tkhd, 1); U32(tkhd, 0); U32(tkhd, 2000);
  U32(tkhd, 0); U32(tkhd, 0);
  U16(tkhd, 0); U16(tkhd, 0); U16(tkhd, 0); U16(tkhd, 0);
  Matrix(tkhd);
  U32(tkhd, 2 << 16); U32(tkhd, 2 << 16);

  Bytes mdhd;
  U32(mdhd, 0); U32(mdhd, 0); U32(mdhd, 0);
  U32(mdhd, 1000); U32(mdhd, 2000);
  U16(mdhd, 0x55c4); U16(mdhd, 0);

  Bytes hdlr;
  U32(hdlr, 0); U32(hdlr, 0); FourCC(hdlr, "pict");
  U32(hdlr, 0); U32(hdlr, 0); U32(hdlr, 0);
  hdlr.push_back(0);

  Bytes vmhd;
  U32(vmhd, 1);
  for (int i = 0; i < 4; ++i) U16(vmhd, 0);

  Bytes url_body;
  U32(url_body, 1);
  Bytes url;
  Box(url, "url ", url_body);
  Bytes dref;
  U32(dref, 0); U32(dref, 1);
  dref.insert(dref.end(), url.begin(), url.end());
  Bytes dinf;
  Box(dinf, "dref", dref);

  Bytes stsd;
  U32(stsd, 0); U32(stsd, 2);
  Bytes entry = SampleEntry(2, 2, frames.first_config);
  stsd.insert(stsd.end(), entry.begin(), entry.end());
  entry = SampleEntry(second_width, second_height, frames.second_config);
  stsd.insert(stsd.end(), entry.begin(), entry.end());

  Bytes stts;
  U32(stts, 0); U32(stts, 1);
  U32(stts, 2); U32(stts, 1000);

  Bytes stsc;
  U32(stsc, 0); U32(stsc, 2);
  U32(stsc, 1); U32(stsc, 1); U32(stsc, 1);
  U32(stsc, 2); U32(stsc, 1); U32(stsc, 2);

  Bytes stsz;
  U32(stsz, 0); U32(stsz, 0); U32(stsz, 2);
  U32(stsz, static_cast<uint32_t>(frames.first_sample.size()));
  U32(stsz, static_cast<uint32_t>(frames.second_sample.size()));

  Bytes stco;
  U32(stco, 0); U32(stco, 2);
  U32(stco, sample_offset);
  U32(stco, sample_offset +
                  static_cast<uint32_t>(frames.first_sample.size()));

  Bytes stss;
  U32(stss, 0); U32(stss, 2);
  U32(stss, 1); U32(stss, 2);

  Bytes stbl;
  Box(stbl, "stsd", stsd);
  Box(stbl, "stts", stts);
  Box(stbl, "stsc", stsc);
  Box(stbl, "stsz", stsz);
  Box(stbl, "stco", stco);
  Box(stbl, "stss", stss);

  Bytes minf;
  Box(minf, "vmhd", vmhd);
  Box(minf, "dinf", dinf);
  Box(minf, "stbl", stbl);

  Bytes mdia;
  Box(mdia, "mdhd", mdhd);
  Box(mdia, "hdlr", hdlr);
  Box(mdia, "minf", minf);

  Bytes trak;
  Box(trak, "tkhd", tkhd);
  Box(trak, "mdia", mdia);

  Bytes moov_body;
  Box(moov_body, "mvhd", mvhd);
  Box(moov_body, "trak", trak);
  Bytes moov;
  Box(moov, "moov", moov_body);
  return moov;
}

Bytes MakeAnimation(const EncodedFrames& frames, uint16_t second_width,
                    uint16_t second_height, const Bytes& second_sample) {
  Bytes ftyp_body;
  FourCC(ftyp_body, "avis"); U32(ftyp_body, 0);
  FourCC(ftyp_body, "avif"); FourCC(ftyp_body, "avis");
  FourCC(ftyp_body, "mif1"); FourCC(ftyp_body, "miaf");
  Bytes file;
  Box(file, "ftyp", ftyp_body);

  Bytes moov = MakeMoov(frames, second_width, second_height, 0);
  const uint32_t sample_offset =
      static_cast<uint32_t>(file.size() + moov.size() + 8);
  moov = MakeMoov(frames, second_width, second_height, sample_offset);
  file.insert(file.end(), moov.begin(), moov.end());

  Bytes samples = frames.first_sample;
  samples.insert(samples.end(), second_sample.begin(), second_sample.end());
  Box(file, "mdat", samples);
  return file;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0) return 0;

  static const EncodedFrames frames = MakeFrames();
  if (!frames.first_sample.empty() && !frames.second_sample.empty() &&
      !frames.first_config.empty() && !frames.second_config.empty()) {
    // First exercise the decodable two-sample sequence: its later AV1 sample
    // is coded at 4x4, while the track establishes a 2x2 first frame.
    try {
      Bytes animation = MakeAnimation(frames, 4, 4, frames.second_sample);
      std::vector<cv::Mat> decoded;
      cv::imdecodemulti(animation, cv::IMREAD_UNCHANGED, decoded);
    } catch (const cv::Exception&) {
    }

    // Independently vary the later sample's declared dimensions and bytes.
    // The two dimension bytes retain their entire 0..255 input range.
    Bytes second_sample = frames.second_sample;
    if (size > 5 && !second_sample.empty() && (data[3] & 3) == 0)
      second_sample[data[4] % second_sample.size()] ^= data[5];
    try {
      Bytes animation = MakeAnimation(
          frames, data[0], size > 1 ? data[1] : 0, second_sample);
      std::vector<cv::Mat> decoded;
      cv::imdecodemulti(animation, cv::IMREAD_UNCHANGED, decoded);
    } catch (const cv::Exception&) {
    }
  }

  // Preserve the seed's unprefixed, byte-for-byte image input. RGB decoding
  // takes the distinct setRGB option path before PNG header parsing.
  const std::string image_string(reinterpret_cast<const char*>(data), size);
  std::vector<uchar> raw_data(image_string.size());
  const char* ptr = image_string.data();
  std::copy(ptr, ptr + image_string.size(), raw_data.data());
  try {
    cv::Mat image = cv::imdecode(raw_data, cv::IMREAD_COLOR_RGB);
    (void)image;
  } catch (const cv::Exception&) {
  }
  return 0;
}