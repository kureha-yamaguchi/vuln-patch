#include <cstddef>
#include <cstdint>
#include <opencv2/opencv.hpp>
#include <fuzzer/FuzzedDataProvider.h>

#include <algorithm>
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

void Patch32(Bytes& out, size_t pos, uint32_t value) {
  out[pos] = static_cast<uchar>(value >> 24);
  out[pos + 1] = static_cast<uchar>(value >> 16);
  out[pos + 2] = static_cast<uchar>(value >> 8);
  out[pos + 3] = static_cast<uchar>(value);
}

void FourCC(Bytes& out, const char* name) {
  for (int i = 0; i < 4; ++i) out.push_back(static_cast<uchar>(name[i]));
}

size_t BeginBox(Bytes& out, const char* name) {
  const size_t pos = out.size();
  U32(out, 0);
  FourCC(out, name);
  return pos;
}

void EndBox(Bytes& out, size_t pos) {
  Patch32(out, pos, static_cast<uint32_t>(out.size() - pos));
}

uint32_t Read32(const Bytes& bytes, size_t pos) {
  return (uint32_t(bytes[pos]) << 24) | (uint32_t(bytes[pos + 1]) << 16) |
         (uint32_t(bytes[pos + 2]) << 8) | uint32_t(bytes[pos + 3]);
}

bool FindMdat(const Bytes& file, Bytes& sample) {
  for (size_t pos = 0; pos + 8 <= file.size();) {
    const uint32_t length = Read32(file, pos);
    if (length < 8 || length > file.size() - pos) return false;
    if (file[pos + 4] == 'm' && file[pos + 5] == 'd' &&
        file[pos + 6] == 'a' && file[pos + 7] == 't') {
      sample.assign(file.begin() + pos + 8, file.begin() + pos + length);
      return !sample.empty();
    }
    pos += length;
  }
  return false;
}

bool FindAv1C(const Bytes& file, Bytes& configuration) {
  // The still-image encoder places av1C in the item-property boxes. Validate
  // its box length rather than treating an occurrence in the AV1 data as one.
  for (size_t pos = 0; pos + 12 <= file.size(); ++pos) {
    if (file[pos + 4] != 'a' || file[pos + 5] != 'v' ||
        file[pos + 6] != '1' || file[pos + 7] != 'C')
      continue;
    const uint32_t length = Read32(file, pos);
    if (length < 12 || length > file.size() - pos) continue;
    if (file[pos + 8] != 0x81) continue;
    configuration.assign(file.begin() + pos, file.begin() + pos + length);
    return true;
  }
  return false;
}

struct EncodedFrames {
  Bytes first;
  Bytes second;
  Bytes av1c;
  bool available = false;

  EncodedFrames() {
    try {
      Bytes still1, still2;
      cv::Mat image1(1, 1, CV_8UC3, cv::Scalar(32, 64, 96));
      cv::Mat image2(2, 2, CV_8UC3, cv::Scalar(96, 64, 32));
      available =
          cv::imencode(".avif", image1, still1) &&
          cv::imencode(".avif", image2, still2) &&
          FindMdat(still1, first) && FindMdat(still2, second) &&
          FindAv1C(still1, av1c);
    } catch (const cv::Exception&) {
      available = false;
    }
  }
};

void FullBox(Bytes& out, uint32_t version_and_flags) {
  U32(out, version_and_flags);
}

Bytes MakeSequence(const EncodedFrames& frames, const uint8_t* data,
                   size_t size) {
  Bytes file;
  file.reserve(1024 + frames.first.size() + frames.second.size());

  size_t box = BeginBox(file, "ftyp");
  FourCC(file, "avis");
  U32(file, 0);
  FourCC(file, "avis");
  FourCC(file, "avif");
  FourCC(file, "mif1");
  FourCC(file, "miaf");
  FourCC(file, "iso8");
  EndBox(file, box);

  const size_t moov = BeginBox(file, "moov");
  box = BeginBox(file, "mvhd");
  FullBox(file, 0);
  U32(file, 0);
  U32(file, 0);
  U32(file, 1000);
  U32(file, 2000);
  U32(file, 0x00010000);
  U16(file, 0x0100);
  U16(file, 0);
  U32(file, 0);
  U32(file, 0);
  const uint32_t matrix[] = {0x00010000, 0, 0, 0, 0x00010000,
                             0,          0, 0, 0x40000000};
  for (uint32_t value : matrix) U32(file, value);
  for (int i = 0; i < 6; ++i) U32(file, 0);
  U32(file, 2);
  EndBox(file, box);

  const size_t trak = BeginBox(file, "trak");
  box = BeginBox(file, "tkhd");
  FullBox(file, 7);
  U32(file, 0);
  U32(file, 0);
  U32(file, 1);
  U32(file, 0);
  U32(file, 2000);
  U32(file, 0);
  U32(file, 0);
  U16(file, 0);
  U16(file, 0);
  U16(file, 0);
  U16(file, 0);
  for (uint32_t value : matrix) U32(file, value);
  U32(file, 0x00010000);
  U32(file, 0x00010000);
  EndBox(file, box);

  const size_t mdia = BeginBox(file, "mdia");
  box = BeginBox(file, "mdhd");
  FullBox(file, 0);
  U32(file, 0);
  U32(file, 0);
  U32(file, 1000);
  U32(file, 2000);
  U16(file, 0x55c4);
  U16(file, 0);
  EndBox(file, box);

  box = BeginBox(file, "hdlr");
  FullBox(file, 0);
  U32(file, 0);
  FourCC(file, "pict");
  U32(file, 0);
  U32(file, 0);
  U32(file, 0);
  file.push_back(0);
  EndBox(file, box);

  const size_t minf = BeginBox(file, "minf");
  box = BeginBox(file, "vmhd");
  FullBox(file, 1);
  for (int i = 0; i < 4; ++i) U16(file, 0);
  EndBox(file, box);

  const size_t dinf = BeginBox(file, "dinf");
  const size_t dref = BeginBox(file, "dref");
  FullBox(file, 0);
  U32(file, 1);
  box = BeginBox(file, "url ");
  FullBox(file, 1);
  EndBox(file, box);
  EndBox(file, dref);
  EndBox(file, dinf);

  const size_t stbl = BeginBox(file, "stbl");
  const size_t stsd = BeginBox(file, "stsd");
  FullBox(file, 0);
  U32(file, 1);
  const size_t av01 = BeginBox(file, "av01");
  for (int i = 0; i < 6; ++i) file.push_back(0);
  U16(file, 1);
  U16(file, 0);
  U16(file, 0);
  for (int i = 0; i < 3; ++i) U32(file, 0);
  U16(file, 1);
  U16(file, 1);
  U32(file, 0x00480000);
  U32(file, 0x00480000);
  U32(file, 0);
  U16(file, 1);
  for (int i = 0; i < 32; ++i) file.push_back(0);
  U16(file, 0x0018);
  U16(file, 0xffff);
  file.insert(file.end(), frames.av1c.begin(), frames.av1c.end());
  EndBox(file, av01);
  EndBox(file, stsd);

  box = BeginBox(file, "stts");
  FullBox(file, 0);
  U32(file, 1);
  U32(file, 2);
  U32(file, 1000);
  EndBox(file, box);

  box = BeginBox(file, "stsc");
  FullBox(file, 0);
  U32(file, 1);
  U32(file, 1);
  U32(file, 2);
  U32(file, 1);
  EndBox(file, box);

  box = BeginBox(file, "stsz");
  FullBox(file, 0);
  U32(file, 0);
  U32(file, 2);
  U32(file, static_cast<uint32_t>(frames.first.size()));
  U32(file, static_cast<uint32_t>(frames.second.size()));
  EndBox(file, box);

  box = BeginBox(file, "stco");
  FullBox(file, 0);
  U32(file, 1);
  const size_t chunk_offset = file.size();
  U32(file, 0);
  EndBox(file, box);

  EndBox(file, stbl);
  EndBox(file, minf);
  EndBox(file, mdia);
  EndBox(file, trak);
  EndBox(file, moov);

  const size_t mdat = BeginBox(file, "mdat");
  Patch32(file, chunk_offset, static_cast<uint32_t>(file.size()));
  file.insert(file.end(), frames.first.begin(), frames.first.end());

  // Keep the independently encoded, larger second frame decodable for the
  // initial seed. Mutations can also perturb its coded sample directly.
  Bytes second = frames.second;
  if (size >= 3 && data[0] == 0 && !second.empty()) {
    const size_t index = (size_t(data[1]) << 8 | data[2]) % second.size();
    second[index] ^= size > 3 ? data[3] : 1;
  }
  file.insert(file.end(), second.begin(), second.end());
  EndBox(file, mdat);
  return file;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0 || size > 65536) return 0;

  static const EncodedFrames frames;
  if (frames.available) {
    try {
      const Bytes animated = MakeSequence(frames, data, size);
      std::vector<cv::Mat> decoded;
      cv::imdecodemulti(animated, cv::IMREAD_UNCHANGED, decoded);
    } catch (const cv::Exception&) {
    }
  }

  // Preserve the seed's bytes unchanged at the original in-memory decode
  // entry point, after exercising the animated-AVIF route.
  const std::string image_string(reinterpret_cast<const char*>(data), size);
  Bytes raw_data(image_string.size());
  std::copy(image_string.begin(), image_string.end(), raw_data.begin());
  try {
    cv::Mat image = cv::imdecode(raw_data, cv::IMREAD_UNCHANGED);
    (void)image;
  } catch (const cv::Exception&) {
  }
  return 0;
}