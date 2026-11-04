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

uint32_t ReadU32(const Bytes& in, size_t pos) {
  return (uint32_t(in[pos]) << 24) | (uint32_t(in[pos + 1]) << 16) |
         (uint32_t(in[pos + 2]) << 8) | uint32_t(in[pos + 3]);
}

void Append(Bytes& out, const Bytes& part) {
  out.insert(out.end(), part.begin(), part.end());
}

void FourCC(Bytes& out, const char* type) {
  out.insert(out.end(), type, type + 4);
}

Bytes Box(const char* type, const Bytes& contents) {
  Bytes out;
  U32(out, static_cast<uint32_t>(contents.size() + 8));
  FourCC(out, type);
  Append(out, contents);
  return out;
}

Bytes FullBox(const char* type, uint32_t version_flags,
              const Bytes& contents) {
  Bytes body;
  U32(body, version_flags);
  Append(body, contents);
  return Box(type, body);
}

void Zeros(Bytes& out, size_t count) {
  out.insert(out.end(), count, 0);
}

void Matrix(Bytes& out) {
  U32(out, 0x00010000);
  U32(out, 0);
  U32(out, 0);
  U32(out, 0);
  U32(out, 0x00010000);
  U32(out, 0);
  U32(out, 0);
  U32(out, 0);
  U32(out, 0x40000000);
}

// The still-image encoders provide real AV1 samples and configuration boxes.
// Only top-level mdat is used as a sample; an image with an unexpected layout
// is rejected rather than interpreted as a sample.
bool ExtractSample(const Bytes& file, Bytes& sample) {
  for (size_t p = 0; p + 8 <= file.size();) {
    const uint32_t length = ReadU32(file, p);
    if (length < 8 || length > file.size() - p) return false;
    if (file[p + 4] == 'm' && file[p + 5] == 'd' &&
        file[p + 6] == 'a' && file[p + 7] == 't') {
      sample.assign(file.begin() + p + 8, file.begin() + p + length);
      return !sample.empty();
    }
    p += length;
  }
  return false;
}

bool ExtractAv1C(const Bytes& file, Bytes& configuration) {
  for (size_t p = 4; p + 4 <= file.size(); ++p) {
    if (file[p] != 'a' || file[p + 1] != 'v' ||
        file[p + 2] != '1' || file[p + 3] != 'C') {
      continue;
    }
    const uint32_t length = ReadU32(file, p - 4);
    if (length >= 12 && length <= file.size() - (p - 4)) {
      configuration.assign(file.begin() + p - 4,
                           file.begin() + p - 4 + length);
      return true;
    }
  }
  return false;
}

struct Still {
  Bytes file;
  Bytes sample;
  Bytes av1c;
};

Still EncodeStill(int side) {
  Still still;
  try {
    cv::Mat pixels(side, side, CV_8UC3, cv::Scalar(32, 96, 160));
    if (!cv::imencode(".avif", pixels, still.file) ||
        !ExtractSample(still.file, still.sample) ||
        !ExtractAv1C(still.file, still.av1c)) {
      return {};
    }
  } catch (const cv::Exception&) {
    return {};
  }
  return still;
}

Bytes SampleEntry(uint16_t width, uint16_t height, const Bytes& av1c) {
  Bytes entry;
  Zeros(entry, 6);
  U16(entry, 1);  // data_reference_index
  Zeros(entry, 16);
  U16(entry, width);
  U16(entry, height);
  U32(entry, 0x00480000);
  U32(entry, 0x00480000);
  U32(entry, 0);
  U16(entry, 1);
  Zeros(entry, 32);
  U16(entry, 24);
  U16(entry, 0xffff);
  Append(entry, av1c);
  return Box("av01", entry);
}

Bytes Movie(const Still& first, const Still& second,
            uint16_t second_width, uint16_t second_height,
            uint32_t first_offset, uint32_t second_offset,
            uint32_t second_sample_size) {
  Bytes mvhd;
  Zeros(mvhd, 8);  // creation and modification times
  U32(mvhd, 1000);
  U32(mvhd, 2000);
  U32(mvhd, 0x00010000);
  U16(mvhd, 0x0100);
  Zeros(mvhd, 10);
  Matrix(mvhd);
  Zeros(mvhd, 24);
  U32(mvhd, 2);

  Bytes tkhd;
  Zeros(tkhd, 8);
  U32(tkhd, 1);  // track ID
  U32(tkhd, 0);
  U32(tkhd, 2000);
  Zeros(tkhd, 8);
  U16(tkhd, 0);
  U16(tkhd, 0);
  U16(tkhd, 0);
  U16(tkhd, 0);
  Matrix(tkhd);
  U32(tkhd, 4 << 16);
  U32(tkhd, 4 << 16);

  Bytes mdhd;
  Zeros(mdhd, 8);
  U32(mdhd, 1000);
  U32(mdhd, 2000);
  U16(mdhd, 0x55c4);  // und
  U16(mdhd, 0);

  Bytes hdlr;
  U32(hdlr, 0);
  FourCC(hdlr, "pict");
  Zeros(hdlr, 12);
  hdlr.push_back(0);

  Bytes vmhd;
  Zeros(vmhd, 8);

  Bytes url = FullBox("url ", 1, {});
  Bytes dref;
  U32(dref, 1);
  Append(dref, url);

  Bytes stsd;
  U32(stsd, 2);
  Append(stsd, SampleEntry(4, 4, first.av1c));
  Append(stsd, SampleEntry(second_width, second_height, second.av1c));

  Bytes stts;
  U32(stts, 1);
  U32(stts, 2);
  U32(stts, 1000);

  Bytes stsc;
  U32(stsc, 2);
  U32(stsc, 1);
  U32(stsc, 1);
  U32(stsc, 1);
  U32(stsc, 2);
  U32(stsc, 1);
  U32(stsc, 2);

  Bytes stsz;
  U32(stsz, 0);
  U32(stsz, 2);
  U32(stsz, static_cast<uint32_t>(first.sample.size()));
  U32(stsz, second_sample_size);

  Bytes stco;
  U32(stco, 2);
  U32(stco, first_offset);
  U32(stco, second_offset);

  Bytes stss;
  U32(stss, 2);
  U32(stss, 1);
  U32(stss, 2);

  Bytes stbl;
  Append(stbl, FullBox("stsd", 0, stsd));
  Append(stbl, FullBox("stts", 0, stts));
  Append(stbl, FullBox("stsc", 0, stsc));
  Append(stbl, FullBox("stsz", 0, stsz));
  Append(stbl, FullBox("stco", 0, stco));
  Append(stbl, FullBox("stss", 0, stss));

  Bytes minf;
  Append(minf, FullBox("vmhd", 1, vmhd));
  Append(minf, Box("dinf", FullBox("dref", 0, dref)));
  Append(minf, Box("stbl", stbl));

  Bytes mdia;
  Append(mdia, FullBox("mdhd", 0, mdhd));
  Append(mdia, FullBox("hdlr", 0, hdlr));
  Append(mdia, Box("minf", minf));

  Bytes trak;
  Append(trak, FullBox("tkhd", 7, tkhd));
  Append(trak, Box("mdia", mdia));

  Bytes moov;
  Append(moov, FullBox("mvhd", 0, mvhd));
  Append(moov, Box("trak", trak));
  return Box("moov", moov);
}

Bytes AnimatedAvif(const uint8_t* data, size_t size,
                   const Still& first, const Still& second) {
  if (first.file.size() < 16 || first.sample.empty() ||
      second.sample.empty()) {
    return {};
  }

  // Preserve the encoder's valid primary item and its absolute item offsets.
  // Change its major brand to the image-sequence brand, then add a two-sample
  // track. The first coded sample is 4x4; the second is normally 8x8.
  Bytes file = first.file;
  if (file[4] != 'f' || file[5] != 't' ||
      file[6] != 'y' || file[7] != 'p') {
    return {};
  }
  file[8] = 'a';
  file[9] = 'v';
  file[10] = 'i';
  file[11] = 's';

  uint16_t second_width = 8;
  uint16_t second_height = 8;
  Bytes second_sample = second.sample;

  // The seed's PNG length byte at offset 8 is zero, giving a decodable
  // sequence immediately. Mutations can select the entire 16-bit range of
  // advertised second-frame dimensions, without clamping either field.
  if (size >= 14 && (data[8] & 1)) {
    second_width = (uint16_t(data[10]) << 8) | data[11];
    second_height = (uint16_t(data[12]) << 8) | data[13];
  }

  // A separate mutation route replaces the second coded sample outright.
  if (size > 16 && (data[9] & 1)) {
    second_sample.assign(data + 14, data + size);
  }

  Bytes moov = Movie(first, second, second_width, second_height, 0, 0,
                     static_cast<uint32_t>(second_sample.size()));
  const size_t offset = file.size() + moov.size() + 8;
  if (offset + first.sample.size() + second_sample.size() > 1u << 20) {
    return {};
  }

  moov = Movie(first, second, second_width, second_height,
               static_cast<uint32_t>(offset),
               static_cast<uint32_t>(offset + first.sample.size()),
               static_cast<uint32_t>(second_sample.size()));
  Append(file, moov);

  Bytes samples = first.sample;
  Append(samples, second_sample);
  Append(file, Box("mdat", samples));
  return file;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0 || size > (1u << 20)) return 0;

  static const Still first = EncodeStill(4);
  static const Still second = EncodeStill(8);

  if (!first.sample.empty() && !second.sample.empty()) {
    Bytes animation = AnimatedAvif(data, size, first, second);
    if (!animation.empty()) {
      try {
        std::vector<cv::Mat> frames;
        cv::imdecodemulti(animation, cv::IMREAD_UNCHANGED, frames);
      } catch (const cv::Exception&) {
      }
    }
  }

  // Keep the recorded PNG seed's bytes intact for the original in-memory
  // decode route; do not consume a prefix or re-encode the input.
  const std::string image_string(reinterpret_cast<const char*>(data), size);
  Bytes raw_data(image_string.size());
  std::copy(image_string.data(),
            image_string.data() + image_string.size(), raw_data.data());
  try {
    cv::Mat image = cv::imdecode(raw_data, cv::IMREAD_UNCHANGED);
    (void)image;
  } catch (const cv::Exception&) {
  }
  return 0;
}