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

uint32_t Read32(const Bytes& bytes, size_t pos) {
  return (uint32_t(bytes[pos]) << 24) | (uint32_t(bytes[pos + 1]) << 16) |
         (uint32_t(bytes[pos + 2]) << 8) | uint32_t(bytes[pos + 3]);
}

Bytes Box(const char type[5], const Bytes& contents) {
  Bytes out;
  Put32(out, static_cast<uint32_t>(contents.size() + 8));
  out.insert(out.end(), type, type + 4);
  out.insert(out.end(), contents.begin(), contents.end());
  return out;
}

void AddBox(Bytes& parent, const char type[5], const Bytes& contents) {
  Bytes box = Box(type, contents);
  parent.insert(parent.end(), box.begin(), box.end());
}

void Matrix(Bytes& out) {
  const uint32_t values[] = {
      0x00010000, 0, 0, 0, 0x00010000, 0, 0, 0, 0x40000000};
  for (uint32_t value : values) Put32(out, value);
}

// Obtain actual AV1 samples and codec configuration from OpenCV's encoder;
// the animated BMFF container below is assembled by this harness.
bool ExtractMdat(const Bytes& encoded, Bytes& sample) {
  for (size_t pos = 0; pos + 8 <= encoded.size();) {
    uint32_t length = Read32(encoded, pos);
    if (length < 8 || length > encoded.size() - pos) return false;
    if (std::memcmp(encoded.data() + pos + 4, "mdat", 4) == 0) {
      sample.assign(encoded.begin() + pos + 8,
                    encoded.begin() + pos + length);
      return !sample.empty();
    }
    pos += length;
  }
  return false;
}

bool ExtractAv1C(const Bytes& encoded, Bytes& config) {
  for (size_t pos = 4; pos + 4 <= encoded.size(); ++pos) {
    if (std::memcmp(encoded.data() + pos, "av1C", 4) != 0) continue;
    uint32_t length = Read32(encoded, pos - 4);
    if (length < 12 || length > encoded.size() - (pos - 4)) continue;
    config.assign(encoded.begin() + pos + 4,
                  encoded.begin() + pos - 4 + length);
    return true;
  }
  return false;
}

Bytes MakeMoov(const Bytes& config, uint32_t first_size,
               uint32_t second_size, uint32_t sample_offset) {
  Bytes moov, mvhd;
  Put32(mvhd, 0);  // version and flags
  Put32(mvhd, 0);  // creation
  Put32(mvhd, 0);  // modification
  Put32(mvhd, 1000);
  Put32(mvhd, 2000);
  Put32(mvhd, 0x00010000);
  Put16(mvhd, 0x0100);
  Put16(mvhd, 0);
  Put32(mvhd, 0);
  Put32(mvhd, 0);
  Matrix(mvhd);
  for (int i = 0; i < 6; ++i) Put32(mvhd, 0);
  Put32(mvhd, 2);
  AddBox(moov, "mvhd", mvhd);

  Bytes trak, tkhd;
  Put32(tkhd, 7);  // enabled, in movie, in preview
  Put32(tkhd, 0);
  Put32(tkhd, 0);
  Put32(tkhd, 1);
  Put32(tkhd, 0);
  Put32(tkhd, 2000);
  Put32(tkhd, 0);
  Put32(tkhd, 0);
  Put16(tkhd, 0);
  Put16(tkhd, 0);
  Put16(tkhd, 0);
  Put16(tkhd, 0);
  Matrix(tkhd);
  Put32(tkhd, 2 << 16);
  Put32(tkhd, 2 << 16);
  AddBox(trak, "tkhd", tkhd);

  Bytes mdia, mdhd;
  Put32(mdhd, 0);
  Put32(mdhd, 0);
  Put32(mdhd, 0);
  Put32(mdhd, 1000);
  Put32(mdhd, 2000);
  Put16(mdhd, 0x55c4);  // "und"
  Put16(mdhd, 0);
  AddBox(mdia, "mdhd", mdhd);

  Bytes hdlr;
  Put32(hdlr, 0);
  Put32(hdlr, 0);
  hdlr.insert(hdlr.end(), {'p', 'i', 'c', 't'});
  Put32(hdlr, 0);
  Put32(hdlr, 0);
  Put32(hdlr, 0);
  hdlr.push_back(0);
  AddBox(mdia, "hdlr", hdlr);

  Bytes minf, vmhd;
  Put32(vmhd, 1);
  Put16(vmhd, 0);
  Put16(vmhd, 0);
  Put16(vmhd, 0);
  Put16(vmhd, 0);
  AddBox(minf, "vmhd", vmhd);

  Bytes dinf, dref;
  Put32(dref, 0);
  Put32(dref, 1);
  Bytes url;
  Put32(url, 1);  // self-contained data reference
  AddBox(dref, "url ", url);
  AddBox(dinf, "dref", dref);
  AddBox(minf, "dinf", dinf);

  Bytes stbl, stsd, av01;
  Put32(stsd, 0);
  Put32(stsd, 1);
  av01.insert(av01.end(), 6, 0);
  Put16(av01, 1);  // data-reference index
  for (int i = 0; i < 4; ++i) Put32(av01, 0);
  Put16(av01, 2);  // sample-description dimensions describe frame one
  Put16(av01, 2);
  Put32(av01, 0x00480000);
  Put32(av01, 0x00480000);
  Put32(av01, 0);
  Put16(av01, 1);
  av01.insert(av01.end(), 32, 0);
  Put16(av01, 24);
  Put16(av01, 0xffff);
  AddBox(av01, "av1C", config);

  Bytes colr;
  colr.insert(colr.end(), {'n', 'c', 'l', 'x'});
  Put16(colr, 1);
  Put16(colr, 13);
  Put16(colr, 1);
  colr.push_back(0x80);
  AddBox(av01, "colr", colr);
  AddBox(stsd, "av01", av01);
  AddBox(stbl, "stsd", stsd);

  Bytes stts;
  Put32(stts, 0);
  Put32(stts, 1);
  Put32(stts, 2);
  Put32(stts, 1000);
  AddBox(stbl, "stts", stts);

  Bytes stsc;
  Put32(stsc, 0);
  Put32(stsc, 1);
  Put32(stsc, 1);
  Put32(stsc, 2);
  Put32(stsc, 1);
  AddBox(stbl, "stsc", stsc);

  Bytes stsz;
  Put32(stsz, 0);
  Put32(stsz, 0);
  Put32(stsz, 2);
  Put32(stsz, first_size);
  Put32(stsz, second_size);
  AddBox(stbl, "stsz", stsz);

  Bytes stco;
  Put32(stco, 0);
  Put32(stco, 1);
  Put32(stco, sample_offset);
  AddBox(stbl, "stco", stco);

  Bytes stss;
  Put32(stss, 0);
  Put32(stss, 2);
  Put32(stss, 1);
  Put32(stss, 2);
  AddBox(stbl, "stss", stss);

  AddBox(minf, "stbl", stbl);
  AddBox(mdia, "minf", minf);
  AddBox(trak, "mdia", mdia);
  AddBox(moov, "trak", trak);
  return Box("moov", moov);
}

Bytes MakeSequence(const Bytes& config, const Bytes& first,
                   const Bytes& second) {
  Bytes ftyp;
  ftyp.insert(ftyp.end(), {'a', 'v', 'i', 's'});
  Put32(ftyp, 0);
  ftyp.insert(ftyp.end(), {'a', 'v', 'i', 's', 'a', 'v', 'i', 'f',
                           'm', 'i', 'f', '1', 'm', 'i', 'a', 'f'});
  Bytes file = Box("ftyp", ftyp);

  Bytes moov = MakeMoov(config, static_cast<uint32_t>(first.size()),
                        static_cast<uint32_t>(second.size()), 0);
  uint32_t offset = static_cast<uint32_t>(file.size() + moov.size() + 8);
  moov = MakeMoov(config, static_cast<uint32_t>(first.size()),
                  static_cast<uint32_t>(second.size()), offset);
  file.insert(file.end(), moov.begin(), moov.end());

  Bytes mdat = first;
  mdat.insert(mdat.end(), second.begin(), second.end());
  AddBox(file, "mdat", mdat);
  return file;
}

struct FirstFrame {
  Bytes sample;
  Bytes config;
};

const FirstFrame& EncodedFirstFrame() {
  static const FirstFrame first = [] {
    FirstFrame result;
    try {
      cv::Mat image(2, 2, CV_8UC3, cv::Scalar(20, 90, 170));
      Bytes encoded;
      if (cv::imencode(".avif", image, encoded)) {
        ExtractMdat(encoded, result.sample);
        ExtractAv1C(encoded, result.config);
      }
    } catch (const cv::Exception&) {
    }
    return result;
  }();
  return first;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0) return 0;

  // The first two fuzz bytes select the second frame's *coded* dimensions.
  // Neither dimension is reduced to a small set of supposedly safe values.
  const int width = 1 + data[0];
  const int height = 1 + (size > 1 ? data[1] : 0);
  const uchar blue = size > 2 ? data[2] : 0;
  const uchar green = size > 3 ? data[3] : 0;
  const uchar red = size > 4 ? data[4] : 0;

  const FirstFrame& first = EncodedFirstFrame();
  if (!first.sample.empty() && !first.config.empty()) {
    try {
      cv::Mat later(height, width, CV_8UC3,
                    cv::Scalar(blue, green, red));
      Bytes encoded, second;
      if (cv::imencode(".avif", later, encoded) &&
          ExtractMdat(encoded, second)) {
        // Also allow mutations of the later frame's encoded sample, while
        // leaving the recorded PNG seed's generated sample intact.
        if (size > 6 && (data[5] & 1) && !second.empty())
          second.back() ^= data[6];

        Bytes sequence = MakeSequence(first.config, first.sample, second);
        std::vector<cv::Mat> frames;
        cv::imdecodemulti(sequence, cv::IMREAD_UNCHANGED, frames);
      }
    } catch (const cv::Exception&) {
    }
  }

  // Preserve the recorded input as image bytes for the original API route.
  // The animated-AVIF route above runs first, even on the crashing seed.
  const std::string image_string(reinterpret_cast<const char*>(data), size);
  std::vector<uchar> raw_data(image_string.size());
  const char* ptr = image_string.data();
  std::copy(ptr, ptr + image_string.size(), raw_data.data());
  try {
    cv::Mat image = cv::imdecode(raw_data, cv::IMREAD_UNCHANGED);
  } catch (const cv::Exception&) {
  }
  return 0;
}