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

uint32_t ReadU32(const Bytes& in, size_t offset) {
  return (uint32_t(in[offset]) << 24) | (uint32_t(in[offset + 1]) << 16) |
         (uint32_t(in[offset + 2]) << 8) | uint32_t(in[offset + 3]);
}

void FourCC(Bytes& out, const char* name) {
  out.insert(out.end(), name, name + 4);
}

void Box(Bytes& out, const char* name, const Bytes& payload) {
  U32(out, static_cast<uint32_t>(payload.size() + 8));
  FourCC(out, name);
  out.insert(out.end(), payload.begin(), payload.end());
}

Bytes FullBox() {
  return Bytes(4, 0);  // version and flags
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

struct Still {
  Bytes file;
  Bytes sample;
  Bytes av1c;
  uint32_t sample_offset = 0;
  bool ready = false;
};

Still EncodeStill(int width, int height) {
  Still result;
  try {
    cv::Mat image;
    image.create(height, width, CV_8UC3);
    for (int y = 0; y < height; ++y) {
      uchar* row = image.ptr(y);
      for (int x = 0; x < width; ++x) {
        row[3 * x] = static_cast<uchar>(x * 17 + y);
        row[3 * x + 1] = static_cast<uchar>(y * 29 + x);
        row[3 * x + 2] = static_cast<uchar>(x + y * 13);
      }
    }
    if (!cv::imencode(".avif", image, result.file))
      return result;
  } catch (const cv::Exception&) {
    return result;
  }

  // The still image supplies a real AV1 sample and its codec configuration.
  for (size_t pos = 0; pos + 8 <= result.file.size();) {
    const uint32_t length = ReadU32(result.file, pos);
    if (length < 8 || length > result.file.size() - pos)
      return result;
    if (result.file[pos + 4] == 'm' && result.file[pos + 5] == 'd' &&
        result.file[pos + 6] == 'a' && result.file[pos + 7] == 't') {
      result.sample_offset = static_cast<uint32_t>(pos + 8);
      result.sample.assign(result.file.begin() + pos + 8,
                           result.file.begin() + pos + length);
    }
    pos += length;
  }

  for (size_t pos = 4; pos + 4 <= result.file.size(); ++pos) {
    if (result.file[pos] != 'a' || result.file[pos + 1] != 'v' ||
        result.file[pos + 2] != '1' || result.file[pos + 3] != 'C')
      continue;
    const uint32_t length = ReadU32(result.file, pos - 4);
    if (length >= 12 && length <= result.file.size() - (pos - 4)) {
      result.av1c.assign(result.file.begin() + pos - 4,
                         result.file.begin() + pos - 4 + length);
      break;
    }
  }

  result.ready = !result.sample.empty() && !result.av1c.empty();
  return result;
}

Bytes SampleEntry(const Bytes& av1c, uint16_t width, uint16_t height) {
  Bytes entry(6, 0);
  U16(entry, 1);  // data_reference_index
  entry.insert(entry.end(), 16, 0);
  U16(entry, width);
  U16(entry, height);
  U32(entry, 0x00480000);
  U32(entry, 0x00480000);
  U32(entry, 0);
  U16(entry, 1);
  entry.insert(entry.end(), 32, 0);
  U16(entry, 24);
  U16(entry, 0xffff);
  entry.insert(entry.end(), av1c.begin(), av1c.end());

  Bytes boxed;
  Box(boxed, "av01", entry);
  return boxed;
}

Bytes MakeMoov(const Still& first, const Still& second,
               uint16_t later_width, uint16_t later_height,
               uint32_t second_offset, bool use_second_description) {
  Bytes stbl;

  Bytes stsd = FullBox();
  U32(stsd, 2);
  Bytes first_entry = SampleEntry(first.av1c, 2, 2);
  Bytes second_entry =
      SampleEntry(second.av1c, later_width, later_height);
  stsd.insert(stsd.end(), first_entry.begin(), first_entry.end());
  stsd.insert(stsd.end(), second_entry.begin(), second_entry.end());
  Box(stbl, "stsd", stsd);

  Bytes stts = FullBox();
  U32(stts, 1);
  U32(stts, 2);
  U32(stts, 1000);
  Box(stbl, "stts", stts);

  Bytes stsc = FullBox();
  U32(stsc, use_second_description ? 2 : 1);
  U32(stsc, 1);
  U32(stsc, 1);
  U32(stsc, 1);
  if (use_second_description) {
    U32(stsc, 2);
    U32(stsc, 1);
    U32(stsc, 2);
  }
  Box(stbl, "stsc", stsc);

  Bytes stsz = FullBox();
  U32(stsz, 0);
  U32(stsz, 2);
  U32(stsz, static_cast<uint32_t>(first.sample.size()));
  U32(stsz, static_cast<uint32_t>(second.sample.size()));
  Box(stbl, "stsz", stsz);

  Bytes stco = FullBox();
  U32(stco, 2);
  U32(stco, first.sample_offset);
  U32(stco, second_offset);
  Box(stbl, "stco", stco);

  Bytes stss = FullBox();
  U32(stss, 2);
  U32(stss, 1);
  U32(stss, 2);
  Box(stbl, "stss", stss);

  Bytes minf;
  Bytes vmhd = FullBox();
  vmhd[3] = 1;
  vmhd.insert(vmhd.end(), 8, 0);
  Box(minf, "vmhd", vmhd);

  Bytes dinf;
  Bytes dref = FullBox();
  U32(dref, 1);
  Bytes url = FullBox();
  url[3] = 1;  // data is in this file
  Box(dref, "url ", url);
  Box(dinf, "dref", dref);
  Box(minf, "dinf", dinf);
  Box(minf, "stbl", stbl);

  Bytes mdia;
  Bytes mdhd = FullBox();
  U32(mdhd, 0);
  U32(mdhd, 0);
  U32(mdhd, 1000);
  U32(mdhd, 2000);
  U16(mdhd, 0x55c4);  // und
  U16(mdhd, 0);
  Box(mdia, "mdhd", mdhd);

  Bytes hdlr = FullBox();
  U32(hdlr, 0);
  FourCC(hdlr, "pict");
  hdlr.insert(hdlr.end(), 13, 0);
  Box(mdia, "hdlr", hdlr);
  Box(mdia, "minf", minf);

  Bytes trak;
  Bytes tkhd = FullBox();
  tkhd[3] = 7;
  U32(tkhd, 0);
  U32(tkhd, 0);
  U32(tkhd, 1);
  U32(tkhd, 0);
  U32(tkhd, 2000);
  U32(tkhd, 0);
  U32(tkhd, 0);
  U16(tkhd, 0);
  U16(tkhd, 0);
  U16(tkhd, 0);
  U16(tkhd, 0);
  Matrix(tkhd);
  U32(tkhd, 2u << 16);
  U32(tkhd, 2u << 16);
  Box(trak, "tkhd", tkhd);
  Box(trak, "mdia", mdia);

  Bytes moov;
  Bytes mvhd = FullBox();
  U32(mvhd, 0);
  U32(mvhd, 0);
  U32(mvhd, 1000);
  U32(mvhd, 2000);
  U32(mvhd, 0x00010000);
  U16(mvhd, 0x0100);
  U16(mvhd, 0);
  U32(mvhd, 0);
  U32(mvhd, 0);
  Matrix(mvhd);
  mvhd.insert(mvhd.end(), 24, 0);
  U32(mvhd, 2);
  Box(moov, "mvhd", mvhd);
  Box(moov, "trak", trak);

  Bytes boxed;
  Box(boxed, "moov", moov);
  return boxed;
}

Bytes MakeSequence(const Still& first, const Still& second,
                   const uint8_t* data, size_t size) {
  Bytes file = first.file;

  // Retain the still image's meta box and its existing item offsets. Change
  // brands in place, without shifting the AV1 sample it references.
  if (file.size() < 20 || file[4] != 'f' || file[5] != 't' ||
      file[6] != 'y' || file[7] != 'p')
    return {};
  const uint32_t ftyp_length = ReadU32(file, 0);
  if (ftyp_length < 20 || ftyp_length > file.size() ||
      (ftyp_length - 16) % 4 != 0)
    return {};
  std::copy("avis", "avis" + 4, file.begin() + 8);
  std::copy("msf1", "msf1" + 4, file.begin() + ftyp_length - 4);

  const uint16_t width =
      size >= 2 ? static_cast<uint16_t>((uint16_t(data[0]) << 8) | data[1]) : 4;
  const uint16_t height =
      size >= 4 ? static_cast<uint16_t>((uint16_t(data[2]) << 8) | data[3]) : 4;
  const bool use_second_description = size >= 5 && (data[4] & 15) == 0;

  Bytes provisional = MakeMoov(first, second, width, height, 0,
                               use_second_description);
  const uint32_t second_offset =
      static_cast<uint32_t>(file.size() + provisional.size() + 8);
  Bytes moov = MakeMoov(first, second, width, height, second_offset,
                        use_second_description);
  file.insert(file.end(), moov.begin(), moov.end());
  Box(file, "mdat", second.sample);
  return file;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0 || size > 131072)
    return 0;

  // Encoding the two valid AV1 samples is setup, not per-input fuzz work.
  static const Still first = EncodeStill(2, 2);
  static const Still encoded_later = EncodeStill(4, 4);

  if (first.ready && encoded_later.ready) {
    Still later = encoded_later;

    // Preserve a decodable second frame for the seed. Mutations can change
    // its AV1 sample independently of the full-range sample-entry dimensions.
    if (size >= 7 && (data[4] & 15) == 0 && !later.sample.empty()) {
      const size_t offset =
          ((size_t(data[5]) << 8) | data[6]) % later.sample.size();
      later.sample[offset] = size >= 8 ? data[7] : data[5];
    }

    Bytes sequence = MakeSequence(first, later, data, size);
    if (!sequence.empty()) {
      std::vector<cv::Mat> frames;
      try {
        cv::imdecodemulti(sequence, cv::IMREAD_UNCHANGED, frames);
      } catch (const cv::Exception&) {
      }
    }
  }

  // Keep the recorded PNG input intact for the original in-memory decode:
  // no prefix, byte translation, or replacement by the constructed AVIF.
  const std::string image_string(reinterpret_cast<const char*>(data), size);
  std::vector<uchar> raw_data(image_string.size());
  const char* ptr = image_string.data();
  std::copy(ptr, ptr + image_string.size(), raw_data.data());
  try {
    cv::imdecode(raw_data, cv::IMREAD_UNCHANGED);
  } catch (const cv::Exception&) {
  }
  return 0;
}