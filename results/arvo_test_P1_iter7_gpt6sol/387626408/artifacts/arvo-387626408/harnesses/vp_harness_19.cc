#include <cstddef>
#include <cstdint>
#include <opencv2/opencv.hpp>
#include <fuzzer/FuzzedDataProvider.h>

#include <algorithm>
#include <cstdio>
#include <string>
#include <vector>

namespace {

using Bytes = std::vector<uchar>;

uint32_t Read32(const Bytes& bytes, size_t pos) {
  return (uint32_t(bytes[pos]) << 24) | (uint32_t(bytes[pos + 1]) << 16) |
         (uint32_t(bytes[pos + 2]) << 8) | uint32_t(bytes[pos + 3]);
}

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

void Patch32(Bytes& out, size_t pos, uint32_t value) {
  out[pos] = static_cast<uchar>(value >> 24);
  out[pos + 1] = static_cast<uchar>(value >> 16);
  out[pos + 2] = static_cast<uchar>(value >> 8);
  out[pos + 3] = static_cast<uchar>(value);
}

size_t BeginBox(Bytes& out, const char* type) {
  size_t pos = out.size();
  Put32(out, 0);
  out.insert(out.end(), type, type + 4);
  return pos;
}

void EndBox(Bytes& out, size_t pos) {
  Patch32(out, pos, static_cast<uint32_t>(out.size() - pos));
}

void UnityMatrix(Bytes& out) {
  Put32(out, 0x00010000);
  Put32(out, 0);
  Put32(out, 0);
  Put32(out, 0);
  Put32(out, 0x00010000);
  Put32(out, 0);
  Put32(out, 0);
  Put32(out, 0);
  Put32(out, 0x40000000);
}

bool ExtractAvifParts(const Bytes& encoded, Bytes& sample, Bytes& av1c) {
  for (size_t pos = 0; pos + 8 <= encoded.size();) {
    const uint32_t length = Read32(encoded, pos);
    if (length < 8 || length > encoded.size() - pos) return false;
    if (encoded[pos + 4] == 'm' && encoded[pos + 5] == 'd' &&
        encoded[pos + 6] == 'a' && encoded[pos + 7] == 't') {
      sample.assign(encoded.begin() + pos + 8, encoded.begin() + pos + length);
    }
    pos += length;
  }

  for (size_t pos = 4; pos + 4 <= encoded.size(); ++pos) {
    if (encoded[pos] != 'a' || encoded[pos + 1] != 'v' ||
        encoded[pos + 2] != '1' || encoded[pos + 3] != 'C')
      continue;
    const uint32_t length = Read32(encoded, pos - 4);
    if (length >= 12 && length <= 64 &&
        length <= encoded.size() - (pos - 4)) {
      av1c.assign(encoded.begin() + pos - 4,
                  encoded.begin() + pos - 4 + length);
      break;
    }
  }
  return !sample.empty() && !av1c.empty();
}

struct AvifScaffold {
  Bytes still;
  Bytes first_sample;
  Bytes second_sample;
  Bytes first_av1c;
  Bytes second_av1c;
  bool ready = false;

  AvifScaffold() {
    try {
      cv::Mat first(2, 2, CV_8UC3, cv::Scalar(30, 100, 210));
      cv::Mat second(4, 4, CV_8UC3, cv::Scalar(210, 70, 20));
      Bytes second_still;
      if (!cv::imencode(".avif", first, still) ||
          !cv::imencode(".avif", second, second_still))
        return;
      ready = ExtractAvifParts(still, first_sample, first_av1c) &&
              ExtractAvifParts(second_still, second_sample, second_av1c);
    } catch (const cv::Exception&) {
    }
  }
};

void SampleEntry(Bytes& out, uint16_t width, uint16_t height,
                 const Bytes& av1c) {
  const size_t entry = BeginBox(out, "av01");
  for (int i = 0; i < 6; ++i) out.push_back(0);
  Put16(out, 1);  // Data reference.
  for (int i = 0; i < 16; ++i) out.push_back(0);
  Put16(out, width);
  Put16(out, height);
  Put32(out, 0x00480000);
  Put32(out, 0x00480000);
  Put32(out, 0);
  Put16(out, 1);
  for (int i = 0; i < 32; ++i) out.push_back(0);
  Put16(out, 0x0018);
  Put16(out, 0xffff);
  out.insert(out.end(), av1c.begin(), av1c.end());
  EndBox(out, entry);
}

Bytes MakeAnimation(const AvifScaffold& scaffold, uint16_t later_width,
                    uint16_t later_height) {
  Bytes out = scaffold.still;

  // Retain the independently decodable first image, and advertise an image
  // sequence alongside it. The track has two independently coded samples.
  if (out.size() >= 20 && out[4] == 'f' && out[5] == 't' &&
      out[6] == 'y' && out[7] == 'p') {
    for (size_t pos = 16; pos + 4 <= Read32(out, 0); pos += 4) {
      if (out[pos] == 'm' && out[pos + 1] == 'i' &&
          out[pos + 2] == 'f' && out[pos + 3] == '1') {
        out[pos] = 'a';
        out[pos + 1] = 'v';
        out[pos + 2] = 'i';
        out[pos + 3] = 's';
        break;
      }
    }
  }

  const size_t moov = BeginBox(out, "moov");
  {
    const size_t mvhd = BeginBox(out, "mvhd");
    Put32(out, 0);
    Put32(out, 0);
    Put32(out, 0);
    Put32(out, 1000);
    Put32(out, 2000);
    Put32(out, 0x00010000);
    Put16(out, 0x0100);
    Put16(out, 0);
    Put32(out, 0);
    Put32(out, 0);
    UnityMatrix(out);
    for (int i = 0; i < 6; ++i) Put32(out, 0);
    Put32(out, 2);
    EndBox(out, mvhd);
  }

  const size_t trak = BeginBox(out, "trak");
  {
    const size_t tkhd = BeginBox(out, "tkhd");
    Put32(out, 7);
    Put32(out, 0);
    Put32(out, 0);
    Put32(out, 1);
    Put32(out, 0);
    Put32(out, 2000);
    Put32(out, 0);
    Put32(out, 0);
    Put16(out, 0);
    Put16(out, 0);
    Put16(out, 0);
    Put16(out, 0);
    UnityMatrix(out);
    Put32(out, 2 << 16);
    Put32(out, 2 << 16);
    EndBox(out, tkhd);
  }

  const size_t mdia = BeginBox(out, "mdia");
  {
    const size_t mdhd = BeginBox(out, "mdhd");
    Put32(out, 0);
    Put32(out, 0);
    Put32(out, 0);
    Put32(out, 1000);
    Put32(out, 2000);
    Put16(out, 0x55c4);  // "und".
    Put16(out, 0);
    EndBox(out, mdhd);
  }
  {
    const size_t hdlr = BeginBox(out, "hdlr");
    Put32(out, 0);
    Put32(out, 0);
    out.insert(out.end(), {'p', 'i', 'c', 't'});
    Put32(out, 0);
    Put32(out, 0);
    Put32(out, 0);
    out.insert(out.end(), {'A', 'V', 'I', 'F', 0});
    EndBox(out, hdlr);
  }

  const size_t minf = BeginBox(out, "minf");
  {
    const size_t vmhd = BeginBox(out, "vmhd");
    Put32(out, 1);
    Put16(out, 0);
    Put16(out, 0);
    Put16(out, 0);
    Put16(out, 0);
    EndBox(out, vmhd);
  }
  {
    const size_t dinf = BeginBox(out, "dinf");
    const size_t dref = BeginBox(out, "dref");
    Put32(out, 0);
    Put32(out, 1);
    const size_t url = BeginBox(out, "url ");
    Put32(out, 1);
    EndBox(out, url);
    EndBox(out, dref);
    EndBox(out, dinf);
  }

  const size_t stbl = BeginBox(out, "stbl");
  {
    const size_t stsd = BeginBox(out, "stsd");
    Put32(out, 0);
    Put32(out, 2);
    SampleEntry(out, 2, 2, scaffold.first_av1c);
    // Unlike the first sample, these declared dimensions come directly from
    // the fuzz input, including zero and the entire uint16_t range.
    SampleEntry(out, later_width, later_height, scaffold.second_av1c);
    EndBox(out, stsd);
  }
  {
    const size_t stts = BeginBox(out, "stts");
    Put32(out, 0);
    Put32(out, 1);
    Put32(out, 2);
    Put32(out, 1000);
    EndBox(out, stts);
  }
  {
    const size_t stsc = BeginBox(out, "stsc");
    Put32(out, 0);
    Put32(out, 2);
    Put32(out, 1);
    Put32(out, 1);
    Put32(out, 1);
    Put32(out, 2);
    Put32(out, 1);
    Put32(out, 2);
    EndBox(out, stsc);
  }
  {
    const size_t stsz = BeginBox(out, "stsz");
    Put32(out, 0);
    Put32(out, 0);
    Put32(out, 2);
    Put32(out, static_cast<uint32_t>(scaffold.first_sample.size()));
    Put32(out, static_cast<uint32_t>(scaffold.second_sample.size()));
    EndBox(out, stsz);
  }
  size_t first_offset;
  size_t second_offset;
  {
    const size_t stco = BeginBox(out, "stco");
    Put32(out, 0);
    Put32(out, 2);
    first_offset = out.size();
    Put32(out, 0);
    second_offset = out.size();
    Put32(out, 0);
    EndBox(out, stco);
  }
  {
    const size_t stss = BeginBox(out, "stss");
    Put32(out, 0);
    Put32(out, 2);
    Put32(out, 1);
    Put32(out, 2);
    EndBox(out, stss);
  }
  EndBox(out, stbl);
  EndBox(out, minf);
  EndBox(out, mdia);
  EndBox(out, trak);
  EndBox(out, moov);

  const size_t mdat = BeginBox(out, "mdat");
  Patch32(out, first_offset, static_cast<uint32_t>(out.size()));
  out.insert(out.end(), scaffold.first_sample.begin(),
             scaffold.first_sample.end());
  Patch32(out, second_offset, static_cast<uint32_t>(out.size()));
  out.insert(out.end(), scaffold.second_sample.begin(),
             scaffold.second_sample.end());
  EndBox(out, mdat);
  return out;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size > (1u << 20)) return 0;

  static const AvifScaffold scaffold;
  if (scaffold.ready && size >= 4) {
    const uint16_t later_width =
        (uint16_t(data[0]) << 8) | uint16_t(data[1]);
    const uint16_t later_height =
        (uint16_t(data[2]) << 8) | uint16_t(data[3]);
    Bytes animation = MakeAnimation(scaffold, later_width, later_height);

    // Exercise the filename-based multi-frame entry point before the
    // PoC-compatible in-memory call below.
    try {
      const cv::String path = cv::tempfile(".avif");
      if (!path.empty()) {
        FILE* file = std::fopen(path.c_str(), "wb");
        if (file) {
          const bool written =
              std::fwrite(animation.data(), 1, animation.size(), file) ==
              animation.size();
          const bool closed = std::fclose(file) == 0;
          if (written && closed) {
            std::vector<cv::Mat> frames;
            cv::imreadmulti(path, frames, cv::IMREAD_UNCHANGED);
          }
        }
        std::remove(path.c_str());
      }
    } catch (const cv::Exception&) {
    }

    try {
      std::vector<cv::Mat> frames;
      cv::imdecodemulti(animation, frames, cv::IMREAD_UNCHANGED);
    } catch (const cv::Exception&) {
    }
  }

  // Preserve the reference target's string-to-byte-vector decoding route.
  // In particular, do not reinterpret the PNG seed as container fields.
  if (size) {
    const std::string image_string(reinterpret_cast<const char*>(data), size);
    Bytes raw_data(image_string.size());
    std::copy(image_string.data(),
              image_string.data() + image_string.size(), raw_data.data());
    try {
      cv::Mat image = cv::imdecode(raw_data, cv::IMREAD_UNCHANGED);
      (void)image;
    } catch (const cv::Exception&) {
    }
  }
  return 0;
}