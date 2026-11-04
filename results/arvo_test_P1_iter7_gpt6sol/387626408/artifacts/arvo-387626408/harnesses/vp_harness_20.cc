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

void Write32(Bytes& bytes, size_t pos, uint32_t value) {
  bytes[pos] = uchar(value >> 24);
  bytes[pos + 1] = uchar(value >> 16);
  bytes[pos + 2] = uchar(value >> 8);
  bytes[pos + 3] = uchar(value);
}

struct Box {
  size_t start;
  size_t payload;
  size_t end;
};

bool ReadBox(const Bytes& bytes, size_t pos, size_t limit, Box& box) {
  if (pos > limit || limit - pos < 8) return false;
  const uint32_t length = Read32(bytes, pos);
  if (length < 8 || length > limit - pos) return false;
  box = {pos, pos + 8, pos + length};
  return true;
}

bool HasType(const Bytes& bytes, const Box& box, const char* type) {
  return bytes[box.start + 4] == uchar(type[0]) &&
         bytes[box.start + 5] == uchar(type[1]) &&
         bytes[box.start + 6] == uchar(type[2]) &&
         bytes[box.start + 7] == uchar(type[3]);
}

bool FindBox(const Bytes& bytes, size_t begin, size_t end,
             const char* wanted, Box& found) {
  for (size_t pos = begin; pos < end;) {
    Box box;
    if (!ReadBox(bytes, pos, end, box)) return false;
    if (HasType(bytes, box, wanted)) {
      found = box;
      return true;
    }
    if (HasType(bytes, box, "moov") || HasType(bytes, box, "trak") ||
        HasType(bytes, box, "mdia") || HasType(bytes, box, "minf") ||
        HasType(bytes, box, "stbl")) {
      if (FindBox(bytes, box.payload, box.end, wanted, found)) return true;
    }
    pos = box.end;
  }
  return false;
}

Bytes MakeTwoFrameAvif() {
  cv::Mat first(4, 4, CV_8UC3, cv::Scalar(20, 70, 120));
  cv::Mat second(4, 4, CV_8UC3, cv::Scalar(160, 40, 10));
  std::vector<cv::Mat> frames{first, second};
  Bytes encoded;
  try {
    cv::imencode(".avif", frames, encoded);
  } catch (const cv::Exception&) {
    encoded.clear();
  }
  return encoded;
}

// Replace only the second AV1 sample. The first frame and the BMFF headers
// remain those of a valid, library-encoded two-frame AVIF.
bool ReplaceSecondSample(Bytes& animation, const Bytes& still) {
  Box stsz, animated_mdat, still_mdat;
  if (!FindBox(animation, 0, animation.size(), "stsz", stsz) ||
      !FindBox(animation, 0, animation.size(), "mdat", animated_mdat) ||
      !FindBox(still, 0, still.size(), "mdat", still_mdat) ||
      stsz.end - stsz.payload < 20 ||
      animated_mdat.end != animation.size()) {
    return false;
  }

  const size_t fields = stsz.payload;
  if (Read32(animation, fields + 4) != 0 ||
      Read32(animation, fields + 8) != 2) {
    return false;
  }

  const uint32_t first_size = Read32(animation, fields + 12);
  const uint32_t second_size = Read32(animation, fields + 16);
  const size_t payload_size = animated_mdat.end - animated_mdat.payload;
  const size_t replacement_size = still_mdat.end - still_mdat.payload;
  if (first_size > payload_size ||
      second_size > payload_size - first_size ||
      first_size + second_size != payload_size ||
      replacement_size == 0 || replacement_size > 65536 ||
      animated_mdat.payload + first_size + replacement_size >
          UINT32_MAX - 8) {
    return false;
  }

  const size_t second_start = animated_mdat.payload + first_size;
  Bytes replaced;
  replaced.reserve(second_start + replacement_size);
  replaced.insert(replaced.end(), animation.begin(),
                  animation.begin() + second_start);
  replaced.insert(replaced.end(), still.begin() + still_mdat.payload,
                  still.begin() + still_mdat.end);
  Write32(replaced, fields + 16, uint32_t(replacement_size));
  Write32(replaced, animated_mdat.start,
          uint32_t(replaced.size() - animated_mdat.start));
  animation.swap(replaced);
  return true;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  static const Bytes base_animation = MakeTwoFrameAvif();

  if (!base_animation.empty()) {
    Bytes animation = base_animation;

    // These are unscaled, fuzz-controlled dimensions for a separately coded
    // later frame. Limit encoding work rather than mapping large values to
    // different, supposedly safe dimensions.
    if (size >= 2) {
      const unsigned width = data[0];
      const unsigned height = data[1];
      if (width != 0 && height != 0 && width * height <= 512 &&
          (width != 4 || height != 4)) {
        cv::Mat later(int(height), int(width), CV_8UC3);
        const size_t pixel_bytes = later.total() * later.elemSize();
        for (size_t i = 0; i < pixel_bytes; ++i)
          later.data[i] = size > 2 ? data[2 + i % (size - 2)] : 0;

        Bytes coded_later;
        try {
          if (cv::imencode(".avif", later, coded_later))
            ReplaceSecondSample(animation, coded_later);
        } catch (const cv::Exception&) {
        }
      }
    }

    // Exercise the filename-based multi-frame decoder, a distinct public
    // entry point from imdecode/imdecodemulti, before the anchored PNG call.
    std::string filename;
    try {
      filename = cv::tempfile(".avif");
      if (!filename.empty()) {
        FILE* file = std::fopen(filename.c_str(), "wb");
        if (file) {
          const bool written =
              std::fwrite(animation.data(), 1, animation.size(), file) ==
              animation.size();
          const bool closed = std::fclose(file) == 0;
          if (written && closed) {
            std::vector<cv::Mat> frames;
            try {
              cv::imreadmulti(filename, frames, cv::IMREAD_UNCHANGED);
            } catch (const cv::Exception&) {
            }
          }
        }
      }
    } catch (const cv::Exception&) {
    }
    if (!filename.empty()) std::remove(filename.c_str());

    try {
      std::vector<cv::Mat> frames;
      cv::imdecodemulti(animation, cv::IMREAD_UNCHANGED, frames,
                        cv::Range(0, 2));
    } catch (const cv::Exception&) {
    }
  }

  // Preserve the recorded PNG input's bytes-to-imdecode mapping. This call
  // comes last so the AVIF routes run even on the vulnerable checkout.
  if (size != 0) {
    const std::string image_string(reinterpret_cast<const char*>(data), size);
    Bytes raw_data(image_string.size());
    std::copy(image_string.begin(), image_string.end(), raw_data.begin());
    try {
      cv::Mat image = cv::imdecode(raw_data, cv::IMREAD_UNCHANGED);
      (void)image;
    } catch (const cv::Exception&) {
    }
  }
  return 0;
}