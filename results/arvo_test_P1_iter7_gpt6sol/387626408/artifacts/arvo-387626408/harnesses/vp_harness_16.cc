#include <cstddef>
#include <cstdint>
#include <opencv2/opencv.hpp>
#include <fuzzer/FuzzedDataProvider.h>

#include <algorithm>
#include <string>
#include <vector>

namespace {

uint32_t Read32(const std::vector<uchar>& v, size_t p) {
  return (uint32_t(v[p]) << 24) | (uint32_t(v[p + 1]) << 16) |
         (uint32_t(v[p + 2]) << 8) | uint32_t(v[p + 3]);
}

void Write32(std::vector<uchar>& v, size_t p, uint32_t x) {
  v[p] = static_cast<uchar>(x >> 24);
  v[p + 1] = static_cast<uchar>(x >> 16);
  v[p + 2] = static_cast<uchar>(x >> 8);
  v[p + 3] = static_cast<uchar>(x);
}

constexpr uint32_t Tag(char a, char b, char c, char d) {
  return (uint32_t(uint8_t(a)) << 24) | (uint32_t(uint8_t(b)) << 16) |
         (uint32_t(uint8_t(c)) << 8) | uint32_t(uint8_t(d));
}

struct SampleTable {
  size_t stsz = 0;
  size_t stco = 0;
  uint32_t chunks = 0;
};

void FindSampleTable(const std::vector<uchar>& v, size_t begin, size_t end,
                     int depth, SampleTable& table) {
  if (depth > 6) return;
  for (size_t p = begin; p + 8 <= end;) {
    const uint32_t length = Read32(v, p);
    if (length < 8 || length > end - p) return;
    const size_t next = p + length;
    const uint32_t type = Read32(v, p + 4);

    if (type == Tag('s', 't', 's', 'z') && length >= 28 &&
        Read32(v, p + 12) == 0 && Read32(v, p + 16) == 2) {
      table.stsz = p;
    } else if (type == Tag('s', 't', 'c', 'o') && length >= 20) {
      const uint32_t chunks = Read32(v, p + 12);
      if (chunks >= 1 && chunks <= 2 &&
          length >= 16 + static_cast<size_t>(chunks) * 4) {
        table.stco = p;
        table.chunks = chunks;
      }
    } else if (type == Tag('m', 'o', 'o', 'v') ||
               type == Tag('t', 'r', 'a', 'k') ||
               type == Tag('m', 'd', 'i', 'a') ||
               type == Tag('m', 'i', 'n', 'f') ||
               type == Tag('s', 't', 'b', 'l')) {
      FindSampleTable(v, p + 8, next, depth + 1, table);
    }
    p = next;
  }
}

bool FindMdat(const std::vector<uchar>& v, size_t& box, size_t& payload,
              size_t& end) {
  for (size_t p = 0; p + 8 <= v.size();) {
    const uint32_t length = Read32(v, p);
    if (length < 8 || length > v.size() - p) return false;
    if (Read32(v, p + 4) == Tag('m', 'd', 'a', 't')) {
      box = p;
      payload = p + 8;
      end = p + length;
      return true;
    }
    p += length;
  }
  return false;
}

std::vector<uchar> MakeBaseAnimation() {
  cv::Animation animation;
  animation.frames.push_back(cv::Mat(2, 2, CV_8UC1, cv::Scalar(0)));
  animation.frames.push_back(cv::Mat(2, 2, CV_8UC1, cv::Scalar(128)));
  animation.durations.push_back(100);
  animation.durations.push_back(100);

  std::vector<uchar> encoded;
  try {
    cv::imencodeanimation(".avif", animation, encoded);
  } catch (const cv::Exception&) {
    encoded.clear();
  }
  return encoded;
}

// Replace the second track sample with an independently encoded AV1 image.
// The first frame and its header-established dimensions remain unchanged.
bool ReplaceSecondSample(std::vector<uchar>& movie,
                         const std::vector<uchar>& still) {
  SampleTable table;
  FindSampleTable(movie, 0, movie.size(), 0, table);
  if (!table.stsz || !table.stco) return false;

  size_t still_box = 0, sample_begin = 0, sample_end = 0;
  if (!FindMdat(still, still_box, sample_begin, sample_end) ||
      sample_end == sample_begin) {
    return false;
  }
  const size_t new_size = sample_end - sample_begin;
  if (new_size > 65536 || movie.size() + new_size + 8 > 1U << 20) {
    return false;
  }

  size_t movie_box = 0, movie_payload = 0, movie_end = 0;
  if (!FindMdat(movie, movie_box, movie_payload, movie_end)) return false;

  const uint32_t old_size = Read32(movie, table.stsz + 24);
  const size_t first_offset = Read32(movie, table.stco + 16);
  const size_t second_offset =
      table.chunks == 2
          ? Read32(movie, table.stco + 20)
          : first_offset + Read32(movie, table.stsz + 20);
  if (second_offset < movie_payload || second_offset > movie_end ||
      old_size > movie_end - second_offset) {
    return false;
  }

  if (table.chunks == 2) {
    // A new mdat avoids moving any existing BMFF offsets.
    const size_t appended_offset = movie.size() + 8;
    movie.resize(movie.size() + 8);
    Write32(movie, appended_offset - 8,
            static_cast<uint32_t>(new_size + 8));
    Write32(movie, appended_offset - 4, Tag('m', 'd', 'a', 't'));
    movie.insert(movie.end(), still.begin() + sample_begin,
                 still.begin() + sample_end);
    Write32(movie, table.stco + 20,
            static_cast<uint32_t>(appended_offset));
  } else {
    // With one chunk, the second sample can grow only when it is last.
    if (second_offset + old_size != movie_end ||
        movie_end != movie.size()) {
      return false;
    }
    movie.resize(second_offset);
    movie.insert(movie.end(), still.begin() + sample_begin,
                 still.begin() + sample_end);
    Write32(movie, movie_box,
            static_cast<uint32_t>(movie.size() - movie_box));
  }
  Write32(movie, table.stsz + 24, static_cast<uint32_t>(new_size));
  return true;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0) return 0;

  // Preserve the reference target's string-to-buffer representation of the
  // supplied image bytes. Do not translate or re-encode the PNG anchor.
  const std::string image_string(reinterpret_cast<const char*>(data), size);
  std::vector<uchar> raw_data(image_string.size());
  std::copy(image_string.data(), image_string.data() + image_string.size(),
            raw_data.data());

  static const std::vector<uchar> base_animation = MakeBaseAnimation();
  if (!base_animation.empty()) {
    std::vector<uchar> animated = base_animation;

    if (size >= 26) {
      // These are the later frame's coded dimensions, not a resize of the
      // first frame. Keep the complete byte-controlled range.
      const unsigned width = unsigned(data[24]) + 1;
      const unsigned height = unsigned(data[25]) + 1;

      // Bound encoder work without changing either requested dimension.
      if (width * height <= 256) {
        try {
          cv::Mat later(static_cast<int>(height), static_cast<int>(width),
                        CV_8UC1);
          for (unsigned y = 0; y < height; ++y) {
            uchar* row = later.ptr<uchar>(static_cast<int>(y));
            for (unsigned x = 0; x < width; ++x) {
              row[x] = data[(26 + y * width + x) % size];
            }
          }
          std::vector<uchar> still;
          if (cv::imencode(".avif", later, still)) {
            ReplaceSecondSample(animated, still);
          }
        } catch (const cv::Exception&) {
        }
      }
    }

    // Both entry points must request frame two: readData must run after the
    // dimensions established while reading the animation header.
    try {
      cv::Animation decoded;
      cv::imdecodeanimation(animated, decoded, 0, 2);
    } catch (const cv::Exception&) {
    }
    try {
      std::vector<cv::Mat> frames;
      cv::imdecodemulti(animated, cv::IMREAD_UNCHANGED, frames);
    } catch (const cv::Exception&) {
    }
  }

  // Retain the original, unmodified input as the final anchored decode.
  try {
    cv::Mat image = cv::imdecode(raw_data, cv::IMREAD_UNCHANGED);
    (void)image;
  } catch (const cv::Exception&) {
  }
  return 0;
}