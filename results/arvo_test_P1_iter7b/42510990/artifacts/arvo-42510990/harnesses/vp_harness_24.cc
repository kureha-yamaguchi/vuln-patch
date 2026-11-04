#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <algorithm>
#include <map>
#include <mutex>
#include <random>
#include <vector>

#include "hwy/targets.h"
#include "jxl/decode.h"
#include "jxl/decode_cxx.h"
#include "jxl/thread_parallel_runner.h"
#include "jxl/thread_parallel_runner_cxx.h"

namespace {

int external_code = 0;

constexpr const size_t kStreamingTargetNumberOfChunks = 128;

struct FuzzSpec {
  JxlDataType output_type;
  JxlEndianness output_endianness;
  size_t output_align;
  bool get_alpha;
  bool get_grayscale;
  bool use_streaming;
  bool jpeg_to_pixels;
  bool use_callback;
  bool keep_orientation;
  bool decode_boxes;
  bool coalescing;
  uint32_t random_seed;
};

template <typename It>
void Consume(const It& begin, const It& end) {
  for (auto it = begin; it < end; ++it) {
    if (*it == 0) {
      external_code ^= ~0;
    } else {
      external_code ^= *it;
    }
  }
}

template <typename T>
void Consume(const T& entry) {
  const uint8_t* begin = reinterpret_cast<const uint8_t*>(&entry);
  Consume(begin, begin + sizeof(T));
}

struct CallbackData {
  std::mutex mu;
  uint32_t value = 0;
};

void OutCallback(void* opaque, size_t x, size_t y, size_t num_pixels,
                 const void* pixels) {
  CallbackData* d = static_cast<CallbackData*>(opaque);
  std::lock_guard<std::mutex> lock(d->mu);
  d->value += static_cast<uint32_t>(x + y + num_pixels);
  if (num_pixels && pixels) d->value += *static_cast<const uint8_t*>(pixels);
}

// Main decode: same byte->API mapping as the reference harness, plus extra
// query calls (color profile, extra channel info/names, frame names) and
// JPEG reconstruction buffer handling before the image is finalized.
bool DecodeJpegXl(const uint8_t* jxl, size_t size, size_t max_pixels,
                  const FuzzSpec& spec, JxlBasicInfo* out_info) {
  size_t num_threads =
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads());
  auto runner = JxlThreadParallelRunnerMake(nullptr, num_threads);

  std::mt19937 mt(spec.random_seed);
  std::exponential_distribution<> dis_streaming(kStreamingTargetNumberOfChunks);

  auto dec = JxlDecoderMake(nullptr);
  if (JXL_DEC_SUCCESS !=
      JxlDecoderSubscribeEvents(
          dec.get(), JXL_DEC_BASIC_INFO | JXL_DEC_EXTENSIONS |
                         JXL_DEC_COLOR_ENCODING | JXL_DEC_PREVIEW_IMAGE |
                         JXL_DEC_FRAME | JXL_DEC_FULL_IMAGE |
                         JXL_DEC_JPEG_RECONSTRUCTION | JXL_DEC_BOX)) {
    return false;
  }
  if (JXL_DEC_SUCCESS != JxlDecoderSetParallelRunner(dec.get(),
                                                     JxlThreadParallelRunner,
                                                     runner.get())) {
    return false;
  }
  if (JXL_DEC_SUCCESS !=
      JxlDecoderSetKeepOrientation(dec.get(), spec.keep_orientation)) {
    return false;
  }
  if (JXL_DEC_SUCCESS != JxlDecoderSetCoalescing(dec.get(), spec.coalescing)) {
    return false;
  }
  JxlBasicInfo info;
  memset(&info, 0, sizeof(info));
  uint32_t channels = (spec.get_grayscale ? 1 : 3) + (spec.get_alpha ? 1 : 0);
  JxlPixelFormat format = {channels, spec.output_type, spec.output_endianness,
                           spec.output_align};

  if (!spec.use_streaming) {
    JxlDecoderSetInput(dec.get(), jxl, size);
    JxlDecoderCloseInput(dec.get());
  }

  bool seen_frame = false;
  bool tested_flush = false;
  bool out_set = false;
  size_t streaming_size = 0;
  size_t leftover = size;
  std::vector<uint8_t> pixels;
  std::vector<uint8_t> preview_pixels;
  std::vector<uint8_t> icc;
  std::vector<uint8_t> jpeg;
  CallbackData cb_data;
  bool jpeg_buffer_set = false;

  auto set_out_buffer = [&]() -> bool {
    if (spec.use_callback) {
      if (JXL_DEC_SUCCESS != JxlDecoderSetImageOutCallback(
                                 dec.get(), &format, &OutCallback, &cb_data)) {
        return false;
      }
    } else {
      size_t buffer_size;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderImageOutBufferSize(dec.get(), &format, &buffer_size)) {
        return false;
      }
      pixels.resize(buffer_size);
      memset(pixels.data(), 0, pixels.size());
      if (JXL_DEC_SUCCESS != JxlDecoderSetImageOutBuffer(dec.get(), &format,
                                                         pixels.data(),
                                                         pixels.size())) {
        return false;
      }
    }
    out_set = true;
    return true;
  };

  for (int iter = 0; iter < 100000; ++iter) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
    if (status == JXL_DEC_ERROR) {
      return false;
    } else if (status == JXL_DEC_NEED_MORE_INPUT) {
      if (spec.use_streaming) {
        size_t remaining = JxlDecoderReleaseInput(dec.get());
        size_t used = streaming_size - remaining;
        jxl += used;
        leftover -= used;
        streaming_size -= used;
        size_t chunk_size = std::max<size_t>(
            1, size * std::min<double>(1.0, dis_streaming(mt)));
        size_t add_size =
            std::min<size_t>(chunk_size, leftover - streaming_size);
        if (add_size == 0) return false;
        streaming_size += add_size;
        JxlDecoderSetInput(dec.get(), jxl, streaming_size);
        if (leftover == streaming_size) JxlDecoderCloseInput(dec.get());
        if (!tested_flush && seen_frame) {
          tested_flush = true;
          JxlDecoderFlushImage(dec.get());
        }
      } else {
        return false;
      }
    } else if (status == JXL_DEC_JPEG_NEED_MORE_OUTPUT) {
      size_t used = jpeg.size() - JxlDecoderReleaseJPEGBuffer(dec.get());
      size_t cur = used;
      jpeg.resize(jpeg.size() * 2 + 64);
      if (JXL_DEC_SUCCESS != JxlDecoderSetJPEGBuffer(dec.get(),
                                                     jpeg.data() + cur,
                                                     jpeg.size() - cur)) {
        return false;
      }
    } else if (status == JXL_DEC_BASIC_INFO) {
      memset(&info, 0, sizeof(info));
      if (JXL_DEC_SUCCESS != JxlDecoderGetBasicInfo(dec.get(), &info)) {
        return false;
      }
      Consume(info);
      *out_info = info;
      size_t num_pixels = static_cast<size_t>(info.xsize) * info.ysize;
      if (info.xsize != 0 && num_pixels / info.xsize != info.ysize)
        return false;
      if (num_pixels > max_pixels) return false;
      if (info.have_preview) {
        size_t pn = static_cast<size_t>(info.preview.xsize) * info.preview.ysize;
        if (info.preview.xsize != 0 && pn / info.preview.xsize != info.preview.ysize)
          return false;
        if (pn > max_pixels) return false;
      }
      for (uint32_t ec = 0; ec < info.num_extra_channels && ec < 16; ++ec) {
        JxlExtraChannelInfo ec_info;
        memset(&ec_info, 0, sizeof(ec_info));
        if (JXL_DEC_SUCCESS !=
            JxlDecoderGetExtraChannelInfo(dec.get(), ec, &ec_info)) {
          continue;
        }
        Consume(ec_info);
        if (ec_info.name_length < 1u << 16) {
          std::vector<char> name(ec_info.name_length + 1);
          if (JXL_DEC_SUCCESS == JxlDecoderGetExtraChannelName(
                                     dec.get(), ec, name.data(), name.size())) {
            Consume(name.cbegin(), name.cend());
          }
        }
      }
    } else if (status == JXL_DEC_EXTENSIONS) {
      // nothing
    } else if (status == JXL_DEC_COLOR_ENCODING) {
      size_t icc_size = 0;
      if (JXL_DEC_SUCCESS ==
          JxlDecoderGetICCProfileSize(dec.get(), &format,
                                      JXL_COLOR_PROFILE_TARGET_DATA,
                                      &icc_size) &&
          icc_size < (1u << 24)) {
        icc.resize(icc_size);
        if (JXL_DEC_SUCCESS ==
            JxlDecoderGetColorAsICCProfile(dec.get(), &format,
                                           JXL_COLOR_PROFILE_TARGET_DATA,
                                           icc.data(), icc.size())) {
          Consume(icc.cbegin(), icc.cend());
        }
      }
      JxlColorEncoding enc;
      memset(&enc, 0, sizeof(enc));
      if (JXL_DEC_SUCCESS ==
          JxlDecoderGetColorAsEncodedProfile(
              dec.get(), &format, JXL_COLOR_PROFILE_TARGET_ORIGINAL, &enc)) {
        Consume(enc);
      }
    } else if (status == JXL_DEC_NEED_PREVIEW_OUT_BUFFER) {
      size_t buffer_size;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderPreviewOutBufferSize(dec.get(), &format, &buffer_size)) {
        return false;
      }
      preview_pixels.resize(buffer_size);
      if (JXL_DEC_SUCCESS !=
          JxlDecoderSetPreviewOutBuffer(dec.get(), &format,
                                        preview_pixels.data(),
                                        preview_pixels.size())) {
        return false;
      }
    } else if (status == JXL_DEC_PREVIEW_IMAGE) {
      Consume(preview_pixels.cbegin(), preview_pixels.cend());
    } else if (status == JXL_DEC_FRAME) {
      seen_frame = true;
      out_set = false;
      JxlFrameHeader fh;
      memset(&fh, 0, sizeof(fh));
      if (JXL_DEC_SUCCESS != JxlDecoderGetFrameHeader(dec.get(), &fh)) {
        return false;
      }
      Consume(fh);
      if (fh.name_length < (1u << 16)) {
        std::vector<char> fname(fh.name_length + 1);
        if (JXL_DEC_SUCCESS ==
            JxlDecoderGetFrameName(dec.get(), fname.data(), fname.size())) {
          Consume(fname.cbegin(), fname.cend());
        }
      }
      if (spec.use_streaming) {
        if (!set_out_buffer()) return false;
      }
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      if (!set_out_buffer()) return false;
    } else if (status == JXL_DEC_JPEG_RECONSTRUCTION) {
      if (!spec.jpeg_to_pixels && !jpeg_buffer_set) {
        jpeg.resize(256);
        if (JXL_DEC_SUCCESS !=
            JxlDecoderSetJPEGBuffer(dec.get(), jpeg.data(), jpeg.size())) {
          return false;
        }
        jpeg_buffer_set = true;
      }
    } else if (status == JXL_DEC_FULL_IMAGE) {
      if (jpeg_buffer_set) {
        JxlDecoderReleaseJPEGBuffer(dec.get());
        jpeg_buffer_set = false;
      }
      Consume(pixels.cbegin(), pixels.cend());
      out_set = false;
    } else if (status == JXL_DEC_BOX) {
      // ignore
    } else if (status == JXL_DEC_SUCCESS) {
      return true;
    } else {
      return false;
    }
  }
  (void)out_set;
  return false;
}

// Exploration after the anchor (only reached when the main decode succeeded,
// i.e. on builds where it does not crash): decode with extra-channel output
// buffers attached, which changes the render pipeline stage configuration.
void DecodeWithExtraChannels(const uint8_t* jxl, size_t size,
                             const JxlBasicInfo& info, bool rgba) {
  if (info.num_extra_channels == 0 || info.num_extra_channels > 4) return;
  auto dec = JxlDecoderMake(nullptr);
  if (JXL_DEC_SUCCESS !=
      JxlDecoderSubscribeEvents(dec.get(), JXL_DEC_FULL_IMAGE)) {
    return;
  }
  JxlDecoderSetInput(dec.get(), jxl, size);
  JxlDecoderCloseInput(dec.get());
  JxlPixelFormat format = {rgba ? 4u : 3u, JXL_TYPE_UINT8, JXL_NATIVE_ENDIAN, 0};
  JxlPixelFormat ec_format = {1, JXL_TYPE_UINT8, JXL_NATIVE_ENDIAN, 0};
  std::vector<uint8_t> pixels;
  std::vector<std::vector<uint8_t>> ec_pixels(info.num_extra_channels);
  for (int iter = 0; iter < 1000; ++iter) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
    if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      size_t bs;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderImageOutBufferSize(dec.get(), &format, &bs))
        return;
      pixels.resize(bs);
      if (JXL_DEC_SUCCESS != JxlDecoderSetImageOutBuffer(
                                 dec.get(), &format, pixels.data(), bs))
        return;
      for (uint32_t ec = 0; ec < info.num_extra_channels; ++ec) {
        size_t es;
        if (JXL_DEC_SUCCESS !=
            JxlDecoderExtraChannelBufferSize(dec.get(), &ec_format, &es, ec))
          return;
        ec_pixels[ec].resize(es);
        if (JXL_DEC_SUCCESS !=
            JxlDecoderSetExtraChannelBuffer(dec.get(), &ec_format,
                                            ec_pixels[ec].data(), es, ec))
          return;
      }
    } else if (status == JXL_DEC_FULL_IMAGE) {
      Consume(pixels.cbegin(), pixels.cend());
    } else {
      return;
    }
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 4) return 0;
  uint32_t flags = 0;
  size_t used_flag_bits = 0;
  memcpy(&flags, data + size - 4, 4);
  size -= 4;

  const auto getFlag = [&flags, &used_flag_bits](size_t max_value) {
    size_t limit = 1;
    while (limit <= max_value) {
      limit <<= 1;
      used_flag_bits++;
    }
    uint32_t result = flags % limit;
    flags /= limit;
    return result % (max_value + 1);
  };

  FuzzSpec spec;
  spec.random_seed = flags ^ size;
  spec.get_alpha = !!getFlag(1);
  spec.get_grayscale = !!getFlag(1);
  spec.use_streaming = !!getFlag(1);
  spec.jpeg_to_pixels = !!getFlag(1);
  spec.use_callback = !!getFlag(1);
  spec.keep_orientation = !!getFlag(1);
  spec.coalescing = !!getFlag(1);
  spec.output_type = static_cast<JxlDataType>(getFlag(JXL_TYPE_FLOAT16));
  spec.output_endianness = static_cast<JxlEndianness>(getFlag(JXL_BIG_ENDIAN));
  spec.output_align = getFlag(16);
  spec.decode_boxes = !!getFlag(1);

  size_t max_pixels = 1 << 21;

  const auto targets = hwy::SupportedAndGeneratedTargets();
  hwy::SetSupportedTargetsForTest(targets[getFlag(targets.size() - 1)]);
  JxlBasicInfo info;
  memset(&info, 0, sizeof(info));
  bool ok = DecodeJpegXl(data, size, max_pixels, spec, &info);
  if (ok && static_cast<size_t>(info.xsize) * info.ysize <= max_pixels) {
    DecodeWithExtraChannels(data, size, info, spec.get_alpha);
  }
  hwy::SetSupportedTargetsForTest(0);

  return 0;
}