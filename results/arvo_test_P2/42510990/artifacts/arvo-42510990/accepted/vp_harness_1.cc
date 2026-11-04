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
  // Extra exploration: flush partially decoded image whenever more input is
  // requested (drives FrameDecoder::Flush with force_draw).
  bool flush_on_more_input;
  bool want_extra_channels;
};

void Consume(const uint8_t* begin, const uint8_t* end) {
  for (auto it = begin; it < end; ++it) {
    if (*it == 0) {
      external_code ^= ~0;
    } else {
      external_code ^= *it;
    }
  }
}

struct CallbackData {
  size_t xsize = 0;
  size_t ysize = 0;
  std::mutex mu;
  uint32_t value = 0;
};

bool DecodeJpegXl(const uint8_t* jxl, size_t size, size_t max_pixels,
                  const FuzzSpec& spec) {
  size_t num_threads =
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads());
  auto runner = JxlThreadParallelRunnerMake(nullptr, num_threads);

  std::mt19937 mt(spec.random_seed);
  std::exponential_distribution<> dis_streaming(kStreamingTargetNumberOfChunks);

  auto dec = JxlDecoderMake(nullptr);
  int events = JXL_DEC_BASIC_INFO | JXL_DEC_EXTENSIONS |
               JXL_DEC_COLOR_ENCODING | JXL_DEC_PREVIEW_IMAGE |
               JXL_DEC_FRAME | JXL_DEC_FULL_IMAGE;
  if (!spec.jpeg_to_pixels) events |= JXL_DEC_JPEG_RECONSTRUCTION;
  if (spec.decode_boxes) events |= JXL_DEC_BOX;
  if (JXL_DEC_SUCCESS != JxlDecoderSubscribeEvents(dec.get(), events)) {
    return false;
  }
  if (JXL_DEC_SUCCESS != JxlDecoderSetParallelRunner(
                             dec.get(), JxlThreadParallelRunner, runner.get())) {
    return false;
  }
  if (JXL_DEC_SUCCESS !=
      JxlDecoderSetKeepOrientation(dec.get(), spec.keep_orientation)) {
    abort();
  }
  if (JXL_DEC_SUCCESS != JxlDecoderSetCoalescing(dec.get(), spec.coalescing)) {
    abort();
  }

  JxlBasicInfo info;
  memset(&info, 0, sizeof(info));
  uint32_t channels = (spec.get_grayscale ? 1 : 3) + (spec.get_alpha ? 1 : 0);
  JxlPixelFormat format = {channels, spec.output_type, spec.output_endianness,
                           spec.output_align};
  JxlPixelFormat ec_format = {1, spec.output_type, spec.output_endianness,
                              spec.output_align};

  size_t streaming_size = 0;
  if (!spec.use_streaming) {
    JxlDecoderSetInput(dec.get(), jxl, size);
    JxlDecoderCloseInput(dec.get());
    streaming_size = size;
  }

  std::vector<uint8_t> pixels;
  std::vector<uint8_t> preview_pixels;
  std::vector<std::vector<uint8_t>> ec_pixels;
  std::vector<uint8_t> jpeg;
  std::vector<uint8_t> box_buffer;
  bool seen_basic_info = false;
  bool image_buffer_set = false;
  bool tested_flush = false;
  CallbackData cb_data;
  auto callback = +[](void* opaque, size_t x, size_t y, size_t num_pixels,
                      const void* px) {
    CallbackData* d = static_cast<CallbackData*>(opaque);
    if (num_pixels > d->xsize) abort();
    if (x + num_pixels > d->xsize) abort();
    if (y >= d->ysize) abort();
    if (num_pixels && !px) abort();
    std::lock_guard<std::mutex> lock(d->mu);
    d->value += *static_cast<const uint8_t*>(px);
  };

  for (int iter = 0; iter < 100000; ++iter) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
    if (status == JXL_DEC_ERROR) return false;
    if (status == JXL_DEC_NEED_MORE_INPUT) {
      if (!spec.use_streaming) return false;
      if (streaming_size >= size) return false;
      size_t remaining = JxlDecoderReleaseInput(dec.get());
      size_t pos = streaming_size - remaining;
      size_t chunk = std::max<size_t>(
          1, static_cast<size_t>(size * std::min<double>(1.0, dis_streaming(mt))));
      streaming_size = std::min(size, streaming_size + chunk);
      JxlDecoderSetInput(dec.get(), jxl + pos, streaming_size - pos);
      if (streaming_size == size) JxlDecoderCloseInput(dec.get());
      if (image_buffer_set) {
        if (spec.flush_on_more_input) {
          // Force drawing of partially decoded groups.
          (void)JxlDecoderFlushImage(dec.get());
        } else if (!tested_flush && streaming_size >= size / 2) {
          tested_flush = true;
          (void)JxlDecoderFlushImage(dec.get());
        }
      }
      continue;
    }
    if (status == JXL_DEC_BASIC_INFO) {
      if (seen_basic_info) abort();
      seen_basic_info = true;
      if (JXL_DEC_SUCCESS != JxlDecoderGetBasicInfo(dec.get(), &info)) {
        return false;
      }
      if (info.xsize == 0 || info.ysize == 0) return false;
      if ((uint64_t)info.xsize * info.ysize > max_pixels) return false;
      if (info.have_preview &&
          (uint64_t)info.preview.xsize * info.preview.ysize > max_pixels) {
        return false;
      }
      cb_data.xsize = info.xsize;
      cb_data.ysize = info.ysize;
      continue;
    }
    if (status == JXL_DEC_EXTENSIONS || status == JXL_DEC_COLOR_ENCODING ||
        status == JXL_DEC_PREVIEW_IMAGE) {
      if (!preview_pixels.empty()) {
        Consume(preview_pixels.data(),
                preview_pixels.data() + preview_pixels.size());
      }
      continue;
    }
    if (status == JXL_DEC_NEED_PREVIEW_OUT_BUFFER) {
      size_t sz = 0;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderPreviewOutBufferSize(dec.get(), &format, &sz)) {
        return false;
      }
      preview_pixels.resize(sz);
      if (JXL_DEC_SUCCESS !=
          JxlDecoderSetPreviewOutBuffer(dec.get(), &format,
                                        preview_pixels.data(), sz)) {
        return false;
      }
      continue;
    }
    if (status == JXL_DEC_FRAME) {
      JxlFrameHeader fh;
      if (JXL_DEC_SUCCESS == JxlDecoderGetFrameHeader(dec.get(), &fh)) {
        external_code ^= fh.duration;
      }
      continue;
    }
    if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      if (spec.use_callback) {
        if (JXL_DEC_SUCCESS != JxlDecoderSetImageOutCallback(
                                   dec.get(), &format, callback, &cb_data)) {
          return false;
        }
      } else {
        size_t sz = 0;
        if (JXL_DEC_SUCCESS !=
            JxlDecoderImageOutBufferSize(dec.get(), &format, &sz)) {
          return false;
        }
        pixels.resize(sz);
        if (JXL_DEC_SUCCESS != JxlDecoderSetImageOutBuffer(
                                   dec.get(), &format, pixels.data(), sz)) {
          return false;
        }
      }
      if (spec.want_extra_channels) {
        ec_pixels.resize(info.num_extra_channels);
        for (uint32_t i = 0; i < info.num_extra_channels && i < 8; ++i) {
          size_t sz = 0;
          if (JXL_DEC_SUCCESS != JxlDecoderExtraChannelBufferSize(
                                     dec.get(), &ec_format, &sz, i)) {
            break;
          }
          ec_pixels[i].resize(sz);
          if (JXL_DEC_SUCCESS !=
              JxlDecoderSetExtraChannelBuffer(dec.get(), &ec_format,
                                              ec_pixels[i].data(), sz, i)) {
            break;
          }
        }
      }
      image_buffer_set = true;
      continue;
    }
    if (status == JXL_DEC_FULL_IMAGE) {
      if (!pixels.empty()) Consume(pixels.data(), pixels.data() + pixels.size());
      for (auto& e : ec_pixels) {
        if (!e.empty()) Consume(e.data(), e.data() + e.size());
      }
      image_buffer_set = false;
      tested_flush = false;
      continue;
    }
    if (status == JXL_DEC_JPEG_RECONSTRUCTION) {
      jpeg.resize(16384);
      if (JXL_DEC_SUCCESS !=
          JxlDecoderSetJPEGBuffer(dec.get(), jpeg.data(), jpeg.size())) {
        return false;
      }
      continue;
    }
    if (status == JXL_DEC_JPEG_NEED_MORE_OUTPUT) {
      size_t remaining = JxlDecoderReleaseJPEGBuffer(dec.get());
      size_t used = jpeg.size() - remaining;
      if (jpeg.size() > (1u << 26)) return false;
      jpeg.resize(jpeg.size() * 2);
      if (JXL_DEC_SUCCESS != JxlDecoderSetJPEGBuffer(dec.get(),
                                                     jpeg.data() + used,
                                                     jpeg.size() - used)) {
        return false;
      }
      continue;
    }
    if (status == JXL_DEC_BOX) {
      if (!box_buffer.empty()) JxlDecoderReleaseBoxBuffer(dec.get());
      JxlBoxType type;
      if (JXL_DEC_SUCCESS != JxlDecoderGetBoxType(dec.get(), type, JXL_FALSE)) {
        return false;
      }
      external_code ^= type[0];
      box_buffer.resize(64);
      JxlDecoderSetBoxBuffer(dec.get(), box_buffer.data(), box_buffer.size());
      continue;
    }
    if (status == JXL_DEC_BOX_NEED_MORE_OUTPUT) {
      size_t remaining = JxlDecoderReleaseBoxBuffer(dec.get());
      size_t used = box_buffer.size() - remaining;
      if (box_buffer.size() > (1u << 24)) return false;
      box_buffer.resize(box_buffer.size() * 2);
      JxlDecoderSetBoxBuffer(dec.get(), box_buffer.data() + used,
                             box_buffer.size() - used);
      continue;
    }
    if (status == JXL_DEC_SUCCESS) {
      return true;
    }
    return false;
  }
  external_code ^= cb_data.value;
  return false;
}

int TestOneInput(const uint8_t* data, size_t size) {
  if (size < 4) return 0;
  uint32_t flags = 0;
  size_t used_flag_bits = 0;
  memcpy(&flags, data + size - 4, 4);
  size -= 4;
  const uint32_t orig_flags = flags;

  const auto getFlag = [&flags, &used_flag_bits](size_t max_value) {
    size_t limit = 1;
    while (limit <= max_value) {
      limit <<= 1;
      used_flag_bits++;
      if (used_flag_bits > 32) abort();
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
  spec.flush_on_more_input = false;
  spec.want_extra_channels = true;

  size_t max_pixels = 1 << 21;

  const auto targets = hwy::SupportedAndGeneratedTargets();
  hwy::SetSupportedTargetsForTest(targets[getFlag(targets.size() - 1)]);

  // Pass 1: the reference mapping (keeps the PoC meaningful).
  DecodeJpegXl(data, size, max_pixels, spec);

  // Pass 2: same bytes, drive the uint8 RGB(A) write stage via streaming with
  // a forced flush (partial render with force_draw) at every input boundary.
  FuzzSpec spec2 = spec;
  spec2.output_type = JXL_TYPE_UINT8;
  spec2.get_grayscale = false;
  spec2.keep_orientation = false;
  spec2.use_callback = false;
  spec2.output_align = 0;
  spec2.use_streaming = true;
  spec2.flush_on_more_input = true;
  spec2.want_extra_channels = (orig_flags >> 31) & 1;
  spec2.random_seed = orig_flags * 2654435761u + (uint32_t)size;
  DecodeJpegXl(data, size, max_pixels, spec2);

  // Pass 3: one-shot, uint8, opposite alpha, coalescing flipped.
  FuzzSpec spec3 = spec2;
  spec3.use_streaming = false;
  spec3.flush_on_more_input = false;
  spec3.get_alpha = !spec.get_alpha;
  spec3.coalescing = !spec.coalescing;
  DecodeJpegXl(data, size, max_pixels, spec3);

  hwy::SetSupportedTargetsForTest(0);
  return 0;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  return TestOneInput(data, size);
}