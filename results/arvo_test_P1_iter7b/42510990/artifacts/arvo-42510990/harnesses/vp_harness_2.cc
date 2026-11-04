#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <algorithm>
#include <random>
#include <vector>

#include "hwy/targets.h"
#include "jxl/decode.h"
#include "jxl/decode_cxx.h"
#include "jxl/thread_parallel_runner.h"
#include "jxl/thread_parallel_runner_cxx.h"

namespace {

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

// Streaming decode that aggressively drives FinalizeFrame -> Flush with
// incomplete AC groups by calling JxlDecoderFlushImage mid-stream whenever an
// output buffer can be set.  This targets H2: jxl::FrameDecoder::Flush on a
// progressive/partial modular frame.
bool DecodeStreamingFlush(const uint8_t* jxl, size_t size, size_t max_pixels,
                          const FuzzSpec& spec) {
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
  JxlDecoderSetKeepOrientation(dec.get(), spec.keep_orientation);
  JxlDecoderSetCoalescing(dec.get(), spec.coalescing);

  JxlBasicInfo info;
  uint32_t channels = (spec.get_grayscale ? 1 : 3) + (spec.get_alpha ? 1 : 0);
  JxlPixelFormat format = {channels, spec.output_type, spec.output_endianness,
                           spec.output_align};

  bool seen_basic_info = false;
  bool seen_frame = false;
  bool seen_full_image = false;
  bool image_out_buffer_set = false;

  std::vector<uint8_t> pixels;
  std::vector<uint8_t> preview_pixels;

  // Streaming feed state.
  size_t streaming_size = 0;
  size_t leftover = size;
  size_t xsize = 0, ysize = 0;

  for (;;) {
    // Grow the available input, emulating streaming chunking.
    if (leftover) {
      size_t chunk_size =
          std::max<size_t>(1, size * std::max(dis_streaming(mt), 0.0));
      size_t add_size = std::min<size_t>(chunk_size, leftover);
      if (JXL_DEC_SUCCESS !=
          JxlDecoderSetInput(dec.get(), jxl + streaming_size,
                             streaming_size + add_size)) {
        // SetInput requires releasing first in some states; emulate reference:
      }
      streaming_size += add_size;
      leftover -= add_size;
      if (leftover == 0) JxlDecoderCloseInput(dec.get());
    }

    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());

    if (status == JXL_DEC_ERROR) {
      return false;
    } else if (status == JXL_DEC_NEED_MORE_INPUT) {
      if (leftover == 0) {
        // No more input available; nothing more to do.
        break;
      }
      // Release consumed input and loop to add more.
      size_t remaining = JxlDecoderReleaseInput(dec.get());
      // Re-add from the point we've not consumed.
      streaming_size -= remaining;
      continue;
    } else if (status == JXL_DEC_BASIC_INFO) {
      if (JXL_DEC_SUCCESS != JxlDecoderGetBasicInfo(dec.get(), &info)) {
        return false;
      }
      seen_basic_info = true;
      xsize = info.xsize;
      ysize = info.ysize;
      if (static_cast<uint64_t>(xsize) * ysize > max_pixels) return false;
    } else if (status == JXL_DEC_COLOR_ENCODING) {
      // ignore
    } else if (status == JXL_DEC_EXTENSIONS) {
      // ignore
    } else if (status == JXL_DEC_PREVIEW_IMAGE) {
      // ignore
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
    } else if (status == JXL_DEC_FRAME) {
      seen_frame = true;
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      if (!seen_basic_info) return false;
      size_t buffer_size;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderImageOutBufferSize(dec.get(), &format, &buffer_size)) {
        return false;
      }
      pixels.resize(buffer_size);
      if (JXL_DEC_SUCCESS !=
          JxlDecoderSetImageOutBuffer(dec.get(), &format, pixels.data(),
                                      pixels.size())) {
        return false;
      }
      image_out_buffer_set = true;
      // As soon as the output buffer is set, force a flush of the partially
      // decoded frame.  This is the key H2 driver: it invokes
      // FinalizeFrame -> Flush with potentially incomplete AC groups, running
      // ModularFrameDecoder::FinalizeDecoding -> render pipeline -> ProcessRow.
      JxlDecoderFlushImage(dec.get());
    } else if (status == JXL_DEC_FULL_IMAGE) {
      seen_full_image = true;
      // Keep going to allow more frames (animations / progressive).
    } else if (status == JXL_DEC_SUCCESS) {
      break;
    } else if (status == JXL_DEC_BOX) {
      // ignore boxes
    } else {
      // Any other status: stop.
      break;
    }

    // Whenever we have an output buffer set and more input is still pending,
    // attempt a flush to exercise the early/partial Flush path repeatedly.
    if (image_out_buffer_set && !seen_full_image) {
      JxlDecoderFlushImage(dec.get());
    }
  }

  (void)seen_frame;
  (void)xsize;
  (void)ysize;
  return true;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Keep the reference harness's byte-to-API mapping EXACTLY so the recorded
  // PoC remains a valid seed: last 4 bytes are the flags, stripped from size.
  if (size < 4) return 0;
  uint32_t flags = 0;
  size_t used_flag_bits = 0;
  memcpy(&flags, data + size - 4, 4);
  size -= 4;

  const auto getFlag = [&flags, &used_flag_bits](size_t max_value) -> uint32_t {
    size_t limit = 1;
    while (limit <= max_value) {
      limit <<= 1;
      used_flag_bits++;
      if (used_flag_bits > 32) return 0;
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

  // H2 focus: drive the streaming + mid-stream flush path explicitly so that
  // FrameDecoder::Flush is reached with incomplete AC groups.  This is the
  // route the PoC exercises but we force it regardless of the flag bits, while
  // still letting the fuzzer own the frame geometry via the payload bytes.
  size_t max_pixels = 1 << 21;

  const auto targets = hwy::SupportedAndGeneratedTargets();
  hwy::SetSupportedTargetsForTest(targets[getFlag(targets.size() - 1)]);

  DecodeStreamingFlush(data, size, max_pixels, spec);

  hwy::SetSupportedTargetsForTest(0);
  return 0;
}