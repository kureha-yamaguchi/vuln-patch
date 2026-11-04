// Copyright (c) the JPEG XL Project Authors. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.
//
// Variant-analysis harness for H2: jxl::FrameDecoder::Flush via the streaming
// djxl path (JxlDecoderFlushImage mid-stream -> FinalizeFrame -> Flush ->
// FinalizeDecoding -> RenderRect -> ProcessRow -> SIMD Load).
//
// Keeps the reference harness's byte-to-API mapping (flags carved from the last
// four bytes, remaining bytes fed verbatim to the decoder) and drives the same
// parsed state through the streaming + mid-stream-flush path, which the
// reference harness only exercises opportunistically.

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

constexpr size_t kStreamingTargetNumberOfChunks = 128;

struct FuzzSpec {
  JxlDataType output_type;
  JxlEndianness output_endianness;
  size_t output_align;
  bool get_alpha;
  bool get_grayscale;
  bool jpeg_to_pixels;
  bool use_callback;
  bool keep_orientation;
  bool coalescing;
  uint32_t random_seed;
};

// Drive the streaming / flush path directly. We own the whole input buffer
// (jxl, size) and only ever tell the library about a prefix of it, so there is
// no out-of-bounds read from the harness itself.
void DecodeStreamingWithFlush(const uint8_t* jxl, size_t size,
                              size_t max_pixels, const FuzzSpec& spec) {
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
                         JXL_DEC_FRAME | JXL_DEC_FULL_IMAGE)) {
    return;
  }
  if (JXL_DEC_SUCCESS != JxlDecoderSetParallelRunner(dec.get(),
                                                     JxlThreadParallelRunner,
                                                     runner.get())) {
    return;
  }
  JxlDecoderSetKeepOrientation(dec.get(), spec.keep_orientation);
  JxlDecoderSetCoalescing(dec.get(), spec.coalescing);

  JxlBasicInfo info;
  uint32_t channels = (spec.get_grayscale ? 1 : 3) + (spec.get_alpha ? 1 : 0);
  JxlPixelFormat format = {channels, spec.output_type, spec.output_endianness,
                           spec.output_align};

  // Streaming bookkeeping: how many bytes of the real buffer the library has
  // been allowed to see so far. The library is only ever told about a prefix of
  // the buffer we actually own, so there is no over-read.
  size_t seen = 0;        // bytes already provided (absolute prefix length)
  bool closed = false;
  bool seen_basic_info = false;
  bool tested_flush = false;

  std::vector<uint8_t> pixels;

  for (;;) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());

    if (status == JXL_DEC_ERROR) {
      return;
    } else if (status == JXL_DEC_NEED_MORE_INPUT) {
      if (closed) {
        return;
      }
      // Advance the visible prefix by a random chunk, but never past `size`.
      size_t remaining = JxlDecoderReleaseInput(dec.get());
      // `remaining` is the number of bytes of the current prefix not yet
      // consumed by the decoder. Grow the prefix.
      size_t chunk = 1 + static_cast<size_t>(dis_streaming(mt) * size);
      if (chunk == 0) chunk = 1;
      size_t new_seen = seen + chunk;
      if (new_seen >= size) {
        new_seen = size;
      }
      if (new_seen == seen) {
        // Can't grow further: close the input.
        JxlDecoderCloseInput(dec.get());
        closed = true;
        // Re-point the decoder at the whole owned prefix we have.
        JxlDecoderSetInput(dec.get(), jxl, seen);
        continue;
      }
      seen = new_seen;
      // The input pointer and size describe a prefix of OUR buffer: always
      // (jxl, seen). This is a valid buffer of length `seen <= size`.
      JxlDecoderSetInput(dec.get(), jxl, seen);
      if (seen == size) {
        JxlDecoderCloseInput(dec.get());
        closed = true;
      }
    } else if (status == JXL_DEC_BASIC_INFO) {
      if (JXL_DEC_SUCCESS != JxlDecoderGetBasicInfo(dec.get(), &info)) {
        return;
      }
      if (static_cast<size_t>(info.xsize) * info.ysize > max_pixels) {
        return;
      }
      seen_basic_info = true;
    } else if (status == JXL_DEC_COLOR_ENCODING) {
      // Ignore; keep going.
    } else if (status == JXL_DEC_EXTENSIONS) {
      // Ignore.
    } else if (status == JXL_DEC_PREVIEW_IMAGE) {
      // Ignore preview output; we did not set a buffer for it.
    } else if (status == JXL_DEC_NEED_PREVIEW_OUT_BUFFER) {
      size_t buffer_size;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderPreviewOutBufferSize(dec.get(), &format, &buffer_size)) {
        return;
      }
      std::vector<uint8_t> preview(buffer_size);
      if (JXL_DEC_SUCCESS !=
          JxlDecoderSetPreviewOutBuffer(dec.get(), &format, preview.data(),
                                        preview.size())) {
        return;
      }
    } else if (status == JXL_DEC_FRAME) {
      // Nothing special.
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      size_t buffer_size;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderImageOutBufferSize(dec.get(), &format, &buffer_size)) {
        return;
      }
      pixels.resize(buffer_size);
      if (JXL_DEC_SUCCESS != JxlDecoderSetImageOutBuffer(dec.get(), &format,
                                                         pixels.data(),
                                                         pixels.size())) {
        return;
      }
    } else if (status == JXL_DEC_FULL_IMAGE) {
      // Once we have a full image, try flushing again (idempotent-ish) then
      // either continue (multi-frame) or stop.
      if (!tested_flush) {
        tested_flush = true;
        // Drive the Flush path explicitly as well.
        JxlDecoderFlushImage(dec.get());
      }
      // Continue the loop to allow more frames; it will eventually hit
      // SUCCESS or run out of input.
    } else if (status == JXL_DEC_SUCCESS) {
      return;
    } else {
      // Unknown / unhandled status: stop.
      return;
    }

    // KEY of H2: once we've seen basic info and set an output buffer, force a
    // mid-stream flush while input is still incomplete. This drives
    // FinalizeFrame -> Flush -> FinalizeDecoding -> RenderRect -> ProcessRow
    // with possibly-incomplete AC groups and inconsistent frame geometry.
    if (seen_basic_info && !pixels.empty() && !tested_flush && seen < size) {
      JxlDecoderFlushImage(dec.get());
    }
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  static bool init_once = [] {
    // Nothing persistent to initialise for this API.
    return true;
  }();
  (void)init_once;

  if (size < 4) return 0;

  // Reference-harness-compatible flag carving: the last 4 bytes are flags,
  // and the codestream payload is the preceding bytes (passed verbatim).
  uint32_t flags = 0;
  memcpy(&flags, data + size - 4, 4);
  size_t payload_size = size - 4;

  size_t used_flag_bits = 0;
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
  spec.random_seed = flags ^ static_cast<uint32_t>(payload_size);
  spec.get_alpha = !!getFlag(1);
  spec.get_grayscale = !!getFlag(1);
  // use_streaming is forced true for this harness (H2 route); still consume a
  // flag bit so the layout matches the reference mapping as closely as possible.
  (void)getFlag(1);
  spec.jpeg_to_pixels = !!getFlag(1);
  spec.use_callback = !!getFlag(1);
  spec.keep_orientation = !!getFlag(1);
  spec.coalescing = !!getFlag(1);
  spec.output_type = static_cast<JxlDataType>(getFlag(JXL_TYPE_FLOAT16));
  spec.output_endianness = static_cast<JxlEndianness>(getFlag(JXL_BIG_ENDIAN));
  spec.output_align = getFlag(16);
  (void)getFlag(1);  // decode_boxes placeholder

  size_t max_pixels = 1 << 21;

  const auto targets = hwy::SupportedAndGeneratedTargets();
  if (!targets.empty()) {
    hwy::SetSupportedTargetsForTest(targets[getFlag(targets.size() - 1)]);
  }

  // The payload is a prefix of (data, payload_size). We own this buffer; the
  // streaming logic only ever tells the library about [0, seen) of it.
  DecodeStreamingWithFlush(data, payload_size, max_pixels, spec);

  hwy::SetSupportedTargetsForTest(0);
  return 0;
}