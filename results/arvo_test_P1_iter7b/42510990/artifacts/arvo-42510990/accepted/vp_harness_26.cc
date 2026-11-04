// Copyright (c) the JPEG XL Project Authors. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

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
  bool use_streaming;
  bool jpeg_to_pixels;
  bool use_callback;
  bool keep_orientation;
  bool decode_boxes;
  bool coalescing;
  uint32_t random_seed;
};

int external_code = 0;

// Streaming decode that aggressively exercises FrameDecoder::Flush via
// JxlDecoderFlushImage at every opportunity while AC data is still
// incomplete.  This is the H2 route: progressive/partial modular frame,
// streaming flush -> FinalizeFrame -> Flush -> FinalizeDecoding ->
// render pipeline.
bool DecodeStreamingFlush(const uint8_t* jxl, size_t size,
                          const FuzzSpec& spec) {
  size_t num_threads =
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads());
  auto runner = JxlThreadParallelRunnerMake(nullptr, num_threads);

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
  uint32_t channels = (spec.get_grayscale ? 1 : 3) + (spec.get_alpha ? 1 : 0);
  JxlPixelFormat format = {channels, spec.output_type, spec.output_endianness,
                           spec.output_align};

  std::mt19937 mt(spec.random_seed);
  std::exponential_distribution<> dis_streaming(kStreamingTargetNumberOfChunks);

  std::vector<uint8_t> pixels;
  std::vector<uint8_t> preview_pixels;

  bool seen_basic_info = false;
  bool image_out_set = false;
  bool preview_out_set = false;

  // Streaming state: progressively reveal input, emulating the reference
  // harness's streaming loop (dec->next_in advances via ReleaseInput).
  size_t streaming_size = 0;
  size_t leftover = size;
  size_t processed = 0;

  for (;;) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());

    if (status == JXL_DEC_NEED_MORE_INPUT) {
      // Advance the stream by a random-ish chunk, mirroring the reference.
      if (leftover == 0) {
        // No more input: close and let decoder finish or error out.
        JxlDecoderCloseInput(dec.get());
        // One more process attempt; if still needs input, we are done.
        status = JxlDecoderProcessInput(dec.get());
        if (status == JXL_DEC_NEED_MORE_INPUT) break;
        if (status == JXL_DEC_SUCCESS || status == JXL_DEC_ERROR) break;
        // fallthrough to handle other statuses below
      } else {
        size_t chunk_size =
            std::max<size_t>(1, size * std::min<double>(1.0, dis_streaming(mt)));
        size_t add = std::min<size_t>(chunk_size, leftover);
        // Preserve already-consumed bytes: ReleaseInput tells us how much
        // the decoder still wants to keep.
        size_t remaining = JxlDecoderReleaseInput(dec.get());
        size_t consumed = streaming_size - remaining;
        processed += consumed;
        streaming_size = remaining + add;
        leftover -= add;
        if (JXL_DEC_SUCCESS !=
            JxlDecoderSetInput(dec.get(), jxl + processed, streaming_size)) {
          break;
        }
        if (leftover == 0) {
          JxlDecoderCloseInput(dec.get());
        }
        continue;
      }
    }

    if (status == JXL_DEC_BASIC_INFO) {
      if (JXL_DEC_SUCCESS == JxlDecoderGetBasicInfo(dec.get(), &info)) {
        seen_basic_info = true;
      }
      continue;
    }

    if (status == JXL_DEC_COLOR_ENCODING || status == JXL_DEC_EXTENSIONS) {
      continue;
    }

    if (status == JXL_DEC_NEED_PREVIEW_OUT_BUFFER) {
      size_t buffer_size = 0;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderPreviewOutBufferSize(dec.get(), &format, &buffer_size)) {
        break;
      }
      preview_pixels.resize(buffer_size ? buffer_size : 1);
      if (JXL_DEC_SUCCESS !=
          JxlDecoderSetPreviewOutBuffer(dec.get(), &format,
                                        preview_pixels.data(),
                                        preview_pixels.size())) {
        break;
      }
      preview_out_set = true;
      continue;
    }

    if (status == JXL_DEC_PREVIEW_IMAGE) {
      (void)preview_out_set;
      continue;
    }

    if (status == JXL_DEC_FRAME) {
      JxlFrameHeader frame_header;
      JxlDecoderGetFrameHeader(dec.get(), &frame_header);
      continue;
    }

    if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      size_t buffer_size = 0;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderImageOutBufferSize(dec.get(), &format, &buffer_size)) {
        break;
      }
      pixels.resize(buffer_size ? buffer_size : 1);
      if (JXL_DEC_SUCCESS !=
          JxlDecoderSetImageOutBuffer(dec.get(), &format, pixels.data(),
                                      pixels.size())) {
        break;
      }
      image_out_set = true;

      // H2 ANCHOR: force an early flush of a partial/progressive frame.
      // This drives FinalizeFrame->Flush with incomplete AC, which runs
      // the modular render pipeline on buffers whose geometry may be
      // inconsistent with the allocated storage (the crash root cause).
      // We flush as soon as an output buffer exists, before the frame is
      // fully decoded -- a different code path than non-streaming decode.
      JxlDecoderFlushImage(dec.get());
      continue;
    }

    if (status == JXL_DEC_FULL_IMAGE) {
      // Flush again post-image; idempotent re-entry into the Flush path.
      if (image_out_set) {
        JxlDecoderFlushImage(dec.get());
      }
      // Accumulate so pixels are "used".
      for (size_t i = 0; i < pixels.size(); i += 4096) {
        external_code ^= pixels[i];
      }
      continue;
    }

    if (status == JXL_DEC_BOX) {
      continue;
    }

    if (status == JXL_DEC_JPEG_RECONSTRUCTION) {
      // Not driving JPEG reconstruction in this harness.
      continue;
    }

    if (status == JXL_DEC_SUCCESS || status == JXL_DEC_ERROR) {
      break;
    }

    // Any other status: stop to avoid spinning.
    break;
  }

  (void)seen_basic_info;
  return true;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  static bool once = []() {
    // Keep SIMD target selection stable per-input below; nothing global here.
    return true;
  }();
  (void)once;

  if (size < 4) return 0;

  // EXACT reference byte-to-API mapping: the flag region is the last 4 bytes.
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

  // Select a generated SIMD target, same as the reference harness, so the
  // vectorized WriteToU8Stage::ProcessRow (the crash site) is actually run.
  const auto targets = hwy::SupportedAndGeneratedTargets();
  if (!targets.empty()) {
    hwy::SetSupportedTargetsForTest(targets[getFlag(targets.size() - 1)]);
  }

  // H2: always drive the streaming+flush route regardless of the fuzzer's
  // use_streaming flag bit, so the Flush (early, partial-AC) code path is
  // exercised on every input -- including the recorded PoC -- rather than
  // only when the flag happened to be set. The PoC bytes reach the API the
  // same way (whole (data, size) codestream, no re-encoding, no length
  // prefix), just fed progressively via SetInput/ReleaseInput.
  DecodeStreamingFlush(data, size, spec);

  hwy::SetSupportedTargetsForTest(0);
  return 0;
}