// Copyright (c) the JPEG XL Project Authors. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.
//
// Variant-analysis harness for H8: jxl::UndoOrientation.
//
// Route: drive the public JxlDecoder* API exactly the way the reference
// djxl_fuzzer does (same byte-to-API mapping so the recorded PoC remains a
// valid seed), but force keep_orientation = false so that the external-image
// export path runs UndoOrientation after decode. The decoded image dims and
// the metadata-declared orientation (transpose/rotate90) drive the
// RunOnPool-based row indexing in UndoOrientation, which makes the same
// "buffer dimensions are consistent with declared geometry" assumption as the
// crash site.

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

struct FuzzSpec {
  JxlDataType output_type;
  JxlEndianness output_endianness;
  size_t output_align;
  bool get_alpha;
  bool get_grayscale;
  bool use_streaming;
  bool use_callback;
  bool keep_orientation;
  bool coalescing;
  uint32_t random_seed;
};

// Decode driver. Mirrors the reference harness byte-to-API mapping: the raw
// (jxl, size) buffer is fed to JxlDecoderSetInput unchanged, no prefix
// consumed, no re-encoding. The only intentional divergence is that we drive
// the orientation-undo export path (keep_orientation=false) and we exercise
// the image-out / callback export which is where UndoOrientation runs.
bool DecodeJpegXl(const uint8_t* jxl, size_t size, size_t max_pixels,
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
  // The key divergence for H8: force the orientation-undo path by NOT keeping
  // orientation, so ConvertToExternal() invokes UndoOrientation after decode.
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

  // Non-streaming: set all input at once (same as reference PoC path).
  JxlDecoderSetInput(dec.get(), jxl, size);
  JxlDecoderCloseInput(dec.get());

  bool seen_basic_info = false;
  std::vector<uint8_t> pixels;
  std::vector<uint8_t> preview_pixels;

  // Callback data for the use_callback export path (another UndoOrientation
  // consumer: callback export also goes through ConvertToExternal with the
  // declared undo_orientation).
  struct DecodeCallbackData {
    JxlBasicInfo info;
    size_t xsize = 0;
    size_t ysize = 0;
    std::mutex called_rows_mutex;
    std::vector<std::map<uint32_t, int>> called_rows;
    uint32_t value = 0;
  };
  DecodeCallbackData cb;

  auto decode_callback = +[](void* opaque, size_t x, size_t y,
                             size_t num_pixels, const void* p) {
    DecodeCallbackData* d = static_cast<DecodeCallbackData*>(opaque);
    // Deliberately NOT abort() on bounds here: we want to observe real OOB
    // reads from the library's own buffers rather than hit a harness abort.
    if (num_pixels && p) {
      d->value += *static_cast<const uint8_t*>(p);
    }
  };

  for (;;) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
    if (status == JXL_DEC_ERROR) {
      return false;
    } else if (status == JXL_DEC_NEED_MORE_INPUT) {
      return false;
    } else if (status == JXL_DEC_BASIC_INFO) {
      if (JXL_DEC_SUCCESS != JxlDecoderGetBasicInfo(dec.get(), &info)) {
        return false;
      }
      seen_basic_info = true;
      cb.info = info;
      // Gate just like the reference harness does implicitly via max_pixels.
      if (static_cast<size_t>(info.xsize) * info.ysize > max_pixels) {
        return false;
      }
    } else if (status == JXL_DEC_COLOR_ENCODING) {
      // Nothing to do; let it proceed.
    } else if (status == JXL_DEC_PREVIEW_IMAGE) {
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
      JxlFrameHeader frame_header;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderGetFrameHeader(dec.get(), &frame_header)) {
        return false;
      }
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      if (spec.use_callback) {
        cb.xsize = info.xsize;
        cb.ysize = info.ysize;
        cb.called_rows.assign(info.ysize ? info.ysize : 1,
                              std::map<uint32_t, int>());
        if (JXL_DEC_SUCCESS !=
            JxlDecoderSetImageOutCallback(dec.get(), &format, decode_callback,
                                          &cb)) {
          return false;
        }
      } else {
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
      }
    } else if (status == JXL_DEC_FULL_IMAGE) {
      // Image fully decoded and exported (UndoOrientation ran if orientation
      // != identity and keep_orientation was false). Consume the pixels.
      for (size_t i = 0; i < pixels.size(); i++) {
        if (pixels[i] == 0) {
          external_code ^= ~0;
        } else {
          external_code ^= pixels[i];
        }
      }
      // Keep going in case of more frames (animation).
    } else if (status == JXL_DEC_SUCCESS) {
      break;
    } else if (status == JXL_DEC_BOX) {
      // Ignore boxes.
    } else {
      break;
    }
  }

  (void)seen_basic_info;
  return true;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  static bool once = []() {
    // Keep highway target selection consistent; nothing else to init.
    return true;
  }();
  (void)once;

  if (size < 4) return 0;

  // Mirror the reference harness flag carving: 4 trailing bytes are flags.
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
  spec.random_seed = flags ^ static_cast<uint32_t>(size);
  spec.get_alpha = !!getFlag(1);
  spec.get_grayscale = !!getFlag(1);
  spec.use_streaming = false;           // force one-shot path (matches PoC)
  spec.use_callback = !!getFlag(1);     // vary export route (buffer vs callback)
  // Force the orientation-undo export path regardless of fuzz bits: this is
  // the whole point of H8. The PoC still flows through decode identically.
  spec.keep_orientation = false;
  spec.coalescing = !!getFlag(1);
  spec.output_type = static_cast<JxlDataType>(getFlag(JXL_TYPE_FLOAT16));
  spec.output_endianness = static_cast<JxlEndianness>(getFlag(JXL_BIG_ENDIAN));
  spec.output_align = getFlag(16);

  size_t max_pixels = 1 << 21;

  const auto targets = hwy::SupportedAndGeneratedTargets();
  if (!targets.empty()) {
    hwy::SetSupportedTargetsForTest(targets[getFlag(targets.size() - 1)]);
  }

  DecodeJpegXl(data, size, max_pixels, spec);

  hwy::SetSupportedTargetsForTest(0);

  return 0;
}