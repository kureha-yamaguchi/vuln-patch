#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <algorithm>

#include "hwy/targets.h"
#include "jxl/decode.h"
#include "jxl/decode_cxx.h"
#include "jxl/thread_parallel_runner.h"
#include "jxl/thread_parallel_runner_cxx.h"

// H8: Drive djxl decode with keep_orientation=false so that the external-image
// export path runs UndoOrientation() after decode. UndoOrientation() is a
// RunOnPool consumer that indexes image.Row(y) / out.Row(x)[y] using xsize and
// ysize taken from the decoded image dimensions; for transpose/rotate it
// allocates out as Plane<T>(ysize, xsize) and writes out.Row(x)[y]. It trusts
// that the decoded image dimensions line up with the output allocation, the
// same "trust-the-declared-geometry" assumption the WriteToU8Stage crash
// violates.
//
// This harness takes a NEW route into the region: instead of re-finding the
// WriteToU8Stage ProcessRow crash via the default djxl path, it forces
// keep_orientation=false (so UndoOrientation runs) AND explicitly pins the
// output pixel format (channels / type / endianness / align) from carved bytes
// so the fuzzer can vary the external-image export configuration directly.
//
// We feed (data, size) to JxlDecoderSetInput unchanged (same bytes->API
// mapping as the reference harness, so the recorded PoC stays a valid seed),
// but we carve a few control bytes from the END of the input for the output
// configuration knobs. The codestream bytes themselves are unmodified at the
// front.

namespace {

struct Spec {
  uint32_t channels;
  JxlDataType type;
  JxlEndianness endianness;
  uint32_t align;
  bool get_alpha;
  bool get_grayscale;
};

bool DecodeWithOrientationUndo(const uint8_t* jxl, size_t size,
                               const Spec& spec, size_t max_pixels) {
  size_t num_threads =
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads());
  auto runner = JxlThreadParallelRunnerMake(nullptr, num_threads);

  auto dec = JxlDecoderMake(nullptr);
  if (JXL_DEC_SUCCESS !=
      JxlDecoderSubscribeEvents(dec.get(), JXL_DEC_BASIC_INFO |
                                               JXL_DEC_FRAME |
                                               JXL_DEC_FULL_IMAGE)) {
    return false;
  }
  if (JXL_DEC_SUCCESS != JxlDecoderSetParallelRunner(
                             dec.get(), JxlThreadParallelRunner, runner.get())) {
    return false;
  }
  // THE ROUTE: keep_orientation = false forces UndoOrientation to run on the
  // decoded external image when the metadata declares a non-identity
  // orientation.
  if (JXL_DEC_SUCCESS != JxlDecoderSetKeepOrientation(dec.get(), JXL_FALSE)) {
    return false;
  }

  JxlPixelFormat format = {spec.channels, spec.type, spec.endianness,
                           spec.align};

  JxlDecoderSetInput(dec.get(), jxl, size);
  JxlDecoderCloseInput(dec.get());

  std::vector<uint8_t> pixels;
  bool have_basic_info = false;
  JxlBasicInfo info;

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
      have_basic_info = true;
      // Gate on pixel count like the reference harness does, to avoid huge
      // allocations unrelated to the bug.
      if (static_cast<uint64_t>(info.xsize) * info.ysize > max_pixels) {
        return false;
      }
    } else if (status == JXL_DEC_FRAME) {
      // nothing to do
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      size_t buffer_size = 0;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderImageOutBufferSize(dec.get(), &format, &buffer_size)) {
        return false;
      }
      pixels.resize(buffer_size);
      if (JXL_DEC_SUCCESS != JxlDecoderSetImageOutBuffer(dec.get(), &format,
                                                         pixels.data(),
                                                         pixels.size())) {
        return false;
      }
    } else if (status == JXL_DEC_FULL_IMAGE) {
      // Image (with orientation undone, since keep_orientation=false) is now
      // in `pixels`. Touch it to ensure the work isn't elided.
      if (have_basic_info && !pixels.empty()) {
        volatile uint8_t acc = 0;
        for (size_t i = 0; i < pixels.size(); i += 4096) acc ^= pixels[i];
        (void)acc;
      }
      // Continue in case there are more frames.
    } else if (status == JXL_DEC_SUCCESS) {
      return true;
    } else {
      return false;
    }
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  static bool inited = false;
  if (!inited) {
    inited = true;
  }

  if (size < 8) return 0;

  // Carve output-configuration control bytes from the tail so the leading
  // codestream bytes (where the PoC's geometry lives) remain untouched.
  // 5 control bytes.
  const uint8_t* ctrl = data + size - 5;
  size_t jxl_size = size - 5;

  Spec spec;
  uint8_t c0 = ctrl[0];
  uint8_t c1 = ctrl[1];
  uint8_t c2 = ctrl[2];
  uint8_t c3 = ctrl[3];
  uint8_t c4 = ctrl[4];

  spec.get_grayscale = (c0 & 1) != 0;
  spec.get_alpha = (c0 & 2) != 0;
  spec.channels = (spec.get_grayscale ? 1u : 3u) + (spec.get_alpha ? 1u : 0u);

  // Pick an output data type across the full declared range.
  switch (c1 % 5) {
    case 0: spec.type = JXL_TYPE_UINT8; break;
    case 1: spec.type = JXL_TYPE_UINT16; break;
    case 2: spec.type = JXL_TYPE_FLOAT; break;
    case 3: spec.type = JXL_TYPE_FLOAT16; break;
    default: spec.type = JXL_TYPE_UINT8; break;
  }

  spec.endianness =
      (c2 & 1) ? JXL_BIG_ENDIAN
               : ((c2 & 2) ? JXL_LITTLE_ENDIAN : JXL_NATIVE_ENDIAN);

  // Alignment 0..16, uncapped exploration within the declared range.
  spec.align = c3 % 17;

  // Select a hardware target variant so the SIMD paths (and their tail
  // handling, which is the heart of the root cause) get exercised across
  // implementations.
  const auto targets = hwy::SupportedAndGeneratedTargets();
  if (!targets.empty()) {
    hwy::SetSupportedTargetsForTest(targets[c4 % targets.size()]);
  }

  const size_t max_pixels = 1u << 21;
  DecodeWithOrientationUndo(data, jxl_size, spec, max_pixels);

  hwy::SetSupportedTargetsForTest(0);

  return 0;
}