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

// Carve a few control bits from the tail of the buffer, mirroring the way the
// reference harness pulls its FuzzSpec flags from the end, so the recorded PoC
// (whose last bytes feed those flags) still parses into a valid variant here.
struct Spec {
  bool get_alpha;
  bool get_grayscale;
  bool keep_orientation;
  bool coalescing;
  JxlDataType output_type;
  uint32_t random_seed;
};

Spec CarveSpec(const uint8_t* data, size_t size) {
  Spec s;
  uint32_t flags = 0;
  if (size >= 4) memcpy(&flags, data + size - 4, 4);
  s.get_alpha = flags & 1;
  s.get_grayscale = (flags >> 1) & 1;
  s.keep_orientation = (flags >> 2) & 1;
  s.coalescing = (flags >> 3) & 1;
  s.output_type = ((flags >> 4) & 1) ? JXL_TYPE_UINT8 : JXL_TYPE_FLOAT;
  s.random_seed = flags ^ (uint32_t)size;
  return s;
}

}  // namespace

// This harness opens a DIFFERENT route into the LowMemoryRenderPipeline /
// FrameDecoder::Flush region than the accepted single-shot/callback harnesses:
//   - It feeds the codestream in STREAMING chunks and calls
//     JxlDecoderFlushImage() repeatedly on partially-available input, driving
//     FrameDecoder::Flush() on incomplete AC groups (the early/progressive
//     force-draw path through ProcessACGroup -> FinalizeDecoding -> RenderRect).
//   - It adds a METAMORPHIC ORACLE no sanitizer performs: the dimensions the
//     library reports in JxlBasicInfo must be geometrically consistent with the
//     image-out buffer size the library itself demands for the same pixel
//     format. A mismatch is precisely the frame-geometry-vs-allocation
//     inconsistency at the root of the crash, and would indicate a fix that
//     suppressed the SEGV symptom without restoring the invariant.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 8) return 0;

  // Keep the fuzzer flag bytes out of the codestream payload, matching the
  // reference harness's layout so the PoC remains a valid seed.
  size_t payload_size = size - 4;
  const uint8_t* payload = data;

  Spec spec = CarveSpec(data, size);

  size_t num_threads =
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads());
  auto runner = JxlThreadParallelRunnerMake(nullptr, num_threads);

  auto dec = JxlDecoderMake(nullptr);
  if (!dec) return 0;

  if (JXL_DEC_SUCCESS !=
      JxlDecoderSubscribeEvents(dec.get(), JXL_DEC_BASIC_INFO |
                                               JXL_DEC_COLOR_ENCODING |
                                               JXL_DEC_FRAME |
                                               JXL_DEC_FULL_IMAGE)) {
    return 0;
  }
  if (JXL_DEC_SUCCESS != JxlDecoderSetParallelRunner(
                             dec.get(), JxlThreadParallelRunner, runner.get())) {
    return 0;
  }
  // Exercise the keep-orientation / coalescing option combinations on this
  // streaming path.
  JxlDecoderSetKeepOrientation(dec.get(), spec.keep_orientation);
  JxlDecoderSetCoalescing(dec.get(), spec.coalescing);

  uint32_t channels =
      (spec.get_grayscale ? 1 : 3) + (spec.get_alpha ? 1 : 0);
  JxlPixelFormat format = {channels, spec.output_type, JXL_NATIVE_ENDIAN, 0};

  JxlBasicInfo info;
  bool have_info = false;
  bool have_image_buffer = false;
  std::vector<uint8_t> pixels;

  // Streaming feed: start with a small prefix and grow, flushing in between.
  // This is what distinguishes the route: partial input + JxlDecoderFlushImage
  // drives the progressive/early-flush branch of FrameDecoder::Flush.
  size_t fed = 0;
  // Derive a deterministic-but-fuzzable chunk size from the input.
  std::mt19937 mt(spec.random_seed);
  std::exponential_distribution<> dis(1.0 / 128.0);

  bool closed = false;
  int guard = 0;
  for (;;) {
    if (++guard > 4096) break;  // keep per-input work bounded

    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());

    if (status == JXL_DEC_ERROR) {
      break;
    } else if (status == JXL_DEC_NEED_MORE_INPUT) {
      // Release whatever the library already consumed.
      size_t remaining = JxlDecoderReleaseInput(dec.get());
      size_t consumed = (fed >= remaining) ? (fed - remaining) : 0;

      if (fed >= payload_size) {
        if (!closed) {
          JxlDecoderCloseInput(dec.get());
          closed = true;
          // Re-provide the full remaining tail (should be the leftover).
          if (remaining > 0) {
            JxlDecoderSetInput(dec.get(), payload + consumed,
                               payload_size - consumed);
          }
          continue;
        }
        break;  // no more data to give
      }

      // Grow the fed window by a fuzzed chunk.
      size_t chunk = (size_t)std::max<double>(1.0, dis(mt));
      size_t new_fed = std::min(payload_size, fed + chunk);
      fed = new_fed;

      // The not-yet-consumed region is [consumed, fed).
      JxlDecoderSetInput(dec.get(), payload + consumed, fed - consumed);

      // When we have an output buffer and partial data, exercise the
      // progressive flush path into the render pipeline.
      if (have_image_buffer) {
        // This is the new route: force a draw of whatever has been decoded so
        // far, which runs FrameDecoder::Flush -> FinalizeDecoding -> RenderRect
        // on potentially incomplete AC groups.
        JxlDecoderFlushImage(dec.get());
      }
      continue;
    } else if (status == JXL_DEC_BASIC_INFO) {
      if (JXL_DEC_SUCCESS == JxlDecoderGetBasicInfo(dec.get(), &info)) {
        have_info = true;
      }
      continue;
    } else if (status == JXL_DEC_COLOR_ENCODING) {
      continue;
    } else if (status == JXL_DEC_FRAME) {
      continue;
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      size_t buffer_size = 0;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderImageOutBufferSize(dec.get(), &format, &buffer_size)) {
        break;
      }

      // ---- METAMORPHIC ORACLE ----
      // The buffer size the library demands must be geometrically consistent
      // with the dimensions it reported in the basic info, for the pixel format
      // we requested. Any correct implementation satisfies:
      //   buffer_size >= xsize * ysize * channels * bytes_per_sample
      // (coalesced full-image output). A smaller demanded buffer than the
      // reported geometry implies the decoder's internal frame geometry has
      // drifted from the advertised image size -- the exact inconsistency that
      // lets ProcessRow's SIMD Load run off the end of an under-sized row.
      if (have_info) {
        size_t bytes_per_sample;
        switch (format.data_type) {
          case JXL_TYPE_UINT8:
            bytes_per_sample = 1;
            break;
          case JXL_TYPE_UINT16:
          case JXL_TYPE_FLOAT16:
            bytes_per_sample = 2;
            break;
          case JXL_TYPE_FLOAT:
            bytes_per_sample = 4;
            break;
          default:
            bytes_per_sample = 0;
            break;
        }
        if (bytes_per_sample != 0 && info.xsize != 0 && info.ysize != 0 &&
            channels != 0) {
          // Guard against overflow in the reference computation.
          unsigned long long expect =
              (unsigned long long)info.xsize * info.ysize * channels *
              bytes_per_sample;
          // Only assert when the product is representable and small enough to
          // trust (avoid false positives from the library's own size caps on
          // huge geometries, which it legitimately rejects elsewhere).
          if (expect <= (1ull << 40) &&
              (unsigned long long)buffer_size < expect) {
            fprintf(stderr,
                    "[oracle:geom-buffer] basic_info %ux%u x%u (bps=%zu) needs "
                    "%llu bytes but library demands only %zu\n",
                    info.xsize, info.ysize, channels, bytes_per_sample, expect,
                    buffer_size);
            std::abort();
          }
        }
      }
      // ---- end oracle ----

      pixels.assign(buffer_size, 0);
      if (JXL_DEC_SUCCESS != JxlDecoderSetImageOutBuffer(dec.get(), &format,
                                                         pixels.data(),
                                                         pixels.size())) {
        break;
      }
      have_image_buffer = true;
      continue;
    } else if (status == JXL_DEC_FULL_IMAGE) {
      // Keep going in case there are more frames; but also try a flush to
      // re-enter the render pipeline on an already-completed frame.
      if (have_image_buffer) {
        JxlDecoderFlushImage(dec.get());
      }
      continue;
    } else if (status == JXL_DEC_SUCCESS) {
      break;
    } else {
      // Any other status: stop.
      break;
    }
  }

  return 0;
}