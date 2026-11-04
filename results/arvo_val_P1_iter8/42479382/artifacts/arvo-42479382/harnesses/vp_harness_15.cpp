// H6 harness: drive MarkECFrameAsRef / WelsMarkAsRef through the complete-AU
// decode path after a resolution change, so reference marking runs over a
// reallocated pic buffer with stale ref-list pointers.
//
// Route choices distinct from prior harnesses:
//  - uses DecodeFrame (the legacy 6-arg public entry point, NOT yet exercised)
//    in addition to DecodeFrameNoDelay to drive the same bytes into the region;
//  - splits the input into explicitly carved AUs so the fuzzer owns NAL
//    boundaries, resolution fields and ref-marking opcodes, and feeds each AU
//    separately to cross an AU boundary inside WelsDecodeBs.
//
// The anchor mapping is preserved: raw bytes (with appended start code) are
// handed straight to the decode API exactly like the reference harness.

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <memory>

#include "codec_def.h"
#include "codec_app_def.h"
#include "codec_api.h"
#include "read_config.h"
#include "typedefs.h"
#include "measure_time.h"

// Scan for the next NAL boundary (0001 or 001) starting after index 0.
static int32_t NextNalBoundary(const uint8_t* p, int32_t start, int32_t len) {
  for (int32_t i = start; i + 3 < len; ++i) {
    if (i > start) {
      if (p[i] == 0 && p[i + 1] == 0 && p[i + 2] == 0 && p[i + 3] == 1)
        return i;
      if (p[i] == 0 && p[i + 1] == 0 && p[i + 2] == 1)
        return i;
    }
  }
  return len;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 8) return 0;

  // Build a buffer that always starts with a start code so DetectStartCodePrefix
  // succeeds, then append the raw fuzz bytes verbatim (anchor mapping), and a
  // trailing start code to delimit the last NAL. We do NOT re-encode the PoC:
  // if the PoC already begins with a start code, the library simply sees an
  // empty leading NAL and skips on; the bytes-to-API mapping is preserved.
  const uint8_t kStart[4] = {0, 0, 0, 1};
  size_t total = 4 + size + 4;
  std::unique_ptr<uint8_t[]> pBuf(new (std::nothrow) uint8_t[total]);
  if (!pBuf) return 0;
  memcpy(pBuf.get(), kStart, 4);
  memcpy(pBuf.get() + 4, data, size);
  memcpy(pBuf.get() + 4 + size, kStart, 4);
  int32_t iTotal = (int32_t)total;

  ISVCDecoder *pDecoder = NULL;
  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL)
    return 0;

  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  // Error concealment enabled: this keeps the EC ref-marking path alive while
  // the complete-AU path (DecodeCurrentAccessUnit -> WelsMarkAsRef) is the
  // intended route for H6. Enabling EC does not block the non-EC marking.
  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }

  int iLevel = (int)WELS_LOG_QUIET;
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevel);

  SBufferInfo sDstBufInfo;
  uint8_t* pData[3] = {NULL, NULL, NULL};

  // Feed each carved NAL/AU separately. Crossing explicit boundaries forces
  // WelsDecodeBs -> CheckAndFinishLastPic to run between units, giving the
  // resolution-change -> reallocation -> stale-ref-marking sequence a chance
  // to straddle an AU boundary, which is where WelsMarkAsRef runs.
  int32_t pos = 0;
  int iters = 0;
  try {
    while (pos < iTotal && iters < 512) {
      int32_t next = NextNalBoundary(pBuf.get(), pos, iTotal);
      int32_t chunk = next - pos;
      if (chunk <= 0) break;

      memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));
      pData[0] = pData[1] = pData[2] = NULL;

      // Primary route: complete-AU no-delay decode (anchors the PoC).
      pDecoder->DecodeFrameNoDelay(pBuf.get() + pos, chunk, pData, &sDstBufInfo);

      // Secondary route: legacy 6-arg DecodeFrame entry point, not exercised by
      // any accepted harness. Drive the SAME bytes through it so on the fixed
      // build the fuzzer explores this alternate public path too. It funnels
      // into DecodeFrame2 -> WelsDecodeBs -> CheckAndFinishLastPic as well.
      {
        int stride[2] = {0, 0};
        int w = 0, h = 0;
        unsigned char* pOut[3] = {NULL, NULL, NULL};
        pDecoder->DecodeFrame(pBuf.get() + pos, chunk, pOut, stride, w, h);
      }

      pos = next;
      ++iters;
    }

    // Flush: deliver an end-of-stream decode to force CheckAndFinishLastPic to
    // finalize any pending picture through the marking path.
    memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));
    pData[0] = pData[1] = pData[2] = NULL;
    int32_t eos = 1;
    pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, &eos);
    pDecoder->DecodeFrameNoDelay(NULL, 0, pData, &sDstBufInfo);
  } catch (...) {
    pDecoder->Uninitialize();
    WelsDestroyDecoder(pDecoder);
    return 0;
  }

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
  return 0;
}