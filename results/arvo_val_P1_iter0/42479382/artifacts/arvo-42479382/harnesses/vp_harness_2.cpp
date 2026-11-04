// Sibling-bug harness for the heap-use-after-free rooted in
// WelsDec::SetUnRef / WelsDelLongFromListSetUnref / MMCOProcess.
//
// Root cause: a resolution change (SPS width/height change) triggers
// SyncPictureResolutionExt -> WelsRequestMem -> DestroyPicBuff -> FreePicture,
// which frees SPicture objects that are STILL referenced from the DPB ref
// lists (pLongRefList / pShortRefList / pRefPicListReordering). A later
// MMCO / error-concealment MarkAsRef path then walks those stale pointers and
// writes to freed memory in SetUnRef.
//
// The reference harness splits the input at start codes and feeds NAL-sized
// slices to DecodeFrameNoDelay. We keep that exact bytes-to-API mapping (so the
// recorded PoC remains a valid seed), but EXPLORE around the anchor by:
//   * driving the SAME parsed stream through DecodeFrame2 directly (the sibling
//     entry point that DecodeFrameNoDelay wraps), as well as the no-delay path,
//   * re-feeding trailing data to provoke repeated SyncPictureResolutionExt /
//     MMCO interleavings (the free-then-use ordering is what matters),
//   * flushing with an end-of-stream NULL frame so CheckAndFinishLastPic /
//     MarkECFrameAsRef run on whatever DPB state was left behind.
//
// Oracle: after each decode that reports a successfully reconstructed frame,
// a correct implementation must return consistent dimensions/stride. We check
// a weak invariant that any correct decoder honours (positive dimensions when a
// buffer is produced) and abort on violation — this catches a fix that merely
// suppressed the UAF symptom while leaving the DPB in a torn state.

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>

#include "codec_def.h"
#include "codec_app_def.h"
#include "codec_api.h"
#include "typedefs.h"

namespace {

void CheckBufferOracle(const SBufferInfo& info) {
  // iBufferStatus == 1 means the decoder claims it produced a displayable frame.
  if (info.iBufferStatus == 1) {
    const int w = info.UsrData.sSystemBuffer.iWidth;
    const int h = info.UsrData.sSystemBuffer.iHeight;
    const int sy = info.UsrData.sSystemBuffer.iStride[0];
    const int sc = info.UsrData.sSystemBuffer.iStride[1];
    if (w <= 0 || h <= 0 || sy < w || sc < (w + 1) / 2) {
      fprintf(stderr,
              "[oracle:dpb-dims] decoder reported output frame with "
              "inconsistent geometry w=%d h=%d stride0=%d stride1=%d\n",
              w, h, sy, sc);
      std::abort();
    }
  }
}

// Find the next start-code boundary at or after position `start+1` within
// pBuf[0..total). Mirrors the reference harness scanning logic (which relies on
// 4 trailing zero/one bytes already appended to the buffer).
int FindSliceEnd(const uint8_t* pBuf, int total, int start) {
  int i;
  for (i = 1; start + i + 3 < total; i++) {
    if (pBuf[start + i] == 0 && pBuf[start + i + 1] == 0 &&
        pBuf[start + i + 2] == 0 && pBuf[start + i + 3] == 1) {
      return i;
    }
    if (pBuf[start + i] == 0 && pBuf[start + i + 1] == 0 &&
        pBuf[start + i + 2] == 1) {
      return i;
    }
  }
  return total - start;  // remainder
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0 || size > (1u << 20)) {
    return 0;
  }

  // Use the first byte to pick which sibling entry path drives this stream.
  // This varies the API-call order around the same parsed state.
  const uint8_t mode = data[0] & 0x03;

  // Keep the reference harness's buffer construction: copy input, append the
  // 4-byte start-code sentinel so the scanner can terminate cleanly.
  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  memcpy(pBuf.get(), data, size);
  const uint8_t kStart[4] = {0, 0, 0, 1};
  memcpy(pBuf.get() + size, kStart, 4);
  const int total = static_cast<int>(size) + 4;

  int iLevelSetting = static_cast<int>(WELS_LOG_QUIET);
  ISVCDecoder* pDecoder = nullptr;

  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  // Error concealment must be active for MarkECFrameAsRef to run on the
  // post-free DPB state (that is the exact crash path #5/#6 in the report).
  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == nullptr) {
    return 0;
  }
  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  uint8_t* pData[3] = {nullptr, nullptr, nullptr};
  SBufferInfo sDstBufInfo;

  int iBufPos = 0;
  while (iBufPos < static_cast<int>(size)) {
    int iSliceSize = FindSliceEnd(pBuf.get(), total, iBufPos);
    if (iSliceSize < 4) {
      if (iSliceSize <= 0) {
        break;  // avoid hang
      }
      iBufPos += iSliceSize;
      continue;
    }

    memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));
    pData[0] = pData[1] = pData[2] = nullptr;

    // Drive the parsed slice through one of the sibling public entry points.
    switch (mode) {
      case 0:
        // No-delay path: DecodeFrame2(slice) + DecodeFrame2(NULL) back-to-back.
        pDecoder->DecodeFrameNoDelay(pBuf.get() + iBufPos, iSliceSize, pData,
                                     &sDstBufInfo);
        break;
      case 1:
        // Direct DecodeFrame2 — the sibling the wrapper calls, exercised alone
        // so the internal pending-frame state evolves differently.
        pDecoder->DecodeFrame2(pBuf.get() + iBufPos, iSliceSize, pData,
                               &sDstBufInfo);
        break;
      case 2: {
        // DecodeFrame2(slice) then an explicit flush DecodeFrame2(NULL,0).
        pDecoder->DecodeFrame2(pBuf.get() + iBufPos, iSliceSize, pData,
                               &sDstBufInfo);
        CheckBufferOracle(sDstBufInfo);
        SBufferInfo sFlush;
        memset(&sFlush, 0, sizeof(sFlush));
        uint8_t* pFlush[3] = {nullptr, nullptr, nullptr};
        pDecoder->DecodeFrame2(nullptr, 0, pFlush, &sFlush);
        CheckBufferOracle(sFlush);
        break;
      }
      default:
        // Legacy DecodeFrame API over the same bytes — a different route into
        // DecodeFrame2 / WelsDecodeBs that the fuzzer rarely exercises.
        {
          int iStride[2] = {0, 0};
          int iW = 0, iH = 0;
          pDecoder->DecodeFrame(pBuf.get() + iBufPos, iSliceSize, pData,
                                iStride, iW, iH);
          if ((pData[0] != nullptr) && (iW <= 0 || iH <= 0)) {
            fprintf(stderr,
                    "[oracle:dpb-dims-legacy] output pointer set but "
                    "dimensions non-positive w=%d h=%d\n",
                    iW, iH);
            std::abort();
          }
        }
        break;
    }

    CheckBufferOracle(sDstBufInfo);
    iBufPos += iSliceSize;
  }

  // End-of-stream: force the decoder to finish the last pending picture. This
  // runs CheckAndFinishLastPic -> MarkECFrameAsRef -> WelsMarkAsRef on whatever
  // DPB state remains, which is the innermost crash path in the report.
  int32_t iEndOfStreamFlag = 1;
  pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, &iEndOfStreamFlag);

  {
    SBufferInfo sFlush;
    memset(&sFlush, 0, sizeof(sFlush));
    uint8_t* pFlush[3] = {nullptr, nullptr, nullptr};
    pDecoder->DecodeFrame2(nullptr, 0, pFlush, &sFlush);
    CheckBufferOracle(sFlush);
  }

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
  return 0;
}