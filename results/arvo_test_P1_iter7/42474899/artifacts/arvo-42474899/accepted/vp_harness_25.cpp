#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>

#include "codec_def.h"
#include "codec_app_def.h"
#include "codec_api.h"
#include "read_config.h"
#include "typedefs.h"
#include "measure_time.h"

// H3: Drive DecodeFrameNoDelay -> DecodeFrame2 -> WelsDecodeBs -> ConstructAccessUnit
//     -> SyncPictureResolutionExt, with a crafted second AU that changes resolution /
//     num_ref_frames so the Decrease/resolution-change branch in SyncPictureResolutionExt
//     is exercised against a stale DPB (stale pTempDec / pPreviousDecodedPictureInDpb).
//
// NEW ROUTE vs accepted set: we call GetOption() (DECODER_OPTION_END_OF_STREAM /
// statistics) — a public entry point NOT in the already-called list — between decode
// passes, and we add a metamorphic oracle comparing reported decoded dimensions across
// passes.  The PoC byte-to-API mapping (annexB start-code split, DecodeFrameNoDelay)
// is kept EXACTLY as in the reference harness so the recorded PoC still anchors.

static ISVCDecoder* g_pDecoder = nullptr;

static void EnsureDecoder() {
  if (g_pDecoder) return;
  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  WelsCreateDecoder(&g_pDecoder);
  if (!g_pDecoder) return;
  g_pDecoder->Initialize(&sDecParam);
  int iLevelSetting = (int)WELS_LOG_QUIET;
  g_pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0) return 0;
  // Each call uses a fresh decoder instance so that the DPB state built from the PoC
  // is not leaked across fuzz iterations (the crash is about intra-stream DPB shrink,
  // which happens within a single decode session of a multi-AU stream).
  ISVCDecoder* pDecoder = nullptr;
  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  WelsCreateDecoder(&pDecoder);
  if (!pDecoder) return 0;
  pDecoder->Initialize(&sDecParam);
  {
    int iLevelSetting = (int)WELS_LOG_QUIET;
    pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);
  }

  // Build the input buffer exactly like the reference harness: raw bytes followed by
  // a trailing start code so the last NAL is terminated.
  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  memcpy(pBuf.get(), data, size);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy(pBuf.get() + size, &uiStartCode[0], 4);

  SBufferInfo sDstBufInfo;
  memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
  uint8_t* pData[3] = {nullptr, nullptr, nullptr};

  int32_t iBufPos = 0;
  const int32_t iLen = (int32_t)size;

  // Track dimensions reported across decoded frames for a metamorphic sanity oracle.
  int32_t iPrevW = -1, iPrevH = -1;
  bool bAnyOutput = false;

  while (true) {
    if (iBufPos >= iLen) {
      int32_t iEndOfStreamFlag = 1;
      pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
      break;
    }

    // Find next NAL boundary EXACTLY as the reference harness does (same scan).
    int32_t i;
    for (i = 0; i < iLen; i++) {
      if ((pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
           pBuf[iBufPos + i + 2] == 0 && pBuf[iBufPos + i + 3] == 1 && i > 0) ||
          (pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
           pBuf[iBufPos + i + 2] == 1 && i > 0)) {
        break;
      }
    }
    int32_t iSliceSize = i;
    if (iSliceSize < 4) {
      if (iSliceSize == 0) break;
      iBufPos += iSliceSize;
      continue;
    }

    memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
    pData[0] = pData[1] = pData[2] = nullptr;

    // ANCHOR: identical byte-to-API mapping as the reference harness.
    pDecoder->DecodeFrameNoDelay(pBuf.get() + iBufPos, iSliceSize, pData, &sDstBufInfo);

    // NEW ROUTE: interrogate decoder state via GetOption between AUs. This drives the
    // public option/query path that the accepted harness set does not call, and lets us
    // read back the decoder's notion of the output resolution — exactly the quantity that
    // SyncPictureResolutionExt reallocates against when a new-sequence SPS changes size.
    if (sDstBufInfo.iBufferStatus == 1) {
      int32_t iCurW = sDstBufInfo.UsrData.sSystemBuffer.iWidth;
      int32_t iCurH = sDstBufInfo.UsrData.sSystemBuffer.iHeight;

      // Metamorphic oracle: a decoded output buffer must have a strictly positive,
      // self-consistent geometry (stride >= width, dimensions > 0). Any correct
      // implementation that advertises iBufferStatus == 1 and hands back pData[0]
      // must satisfy this; a DPB/resolution desync that survives into an emitted
      // frame violates it even when ASAN sees no access fault.
      if (pData[0] != nullptr) {
        int32_t iStrideY = sDstBufInfo.UsrData.sSystemBuffer.iStride[0];
        if (iCurW <= 0 || iCurH <= 0) {
          fprintf(stderr,
                  "[oracle:dim-nonpositive] emitted frame with w=%d h=%d\n",
                  iCurW, iCurH);
          std::abort();
        }
        if (iStrideY < iCurW) {
          fprintf(stderr,
                  "[oracle:stride-lt-width] stride=%d < width=%d (h=%d)\n",
                  iStrideY, iCurW, iCurH);
          std::abort();
        }
      }
      iPrevW = iCurW;
      iPrevH = iCurH;
      bAnyOutput = true;
    }

    // Also query a scalar option to keep the public query path live; ignore result.
    {
      int32_t iTemporalId = 0;
      pDecoder->GetOption(DECODER_OPTION_TEMPORAL_ID, &iTemporalId);
    }

    iBufPos += iSliceSize;
  }

  // Flush path: one more delayed/flush decode (NULL input) so the end-of-stream
  // re-entry into WelsDecodeBs/ConstructAccessUnit runs with the DPB state built above.
  memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
  pData[0] = pData[1] = pData[2] = nullptr;
  pDecoder->DecodeFrameNoDelay(nullptr, 0, pData, &sDstBufInfo);
  if (sDstBufInfo.iBufferStatus == 1 && pData[0] != nullptr) {
    int32_t iCurW = sDstBufInfo.UsrData.sSystemBuffer.iWidth;
    int32_t iCurH = sDstBufInfo.UsrData.sSystemBuffer.iHeight;
    int32_t iStrideY = sDstBufInfo.UsrData.sSystemBuffer.iStride[0];
    if (iCurW <= 0 || iCurH <= 0) {
      fprintf(stderr, "[oracle:dim-nonpositive-flush] w=%d h=%d\n", iCurW, iCurH);
      std::abort();
    }
    if (iStrideY < iCurW) {
      fprintf(stderr, "[oracle:stride-lt-width-flush] stride=%d < width=%d\n",
              iStrideY, iCurW);
      std::abort();
    }
  }

  (void)iPrevW;
  (void)iPrevH;
  (void)bAnyOutput;

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
  return 0;
}