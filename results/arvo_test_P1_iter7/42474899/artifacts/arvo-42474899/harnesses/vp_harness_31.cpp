// Variant-analysis harness for H4: WelsDec::ConstructAccessUnit
//
// Root cause under study: ConstructAccessUnit sets pCtx->pSps/pPps from the
// freshly-parsed AU and decides to call SyncPictureResolutionExt purely on
// bNewSeqBegin, trusting that the AU's SPS matches the existing DPB state. A
// stream that changes iNumRefFrames (and/or resolution) across sequences while
// an old decoded picture is still retained drives SyncPictureResolutionExt ->
// WelsRequestMem -> DecreasePicBuff, where the stale pPreviousDecodedPictureInDpb
// / ppPic carry-over assumption produces a UAF.
//
// NEW ROUTE: this harness opens a public entry point no accepted harness uses --
// CWelsDecoder::DecodeFrame (the legacy stride-based decode API). It drives the
// PoC bytes through DecodeFrame (not DecodeFrameNoDelay / DecodeFrame2) using the
// exact same byte-to-API mapping as the reference harness (whole NAL-split slice
// buffers, no prefix, no re-encoding), so the seeded PoC still reaches
// ConstructAccessUnit / SyncPictureResolutionExt along a distinct dispatcher path.
//
// DecodeFrame internally calls DecodeFrame2 -> WelsDecodeBs -> ConstructAccessUnit,
// so the DPB shrink-and-dangle logic is exercised, but through a public entry
// point (DecodeFrame) that no accepted harness in this set calls.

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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  int32_t i;
  int32_t iBufPos = 0;
  int32_t iEndOfStreamFlag;
  int iLevelSetting = (int) WELS_LOG_QUIET; // disable logging while fuzzing
  int32_t iSliceSize;
  ISVCDecoder *pDecoder = NULL;
  SDecodingParam sDecParam = {0};

  // Keep the reference harness's byte-to-API mapping EXACTLY: copy input and
  // append a trailing start code so the NAL splitter terminates cleanly.
  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy(pBuf.get(), data, size);
  memcpy(pBuf.get() + size, &uiStartCode[0], 4);

  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL)
    return 0;

  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // Outputs for the legacy stride-based DecodeFrame API.
  unsigned char* pData[3] = {NULL, NULL, NULL};
  int iStride[2] = {0, 0};
  int iDecWidth = 0;
  int iDecHeight = 0;

  while (1) {
    if (iBufPos >= (int32_t)size) {
      iEndOfStreamFlag = 1;
      pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
      break;
    }

    // Same NAL-boundary scan as the reference harness.
    for (i = 0; i < (int32_t)size; i++) {
      if ((pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
           pBuf[iBufPos + i + 2] == 0 && pBuf[iBufPos + i + 3] == 1 && i > 0) ||
          (pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
           pBuf[iBufPos + i + 2] == 1 && i > 0)) {
        break;
      }
    }
    iSliceSize = i;
    if (iSliceSize < 4) {
      if (iSliceSize == 0)
        goto label_cleanup;
      iBufPos += iSliceSize;
      continue;
    }

    // NEW ROUTE: drive the same bytes through the legacy DecodeFrame entry
    // point. This dispatches through DecodeFrame2 -> WelsDecodeBs ->
    // ConstructAccessUnit -> SyncPictureResolutionExt -> WelsRequestMem, i.e.
    // the exact region this set targets, via a public API no accepted harness
    // calls.
    pData[0] = pData[1] = pData[2] = NULL;
    iStride[0] = iStride[1] = 0;
    iDecWidth = iDecHeight = 0;
    pDecoder->DecodeFrame(pBuf.get() + iBufPos, iSliceSize,
                          pData, iStride, iDecWidth, iDecHeight);

    iBufPos += iSliceSize;
  }

label_cleanup:
  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);

  return 0;
}