// Harness H4: route into WelsDec::ConstructAccessUnit via a NEW public entry point.
//
// Root cause under study: DecreasePicBuff / SyncPictureResolutionExt / WelsRequestMem
// assume the retained DPB pictures are consistent with the freshly-parsed SPS.
// A stream whose SPS shrinks the ref list while an old decoded picture dangles
// drives the Decrease path over freed SPicture memory.
//
// New route requirement: the accepted harnesses all go through DecodeFrameNoDelay /
// DecodeFrame2. This harness instead opens the region through CWelsDecoder::DecodeFrame
// (the legacy 6-arg entry point, in the "not yet exercised" list) which itself calls
// DecodeFrame2 -> WelsDecodeBs -> ConstructAccessUnit. We keep the reference harness's
// byte-to-API mapping EXACTLY (same NAL splitting on start codes, same per-slice
// DecodeFrame call, same EOS flush), so the recorded PoC still reaches the anchored
// ConstructAccessUnit/SyncPictureResolutionExt/WelsRequestMem/DecreasePicBuff chain.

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
  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));

  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};

  memcpy(pBuf.get(), data, size);
  memcpy(pBuf.get() + size, &uiStartCode[0], 4);

  // Same decode params as reference harness: full-decode AVC with slice-copy EC.
  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL)
    return 0;

  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // Output parameters for the legacy DecodeFrame entry point. This is the NEW
  // route: DecodeFrame (6-arg, pStride/iWidth/iHeight out-params) is not driven
  // by any accepted harness; it internally calls DecodeFrame2 -> WelsDecodeBs ->
  // ConstructAccessUnit, the region under study.
  unsigned char* pData[3] = {NULL, NULL, NULL};
  int iStride[2] = {0, 0};
  int iWidth = 0;
  int iHeight = 0;

  while (1) {
    if (iBufPos >= (int32_t)size) {
      iEndOfStreamFlag = 1;
      if (iEndOfStreamFlag)
        pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
      break;
    }

    // Identical NAL splitting to the reference harness: find the next start code.
    for (i = 0; i < (int32_t)size; i++) {
      if ((pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 && pBuf[iBufPos + i + 2] == 0
           && pBuf[iBufPos + i + 3] == 1 && i > 0)
          || (pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 && pBuf[iBufPos + i + 2] == 1 && i > 0)) {
        break;
      }
    }
    iSliceSize = i;
    if (iSliceSize < 4) {
      if (iSliceSize == 0) {
        goto label_cleanup;
      }
      iBufPos += iSliceSize;
      continue;
    }

    // Drive the SAME bytes through the new entry point. DecodeFrame reconstructs
    // the AU through ConstructAccessUnit / SyncPictureResolutionExt / WelsRequestMem
    // just like DecodeFrame2 does, so the PoC's shrink-and-dangle sequence reaches
    // DecreasePicBuff along a route no accepted harness walks.
    pData[0] = pData[1] = pData[2] = NULL;
    iStride[0] = iStride[1] = 0;
    iWidth = 0;
    iHeight = 0;
    pDecoder->DecodeFrame(pBuf.get() + iBufPos, iSliceSize, pData, iStride, iWidth, iHeight);

    iBufPos += iSliceSize;
  }

label_cleanup:
  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);

  return 0;
}