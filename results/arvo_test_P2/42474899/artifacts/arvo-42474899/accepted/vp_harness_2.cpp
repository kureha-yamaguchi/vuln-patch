// Variant harness: drives the PoC bytes through the legacy ISVCDecoder::DecodeFrame
// entry point (DecodeFrame -> DecodeFrame2 -> WelsDecodeBs -> ConstructAccessUnit ->
// SyncPictureResolutionExt -> WelsRequestMem -> Increase/DecreasePicBuff) instead
// of DecodeFrameNoDelay, with an explicit flush call per slice. That mirrors the
// no-delay semantics, so the DPB resize path is still exercised.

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

static void CheckLegacyOutput (DECODING_STATE eState, unsigned char** ppDst,
                               int iWidth, int iHeight) {
  // If the legacy API reports success and hands back a picture,
  // the reported dimensions must be positive.
  if (eState == dsErrorFree && ppDst[0] != NULL && (iWidth <= 0 || iHeight <= 0)) {
    fprintf (stderr, "[oracle:legacy-dims] output picture with non-positive dims %d x %d\n",
             iWidth, iHeight);
    std::abort();
  }
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t* data, size_t size) {
  int32_t i;
  int32_t iBufPos = 0;
  int32_t iEndOfStreamFlag;
  int iLevelSetting = (int) WELS_LOG_QUIET;
  int32_t iSliceSize;
  ISVCDecoder* pDecoder = NULL;
  SDecodingParam sDecParam = {0};
  std::unique_ptr<uint8_t[]> pBuf (new uint8_t[size + 4]);
  uint8_t* pData[3] = {NULL};
  uint8_t uiStartCode[4] = {0, 0, 0, 1};

  if (size > 0)
    memcpy (pBuf.get(), data, size);
  memcpy (pBuf.get() + size, &uiStartCode[0], 4);

  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (WelsCreateDecoder (&pDecoder) != 0 || pDecoder == NULL)
    return 0;
  if (pDecoder->Initialize (&sDecParam) != 0) {
    WelsDestroyDecoder (pDecoder);
    return 0;
  }
  pDecoder->SetOption (DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  while (1) {
    if (iBufPos >= (int32_t)size) {
      iEndOfStreamFlag = 1;
      pDecoder->SetOption (DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
      // Final drain through the legacy entry point.
      {
        int iStride[2] = {0, 0};
        int iWidth = 0, iHeight = 0;
        pData[0] = pData[1] = pData[2] = NULL;
        DECODING_STATE eState = pDecoder->DecodeFrame (NULL, 0, pData, iStride, iWidth, iHeight);
        CheckLegacyOutput (eState, pData, iWidth, iHeight);
      }
      break;
    }

    for (i = 0; i < (int32_t)size; i++) {
      if ((pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 && pBuf[iBufPos + i + 2] == 0 &&
           pBuf[iBufPos + i + 3] == 1 && i > 0) ||
          (pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 && pBuf[iBufPos + i + 2] == 1 && i > 0)) {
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

    {
      // Legacy DecodeFrame route (different public entry point than DecodeFrameNoDelay).
      int iStride[2] = {0, 0};
      int iWidth = 0, iHeight = 0;
      pData[0] = pData[1] = pData[2] = NULL;
      DECODING_STATE eState = pDecoder->DecodeFrame (pBuf.get() + iBufPos, iSliceSize, pData,
                                                     iStride, iWidth, iHeight);
      CheckLegacyOutput (eState, pData, iWidth, iHeight);

      // Flush the pending AU immediately (instant-decode path) via the legacy API too.
      iStride[0] = iStride[1] = 0;
      iWidth = iHeight = 0;
      pData[0] = pData[1] = pData[2] = NULL;
      eState = pDecoder->DecodeFrame (NULL, 0, pData, iStride, iWidth, iHeight);
      CheckLegacyOutput (eState, pData, iWidth, iHeight);
    }
    iBufPos += iSliceSize;
  }

label_cleanup:
  pDecoder->Uninitialize ();
  WelsDestroyDecoder (pDecoder);

  return 0;
}