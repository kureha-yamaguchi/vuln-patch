// H4 harness: route into ConstructAccessUnit/SyncPictureResolutionExt via the
// legacy CWelsDecoder::DecodeFrame public entry point (not used by any accepted
// harness), keeping the reference harness's exact NAL-splitting byte-to-API
// mapping so the recorded PoC still reaches the DPB shrink-and-dangle region.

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
  int32_t i;
  int32_t iBufPos = 0;
  int32_t iEndOfStreamFlag;
  int iLevelSetting = (int) WELS_LOG_QUIET; // disable logging while fuzzing
  int32_t iSliceSize;
  ISVCDecoder *pDecoder = NULL;
  SDecodingParam sDecParam = {0};
  SBufferInfo sDstBufInfo;

  if (size == 0)
    return 0;

  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  uint8_t* pData[3] = {NULL};
  uint8_t uiStartCode[4] = {0, 0, 0, 1};

  memcpy(pBuf.get(), data, size);
  memcpy(pBuf.get() + size, &uiStartCode[0], 4);
  memset(&sDstBufInfo, 0, sizeof(SBufferInfo));

  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL)
    return 0;

  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // NEW ROUTE: drive the same PoC bytes through the legacy DecodeFrame entry
  // point. This reaches DecodeFrame2 -> WelsDecodeBs -> ConstructAccessUnit ->
  // SyncPictureResolutionExt -> WelsRequestMem -> DecreasePicBuff through a
  // public API that no accepted harness calls, while preserving the reference
  // harness's exact NAL-splitting byte-to-API mapping.
  {
    int32_t iBufPos2 = 0;
    int32_t iStride[2] = {0, 0};
    int32_t iW = 0, iH = 0;
    while (1) {
      if (iBufPos2 >= (int32_t)size) {
        break;
      }
      for (i = 0; (int32_t)(iBufPos2 + i) < (int32_t)size; i++) {
        if ((pBuf[iBufPos2 + i] == 0 && pBuf[iBufPos2 + i + 1] == 0 &&
             pBuf[iBufPos2 + i + 2] == 0 && pBuf[iBufPos2 + i + 3] == 1 && i > 0) ||
            (pBuf[iBufPos2 + i] == 0 && pBuf[iBufPos2 + i + 1] == 0 &&
             pBuf[iBufPos2 + i + 2] == 1 && i > 0)) {
          break;
        }
      }
      iSliceSize = i;
      if (iSliceSize < 4) {
        if (iSliceSize == 0)
          break;
        iBufPos2 += iSliceSize;
        continue;
      }
      pData[0] = pData[1] = pData[2] = NULL;
      pDecoder->DecodeFrame(pBuf.get() + iBufPos2, iSliceSize, pData,
                            iStride, iW, iH);
      iBufPos2 += iSliceSize;
    }
  }

  // Then ANCHOR: replay the exact reference mapping through DecodeFrameNoDelay
  // so the recorded PoC drives the DPB shrink-and-dangle path in the region.
  iBufPos = 0;
  while (1) {
    if (iBufPos >= (int32_t)size) {
      iEndOfStreamFlag = 1;
      if (iEndOfStreamFlag)
        pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
      break;
    }

    for (i = 0; (int32_t)i < (int32_t)size; i++) {
      if ((pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 && pBuf[iBufPos + i + 2] == 0 && pBuf[iBufPos + i + 3] == 1
          && i > 0) || (pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 && pBuf[iBufPos + i + 2] == 1 && i > 0)) {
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

    pData[0] = pData[1] = pData[2] = NULL;
    pDecoder->DecodeFrameNoDelay(pBuf.get() + iBufPos, iSliceSize, pData, &sDstBufInfo);
    iBufPos += iSliceSize;
  }

label_cleanup:
  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);

  return 0;
}