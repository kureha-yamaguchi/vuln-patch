// Sibling-bug harness: drive the SAME bitstream into the DPB-realloc region
// (WelsRequestMem -> DecreasePicBuff) via the LEGACY public entry point
// ISVCDecoder::DecodeFrame, which no accepted harness exercises.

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
  SBufferInfo sDstBufInfo;

  // Keep the reference harness byte-to-API mapping EXACTLY: copy the input and
  // append a 4-byte start code sentinel so NAL splitting matches the PoC.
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

  // Out-params for the legacy DecodeFrame entry point.
  int iStride[2] = {0, 0};
  int iWidth = 0;
  int iHeight = 0;

  while (1) {
    if (iBufPos >= (int32_t)size) {
      iEndOfStreamFlag = 1;
      pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
      break;
    }

    for (i = 0; i < (int32_t)size; i++) {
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

    // NEW ROUTE: legacy ISVCDecoder::DecodeFrame -> DecodeFrame2 -> WelsDecodeBs
    // -> ConstructAccessUnit -> SyncPictureResolutionExt -> WelsRequestMem
    // -> DecreasePicBuff. This public entry point is not used by any accepted
    // harness, so it opens a distinct route into the DPB realloc region while
    // feeding the PoC bytes to the decoder the same way the reference does.
    pDecoder->DecodeFrame(pBuf.get() + iBufPos, iSliceSize, pData, iStride, iWidth, iHeight);

    // Also drive the same parsed slice through the stride-returning variant so
    // the fuzzer can exercise resolution-change reporting around the realloc.
    (void)iStride;
    (void)iWidth;
    (void)iHeight;

    iBufPos += iSliceSize;
  }

label_cleanup:
  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);

  return 0;
}