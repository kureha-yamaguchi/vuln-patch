// Sibling-route harness: drive the same PoC byte split through DecodeFrame2
// (a distinct public entry into WelsDecodeBs -> ConstructAccessUnit ->
//  SyncPictureResolutionExt -> WelsRequestMem -> DecreasePicBuff) rather than
// through DecodeFrameNoDelay, and additionally flush pending pictures via a
// final DecodeFrame2(NULL,0,...) drain so the re-entrant end-of-stream path
// and the ReorderPicturesInDisplay / CheckAndFinishLastPic routes are exercised.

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
  SDecodingParam sDecParam;
  SBufferInfo sDstBufInfo;

  memset(&sDecParam, 0, sizeof(sDecParam));

  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  uint8_t* pData[3] = {NULL};
  uint8_t uiStartCode[4] = {0, 0, 0, 1};

  memcpy(pBuf.get(), data, size);
  memcpy(pBuf.get() + size, &uiStartCode[0], 4);
  memset(&sDstBufInfo, 0, sizeof(SBufferInfo));

  // Match reference harness configuration exactly so the recorded PoC remains
  // a valid seed: parse-only MUST be false for the DecodeFrame2 path.
  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  sDecParam.bParseOnly = false;

  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL) {
    return 0;
  }
  pDecoder->Initialize(&sDecParam);
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // Same slice-splitting loop as the reference harness, but each slice is
  // driven through DecodeFrame2 directly (a different public entry point into
  // the touched region than DecodeFrameNoDelay).
  while (1) {
    if (iBufPos >= (int32_t)size) {
      iEndOfStreamFlag = 1;
      if (iEndOfStreamFlag)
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

    // Primary (anchored) call: feed the exact PoC slice bytes through the
    // sibling public entry DecodeFrame2. This reaches WelsDecodeBs ->
    // ConstructAccessUnit -> SyncPictureResolutionExt -> WelsRequestMem ->
    // DecreasePicBuff along a route DecodeFrameNoDelay does not take directly.
    memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
    pData[0] = pData[1] = pData[2] = NULL;
    pDecoder->DecodeFrame2(pBuf.get() + iBufPos, iSliceSize, pData, &sDstBufInfo);

    // Drain any buffered picture immediately (re-entrant DecodeFrame2(NULL,0)),
    // which re-enters WelsDecodeBs with end-of-stream and flushes the display
    // reorder queue -- exercising CheckAndFinishLastPic / ReorderPicturesInDisplay
    // between resolution-changing AUs, a route the reference harness never hits
    // between slices.
    memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
    pData[0] = pData[1] = pData[2] = NULL;
    pDecoder->DecodeFrame2(NULL, 0, pData, &sDstBufInfo);

    iBufPos += iSliceSize;
  }

  // Final flush after end-of-stream signalled.
  memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
  pData[0] = pData[1] = pData[2] = NULL;
  pDecoder->DecodeFrame2(NULL, 0, pData, &sDstBufInfo);

label_cleanup:
  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);

  return 0;
}