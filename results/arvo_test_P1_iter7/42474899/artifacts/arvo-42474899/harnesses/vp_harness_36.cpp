// Harness H4: drive ConstructAccessUnit's trust-the-AU-SPS assumption through a
// NEW public route — CWelsDecoder::DecodeFrame (the legacy stride/width/height
// output API) — which no accepted harness calls. We keep the reference harness's
// exact byte-to-API mapping (append a trailing 00 00 00 01 start code, split the
// buffer on start-code prefixes, feed each NAL slice verbatim) so the recorded
// PoC remains a valid seed, but we deliver the slices through DecodeFrame instead
// of DecodeFrameNoDelay. DecodeFrame calls DecodeFrame2 -> WelsDecodeBs ->
// ConstructAccessUnit -> SyncPictureResolutionExt -> WelsRequestMem ->
// DecreasePicBuff, the same root-cause region, but via a public entry point and
// call-order the set has not walked.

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
  int iLevelSetting = (int) WELS_LOG_QUIET;

  ISVCDecoder *pDecoder = NULL;
  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));

  // Append trailing start code, exactly as the reference harness does.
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

  // Legacy DecodeFrame output parameters.
  uint8_t* pData[3] = {NULL, NULL, NULL};
  int pStride[2] = {0, 0};
  int iWidth = 0;
  int iHeight = 0;

  // Split on start-code prefixes the same way the reference harness does,
  // but deliver each NAL unit through the legacy CWelsDecoder::DecodeFrame API
  // (a distinct public entry point no accepted harness exercises).
  while (1) {
    if (iBufPos >= (int32_t)size) {
      int32_t iEndOfStreamFlag = 1;
      pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
      break;
    }

    int32_t iSliceSize;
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
        break;
      iBufPos += iSliceSize;
      continue;
    }

    pData[0] = pData[1] = pData[2] = NULL;
    pStride[0] = pStride[1] = 0;
    iWidth = 0;
    iHeight = 0;

    // NEW ROUTE: legacy DecodeFrame entry point into the same region
    // (DecodeFrame -> DecodeFrame2 -> WelsDecodeBs -> ConstructAccessUnit
    //  -> SyncPictureResolutionExt -> WelsRequestMem -> DecreasePicBuff).
    pDecoder->DecodeFrame(pBuf.get() + iBufPos, iSliceSize,
                          pData, pStride, iWidth, iHeight);

    iBufPos += iSliceSize;
  }

  // Flush through the same legacy entry point.
  pData[0] = pData[1] = pData[2] = NULL;
  pStride[0] = pStride[1] = 0;
  iWidth = 0;
  iHeight = 0;
  pDecoder->DecodeFrame(NULL, 0, pData, pStride, iWidth, iHeight);

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
  return 0;
}