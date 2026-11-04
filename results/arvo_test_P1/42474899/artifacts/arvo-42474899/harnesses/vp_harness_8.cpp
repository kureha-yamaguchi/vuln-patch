// Sibling-route harness for the DecreasePicBuff heap-use-after-free.
// Keeps the reference harness's exact byte-to-API mapping (NAL-boundary
// slicing, trailing 0,0,0,1 pad, (ptr,len) passed straight through), but
// drives the slices into the region through the LEGACY public entry point
// ISVCDecoder::DecodeFrame (ppDst/pStride/width/height signature) instead of
// DecodeFrameNoDelay. DecodeFrame -> DecodeFrame2 -> WelsDecodeBs ->
// ConstructAccessUnit -> SyncPictureResolutionExt -> WelsRequestMem ->
// DecreasePicBuff is a route no accepted harness takes.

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

  // Same input buffer construction as the reference harness: copy the raw
  // bytes and append a 4-byte start-code sentinel so the boundary scan has a
  // terminator. This is what makes the recorded PoC a valid seed.
  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy(pBuf.get(), data, size);
  memcpy(pBuf.get() + size, &uiStartCode[0], 4);

  // Legacy DecodeFrame signature outputs.
  uint8_t* pData[3] = {NULL, NULL, NULL};
  int iStride[2] = {0, 0};
  int iWidth = 0;
  int iHeight = 0;

  // Also keep the DecodeFrame2 output-info struct available for the EOS flush.
  SBufferInfo sDstBufInfo;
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

  // Enable error-concealment option explicitly to keep the realloc/DecreasePicBuff
  // path reachable across resolution/ref-list changes (route exercise before the
  // anchored decode call).
  int iEcIdc = (int) ERROR_CON_SLICE_COPY;
  pDecoder->SetOption(DECODER_OPTION_ERROR_CON_IDC, &iEcIdc);

  while (1) {
    if (iBufPos >= (int32_t) size) {
      iEndOfStreamFlag = 1;
      pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
      break;
    }

    // Identical NAL-boundary scan to the reference harness: find the next
    // start code so each slice is handed to the API exactly as there.
    for (i = 0; i < (int32_t) size; i++) {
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

    // NEW ROUTE: drive the same (ptr, len) slice through the legacy
    // DecodeFrame entry point. This reaches WelsDecodeBs ->
    // ConstructAccessUnit -> SyncPictureResolutionExt -> WelsRequestMem ->
    // DecreasePicBuff via DecodeFrame2 called from DecodeFrame, a path the
    // accepted harnesses (which use DecodeFrameNoDelay) do not take.
    pData[0] = pData[1] = pData[2] = NULL;
    iStride[0] = iStride[1] = 0;
    iWidth = iHeight = 0;
    pDecoder->DecodeFrame(pBuf.get() + iBufPos, iSliceSize,
                          pData, iStride, iWidth, iHeight);

    iBufPos += iSliceSize;
  }

  // Final no-input flush through DecodeFrame2 as the console/NoDelay paths do,
  // to pump out any buffered picture and to run the reset/reorder logic after
  // the sequence changes that drive DecreasePicBuff.
  memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
  pData[0] = pData[1] = pData[2] = NULL;
  pDecoder->DecodeFrame2(NULL, 0, pData, &sDstBufInfo);

  // Pull decoder statistics as a benign extra route touching option-handling
  // code after the decode (does not interfere with the anchored crash path).
  SDecoderStatistics sStat;
  memset(&sStat, 0, sizeof(sStat));
  pDecoder->GetOption(DECODER_OPTION_GET_STATISTICS, &sStat);

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);

  return 0;
}