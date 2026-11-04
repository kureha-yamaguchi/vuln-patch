// Sibling-bug harness for the DecreasePicBuff heap-use-after-free root cause.
// Opens a NEW public route into the SyncPictureResolutionExt / WelsRequestMem
// region via CWelsDecoder::DecodeFrame (legacy stride/width/height API), which
// no accepted harness exercises, then anchors on DecodeFrameNoDelay.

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

// Walk the NAL start-code delimited stream the same way the reference harness
// does, feeding each slice into whichever decode entry point is requested.
// Bytes-to-API mapping for the main payload is preserved: raw (ptr,len) per NAL.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  int iLevelSetting = (int) WELS_LOG_QUIET; // disable logging while fuzzing

  ISVCDecoder *pDecoder = NULL;
  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL)
    return 0;

  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // Buffer with 4-byte trailing start code so the scanner can terminate the
  // final NAL (same trick as the reference harness).
  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  memcpy(pBuf.get(), data, size);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy(pBuf.get() + size, &uiStartCode[0], 4);

  const int32_t iTotal = (int32_t)size;

  // Select, from the first byte, which public entry point drives THIS run.
  // This lets the fuzzer reach the region through the legacy DecodeFrame route
  // (new coverage) as well as the anchored DecodeFrameNoDelay route.
  const uint8_t uiMode = data[0] & 0x01;

  int32_t iBufPos = 0;
  while (iBufPos < iTotal) {
    int32_t i;
    for (i = 0; i < iTotal; i++) {
      if (((pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
            pBuf[iBufPos + i + 2] == 0 && pBuf[iBufPos + i + 3] == 1 && i > 0)) ||
          (pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
           pBuf[iBufPos + i + 2] == 1 && i > 0)) {
        break;
      }
    }
    int32_t iSliceSize = i;
    if (iSliceSize < 4) {
      if (iSliceSize == 0)
        break;
      iBufPos += iSliceSize;
      continue;
    }

    if (uiMode == 0) {
      // NEW ROUTE: legacy DecodeFrame (stride / width / height variant).
      // Internally: DecodeFrame -> DecodeFrame2 -> WelsDecodeBs ->
      // ConstructAccessUnit -> SyncPictureResolutionExt -> WelsRequestMem.
      unsigned char *pDataLegacy[3] = {NULL, NULL, NULL};
      int iStride[2] = {0, 0};
      int iWidth = 0;
      int iHeight = 0;
      pDecoder->DecodeFrame(pBuf.get() + iBufPos, iSliceSize,
                            pDataLegacy, iStride, iWidth, iHeight);
    } else {
      // ANCHOR ROUTE: reproduces the recorded PoC's path.
      SBufferInfo sDstBufInfo;
      memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
      unsigned char *pData[3] = {NULL, NULL, NULL};
      pDecoder->DecodeFrameNoDelay(pBuf.get() + iBufPos, iSliceSize,
                                   pData, &sDstBufInfo);
    }

    iBufPos += iSliceSize;
  }

  // Flush: end-of-stream drain through the anchored path to force any deferred
  // resolution-change / picture-buffer reallocation to run.
  int32_t iEndOfStreamFlag = 1;
  pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void *)&iEndOfStreamFlag);

  {
    SBufferInfo sDstBufInfo;
    memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
    unsigned char *pData[3] = {NULL, NULL, NULL};
    pDecoder->DecodeFrameNoDelay(NULL, 0, pData, &sDstBufInfo);
  }

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);

  return 0;
}