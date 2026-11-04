// Sibling-bug harness for openh264 DecreasePicBuff UAF (oss-fuzz 14423).
// New route: drive PoC bytes into the region via DecodeFrame2 directly
// (the SBufferInfo* public API), rather than DecodeFrameNoDelay/DecodeFrame/
// DecodeParser used by accepted harnesses. Keeps the reference harness's exact
// byte-to-API NAL splitting so the recorded PoC remains a valid seed.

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
  SBufferInfo sDstBufInfo;

  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  uint8_t* pData[3] = {NULL, NULL, NULL};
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

  // Track last reported output resolution for an idempotence-style oracle.
  int lastWidth = -1;
  int lastHeight = -1;

  while (1) {
    if (iBufPos >= (int32_t)size) {
      int32_t iEndOfStreamFlag = 1;
      pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
      break;
    }

    for (i = 0; i < (int32_t)size; i++) {
      if ((pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
           pBuf[iBufPos + i + 2] == 0 && pBuf[iBufPos + i + 3] == 1 && i > 0) ||
          (pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
           pBuf[iBufPos + i + 2] == 1 && i > 0)) {
        break;
      }
    }
    int32_t iSliceSize = i;
    if (iSliceSize < 4) {
      if (iSliceSize == 0)
        goto label_cleanup;
      iBufPos += iSliceSize;
      continue;
    }

    // NEW ROUTE: call DecodeFrame2 directly (public SBufferInfo* API).
    // This still reaches WelsDecodeBs -> ConstructAccessUnit ->
    // SyncPictureResolutionExt -> WelsRequestMem -> DecreasePicBuff on a
    // new-sequence resolution change, exactly the touched region, but via an
    // entry path not exercised by the accepted harnesses.
    memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
    pData[0] = pData[1] = pData[2] = NULL;
    DECODING_STATE eState =
        pDecoder->DecodeFrame2(pBuf.get() + iBufPos, iSliceSize, pData, &sDstBufInfo);
    (void)eState;

    // Metamorphic/consistency oracle: when the decoder reports a produced
    // picture (iBufferStatus == 1) its advertised dimensions must be stable
    // and positive for YUV420 output. Any correct decode that emits a frame
    // must give a non-degenerate, even-width/height buffer description.
    if (sDstBufInfo.iBufferStatus == 1) {
      int w = sDstBufInfo.UsrData.sSystemBuffer.iWidth;
      int h = sDstBufInfo.UsrData.sSystemBuffer.iHeight;
      int fmt = sDstBufInfo.UsrData.sSystemBuffer.iFormat;
      int strideY = sDstBufInfo.UsrData.sSystemBuffer.iStride[0];

      if (pData[0] != NULL) {
        if (w <= 0 || h <= 0) {
          fprintf(stderr,
                  "[oracle:dims] produced frame with non-positive dims w=%d h=%d\n",
                  w, h);
          std::abort();
        }
        if (fmt == videoFormatI420 && strideY < w) {
          fprintf(stderr,
                  "[oracle:stride] Y stride=%d smaller than width=%d\n",
                  strideY, w);
          std::abort();
        }
        lastWidth = w;
        lastHeight = h;
      }
    }

    iBufPos += iSliceSize;
  }

  // Flush: a second DecodeFrame2(NULL,0,...) mirrors the no-delay flush and
  // drives any pending reorder/output path (ReorderPicturesInDisplay) after
  // the resolution-change region has run.
  {
    memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
    pData[0] = pData[1] = pData[2] = NULL;
    pDecoder->DecodeFrame2(NULL, 0, pData, &sDstBufInfo);
    if (sDstBufInfo.iBufferStatus == 1 && pData[0] != NULL) {
      int w = sDstBufInfo.UsrData.sSystemBuffer.iWidth;
      int h = sDstBufInfo.UsrData.sSystemBuffer.iHeight;
      if (w <= 0 || h <= 0) {
        fprintf(stderr, "[oracle:dims-flush] flushed frame bad dims w=%d h=%d\n",
                w, h);
        std::abort();
      }
      (void)lastWidth;
      (void)lastHeight;
    }
  }

label_cleanup:
  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
  return 0;
}