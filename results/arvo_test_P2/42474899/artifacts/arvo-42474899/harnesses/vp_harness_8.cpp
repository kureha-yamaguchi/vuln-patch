// Sibling-route harness for OSS-Fuzz openh264 bug 14423 region.
// New route: drive the recorded PoC bytes through CWelsDecoder::DecodeFrame2
// (a public API entry point no accepted harness calls) instead of
// DecodeFrameNoDelay / DecodeFrame / DecodeParser. This reaches
// WelsDecodeBs -> ConstructAccessUnit -> SyncPictureResolutionExt ->
// WelsRequestMem -> DecreasePicBuff by a single-call path rather than the
// double DecodeFrame2(NULL,0) path of DecodeFrameNoDelay.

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

  // Same byte-to-API mapping as the reference harness: copy the input and
  // append a trailing start code so the final NAL is terminated.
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

  // Split the buffer into NAL-aligned slices exactly as the reference harness
  // does, but drive each slice through DecodeFrame2 (distinct public entry
  // point) rather than DecodeFrameNoDelay. DecodeFrame2 reaches WelsDecodeBs
  // directly, giving a different single-call route into the DecreasePicBuff
  // region than the NoDelay double-call.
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

    memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
    pData[0] = pData[1] = pData[2] = NULL;

    // NEW ROUTE: DecodeFrame2 single call (not DecodeFrameNoDelay).
    DECODING_STATE eState = pDecoder->DecodeFrame2(pBuf.get() + iBufPos, iSliceSize, pData, &sDstBufInfo);

    // Oracle: when the decoder reports a successfully buffered output frame
    // (iBufferStatus == 1), the luma plane pointer and its strides/dimensions
    // must be consistent. A reallocation bug in the DecreasePicBuff region can
    // leave a dangling / zero-dimensioned surface advertised as valid output,
    // which a sanitizer does not necessarily flag if the freed memory was not
    // dereferenced on this path. This relation holds for any correct
    // implementation that signals a ready frame.
    if (sDstBufInfo.iBufferStatus == 1) {
      if (sDstBufInfo.UsrData.sSystemBuffer.iWidth > 0 &&
          sDstBufInfo.UsrData.sSystemBuffer.iHeight > 0) {
        if (pData[0] == NULL) {
          fprintf(stderr,
                  "[oracle:ready-frame-null-plane] iBufferStatus=1 with "
                  "w=%d h=%d but luma plane pointer is NULL\n",
                  sDstBufInfo.UsrData.sSystemBuffer.iWidth,
                  sDstBufInfo.UsrData.sSystemBuffer.iHeight);
          std::abort();
        }
        if (sDstBufInfo.UsrData.sSystemBuffer.iStride[0] <
            sDstBufInfo.UsrData.sSystemBuffer.iWidth) {
          fprintf(stderr,
                  "[oracle:ready-frame-bad-stride] luma stride %d < width %d\n",
                  sDstBufInfo.UsrData.sSystemBuffer.iStride[0],
                  sDstBufInfo.UsrData.sSystemBuffer.iWidth);
          std::abort();
        }
      }
    }

    (void)eState;
    iBufPos += iSliceSize;
  }

  // After feeding the stream, flush any delayed output via DecodeFrame2 with a
  // NULL/0 input (end-of-stream drain). This re-enters the region for the
  // buffered state produced by a resolution-change reallocation.
  {
    iEndOfStreamFlag = 1;
    pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
    memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
    pData[0] = pData[1] = pData[2] = NULL;
    pDecoder->DecodeFrame2(NULL, 0, pData, &sDstBufInfo);
  }

label_cleanup:
  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);

  return 0;
}