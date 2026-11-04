// Sibling-bug harness for openh264 DecreasePicBuff UAF region.
// Keeps the reference harness's byte-to-API mapping (slice split on start codes)
// but drives slices through DecodeFrame2 + explicit end-of-stream flush, a route
// the reference harness (DecodeFrameNoDelay) does not take, and adds an oracle.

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

  // Divergent route: drive each parsed NAL slice through DecodeFrame2 directly
  // (the inner entry point that DecodeFrameNoDelay wraps), reaching WelsDecodeBs
  // -> ConstructAccessUnit -> SyncPictureResolutionExt -> WelsRequestMem ->
  // DecreasePicBuff. Keep the reference harness's byte split exactly so the PoC
  // seed remains valid.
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

    DECODING_STATE eState =
        pDecoder->DecodeFrame2(pBuf.get() + iBufPos, iSliceSize, pData, &sDstBufInfo);

    // Oracle: if the decoder signals a usable output frame (iBufferStatus == 1),
    // the three plane pointers it hands back must not be NULL. Any correct
    // implementation that advertises a decoded frame must provide its data.
    // A fix that merely suppressed the UAF symptom but left the realloc path
    // handing back dangling/NULL planes while still flagging success would be
    // caught here.
    if (sDstBufInfo.iBufferStatus == 1) {
      if (pData[0] == NULL || pData[1] == NULL || pData[2] == NULL) {
        fprintf(stderr,
                "[oracle:bufferstatus_null_plane] iBufferStatus==1 but a plane "
                "pointer is NULL (state=%d)\n", (int)eState);
        std::abort();
      }
    }

    iBufPos += iSliceSize;
  }

  // Sibling flush route: a final DecodeFrame2 with NULL/0 like DecodeFrameNoDelay
  // does internally, draining any delayed picture and re-exercising the DPB.
  {
    memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
    pData[0] = pData[1] = pData[2] = NULL;
    DECODING_STATE eFlush = pDecoder->DecodeFrame2(NULL, 0, pData, &sDstBufInfo);
    if (sDstBufInfo.iBufferStatus == 1) {
      if (pData[0] == NULL || pData[1] == NULL || pData[2] == NULL) {
        fprintf(stderr,
                "[oracle:flush_null_plane] flush iBufferStatus==1 but a plane "
                "pointer is NULL (state=%d)\n", (int)eFlush);
        std::abort();
      }
    }
  }

label_cleanup:
  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);

  return 0;
}