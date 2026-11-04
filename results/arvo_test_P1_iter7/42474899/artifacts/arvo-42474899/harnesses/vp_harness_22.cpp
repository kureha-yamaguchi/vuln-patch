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

// H2: reach WelsDec::WelsRequestMem via the legacy public entry CWelsDecoder::DecodeFrame
// (an entry point not exercised by any accepted harness). Same NAL-slicing and
// byte-to-API mapping as the reference harness so the recorded PoC still drives the
// same ConstructAccessUnit -> SyncPictureResolutionExt -> WelsRequestMem path, but
// through a distinct public route (DecodeFrame, which returns stride/width/height).

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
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

  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  uint8_t* pData[3] = {NULL};
  uint8_t uiStartCode[4] = {0, 0, 0, 1};

  memcpy(pBuf.get(), data, size);
  memcpy(pBuf.get() + size, &uiStartCode[0], 4);
  memset(&sDstBufInfo, 0, sizeof(SBufferInfo));

  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  WelsCreateDecoder (&pDecoder);
  if (pDecoder == NULL)
    return 0;
  pDecoder->Initialize (&sDecParam);
  pDecoder->SetOption (DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // Outputs for the legacy DecodeFrame API (different entry into DecodeFrame2).
  int  iStride[2] = {0, 0};
  int  iWidth  = 0;
  int  iHeight = 0;

  while (1) {
    if (iBufPos >= (int32_t)size) {
      iEndOfStreamFlag = 1;
      if (iEndOfStreamFlag)
        pDecoder->SetOption (DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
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

    // NEW ROUTE: drive the same NAL bytes through the legacy DecodeFrame entry point,
    // which internally calls DecodeFrame2 -> WelsDecodeBs -> ConstructAccessUnit ->
    // SyncPictureResolutionExt -> WelsRequestMem (-> Decrease/Increase/CreatePicBuff).
    // This reaches the targeted region via a public function no accepted harness calls.
    pData[0] = pData[1] = pData[2] = NULL;
    iStride[0] = iStride[1] = 0;
    iWidth = iHeight = 0;

    DECODING_STATE eState =
        pDecoder->DecodeFrame (pBuf.get() + iBufPos, iSliceSize, pData, iStride, iWidth, iHeight);

    // Oracle: any correct implementation must keep returned geometry consistent with
    // the output it claims to have produced. If DecodeFrame reports a successfully
    // decoded frame (pData valid, non-zero dims) then the stride that spans those
    // pixels must be at least the width — a resolution-change / pic-buffer shrink that
    // leaves stale geometry (the root cause the fix is meant to address) can surface
    // here as width/stride disagreement even if no sanitizer fault fires.
    if (eState == dsErrorFree && pData[0] != NULL && iWidth > 0 && iHeight > 0) {
      if (iStride[0] < iWidth) {
        fprintf(stderr,
                "[oracle:stride-lt-width] DecodeFrame returned iStride[0]=%d < iWidth=%d (iHeight=%d)\n",
                iStride[0], iWidth, iHeight);
        std::abort();
      }
    }

    iBufPos += iSliceSize;
  }

  // Flush: a second pass with the end-of-stream flag set re-enters the decode path
  // (DecodeFrame -> DecodeFrame2) with no input, exercising the re-entrant cleanup
  // of the DPB after any resolution/ref-list changes observed above.
  {
    pData[0] = pData[1] = pData[2] = NULL;
    iStride[0] = iStride[1] = 0;
    iWidth = iHeight = 0;
    pDecoder->DecodeFrame (NULL, 0, pData, iStride, iWidth, iHeight);
  }

label_cleanup:
  pDecoder->Uninitialize ();
  WelsDestroyDecoder (pDecoder);

  return 0;
}