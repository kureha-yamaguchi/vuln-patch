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

// Route: the legacy ISVCDecoder::DecodeFrame entry point, which wraps
// DecodeFrame2 with its own SBufferInfo, followed by an explicit
// end-of-AU flush with DecodeFrame(NULL, 0, ...). Together these emulate
// DecodeFrameNoDelay without calling it.
// Between slices the harness queries the LTR / MMCO-related decoder state
// via GetOption. The input is split into NAL slices exactly the way the
// reference harness does it, so the recorded PoC stays a valid seed.

static void QueryRefState (ISVCDecoder* pDecoder) {
  int iVal = 0;
  pDecoder->GetOption (DECODER_OPTION_FRAME_NUM, &iVal);
  pDecoder->GetOption (DECODER_OPTION_IDR_PIC_ID, &iVal);
  pDecoder->GetOption (DECODER_OPTION_LTR_MARKING_FLAG, &iVal);
  pDecoder->GetOption (DECODER_OPTION_LTR_MARKED_FRAME_NUM, &iVal);
  pDecoder->GetOption (DECODER_OPTION_VCL_NAL, &iVal);
  pDecoder->GetOption (DECODER_OPTION_TEMPORAL_ID, &iVal);
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t* data, size_t size) {
  int32_t i;
  int32_t iBufPos = 0;
  int32_t iEndOfStreamFlag;
  int iLevelSetting = (int) WELS_LOG_QUIET;
  int32_t iSliceSize;
  ISVCDecoder* pDecoder = NULL;
  SDecodingParam sDecParam = {0};
  std::unique_ptr<uint8_t[]> pBuf (new uint8_t[size + 4]);
  uint8_t* pData[3] = {NULL};
  uint8_t uiStartCode[4] = {0, 0, 0, 1};

  if (size > 0)
    memcpy (pBuf.get(), data, size);
  memcpy (pBuf.get() + size, &uiStartCode[0], 4);

  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (WelsCreateDecoder (&pDecoder) != 0 || pDecoder == NULL)
    return 0;
  pDecoder->Initialize (&sDecParam);
  pDecoder->SetOption (DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  while (1) {
    if (iBufPos >= (int32_t)size) {
      iEndOfStreamFlag = 1;
      pDecoder->SetOption (DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
      break;
    }

    for (i = 0; i < (int32_t)size; i++) {
      if ((pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 && pBuf[iBufPos + i + 2] == 0 &&
           pBuf[iBufPos + i + 3] == 1 && i > 0) ||
          (pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 && pBuf[iBufPos + i + 2] == 1 && i > 0)) {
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

    {
      // Legacy API: DecodeFrame -> DecodeFrame2, then explicit flush.
      int iStride[2] = {0, 0};
      int iWidth = 0, iHeight = 0;
      pData[0] = pData[1] = pData[2] = NULL;
      pDecoder->DecodeFrame (pBuf.get() + iBufPos, iSliceSize, pData, iStride, iWidth, iHeight);

      int iStride2[2] = {0, 0};
      int iWidth2 = 0, iHeight2 = 0;
      pData[0] = pData[1] = pData[2] = NULL;
      pDecoder->DecodeFrame (NULL, 0, pData, iStride2, iWidth2, iHeight2);

      QueryRefState (pDecoder);
    }
    iBufPos += iSliceSize;
  }

  // Final flush after end-of-stream through the legacy entry point.
  {
    int iStride[2] = {0, 0};
    int iWidth = 0, iHeight = 0;
    pData[0] = pData[1] = pData[2] = NULL;
    pDecoder->DecodeFrame (NULL, 0, pData, iStride, iWidth, iHeight);
    QueryRefState (pDecoder);
  }

label_cleanup:
  pDecoder->Uninitialize ();
  WelsDestroyDecoder (pDecoder);
  return 0;
}