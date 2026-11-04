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

// Route: DecodeFrameNoDelay / DecodeFrame2 -> WelsDecodeBs -> CheckAndFinishLastPic
//        -> (EC enabled) MarkECFrameAsRef -> WelsMarkAsRef -> MMCO -> MMCOProcess
//        -> WelsDelLongFromListSetUnref -> SetUnRef
// Error concealment must be active for the MarkECFrameAsRef path, so every pass
// below uses a non-disabled EC mode.

static int32_t NextSliceSize (const uint8_t* pBuf, int32_t iTotal, int32_t iBufPos) {
  int32_t i;
  for (i = 0; iBufPos + i + 3 < iTotal; i++) {
    const uint8_t* p = pBuf + iBufPos + i;
    if (i > 0 && p[0] == 0 && p[1] == 0 && ((p[2] == 0 && p[3] == 1) || p[2] == 1))
      break;
  }
  return i;
}

static void RunDecoder (const uint8_t* pBuf, int32_t iSize, int32_t iTotal, int iEcIdc, bool bNoDelay) {
  ISVCDecoder* pDecoder = NULL;
  SDecodingParam sDecParam;
  SBufferInfo sDstBufInfo;
  uint8_t* pData[3] = {NULL, NULL, NULL};
  int iLevelSetting = (int) WELS_LOG_QUIET;
  int32_t iBufPos = 0;
  int32_t iEndOfStreamFlag = 1;

  memset (&sDecParam, 0, sizeof (sDecParam));
  memset (&sDstBufInfo, 0, sizeof (sDstBufInfo));
  sDecParam.eEcActiveIdc = (ERROR_CON_IDC) iEcIdc;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (WelsCreateDecoder (&pDecoder) != 0 || pDecoder == NULL)
    return;
  if (pDecoder->Initialize (&sDecParam) != 0) {
    WelsDestroyDecoder (pDecoder);
    return;
  }
  pDecoder->SetOption (DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  while (iBufPos < iSize) {
    int32_t iSliceSize = NextSliceSize (pBuf, iTotal, iBufPos);
    if (iSliceSize == 0)
      break;
    if (iSliceSize < 4) {
      iBufPos += iSliceSize;
      continue;
    }
    if (bNoDelay) {
      pDecoder->DecodeFrameNoDelay (pBuf + iBufPos, iSliceSize, pData, &sDstBufInfo);
    } else {
      // Delayed path: AU boundaries are detected by the next NAL, which is
      // exactly where CheckAndFinishLastPic performs EC + MarkECFrameAsRef.
      pDecoder->DecodeFrame2 (pBuf + iBufPos, iSliceSize, pData, &sDstBufInfo);
    }
    iBufPos += iSliceSize;
  }

  // Flush any pending AU (end-of-stream drives the last EC/marking round).
  pDecoder->DecodeFrame2 (NULL, 0, pData, &sDstBufInfo);
  pDecoder->SetOption (DECODER_OPTION_END_OF_STREAM, (void*) &iEndOfStreamFlag);
  pDecoder->DecodeFrame2 (NULL, 0, pData, &sDstBufInfo);

  pDecoder->Uninitialize ();
  WelsDestroyDecoder (pDecoder);
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t* data, size_t size) {
  if (size == 0 || size > (1u << 20))
    return 0;

  const int32_t iSize = (int32_t) size;
  const int32_t iTotal = iSize + 4;
  std::unique_ptr<uint8_t[]> pBuf (new uint8_t[iTotal]);
  static const uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy (pBuf.get(), data, size);
  memcpy (pBuf.get() + size, uiStartCode, 4);

  // Pass 1: identical setup/mapping to the reference harness (PoC reproduces).
  RunDecoder (pBuf.get(), iSize, iTotal, ERROR_CON_SLICE_COPY, true);

  // Pass 2: same bytes, a different EC mode (selected from a cheap hash so the
  // input mapping is unchanged), driven through the delayed DecodeFrame2 path.
  static const int kEcModes[] = {
    ERROR_CON_FRAME_COPY,
    ERROR_CON_SLICE_COPY,
    ERROR_CON_FRAME_COPY_CROSS_IDR,
    ERROR_CON_SLICE_COPY_CROSS_IDR,
    ERROR_CON_SLICE_COPY_CROSS_IDR_FREEZE_RES_CHANGE,
    ERROR_CON_SLICE_MV_COPY_CROSS_IDR,
    ERROR_CON_SLICE_MV_COPY_CROSS_IDR_FREEZE_RES_CHANGE,
  };
  uint32_t h = 2166136261u;
  for (size_t k = 0; k < size; k += (size / 64) + 1)
    h = (h ^ data[k]) * 16777619u;
  int iEc = kEcModes[h % (sizeof (kEcModes) / sizeof (kEcModes[0]))];
  RunDecoder (pBuf.get(), iSize, iTotal, iEc, false);

  return 0;
}