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

// H4: WelsDec::ConstructAccessUnit
//
// New route: reach ConstructAccessUnit -> SyncPictureResolutionExt -> WelsRequestMem
// -> DecreasePicBuff through the LEGACY public entry point CWelsDecoder::DecodeFrame
// (unsigned char**, int* stride, int& width, int& height), which NO accepted harness
// calls. DecodeFrame internally forwards to DecodeFrame2 -> WelsDecodeBs ->
// ConstructAccessUnit, so the same shrink-and-dangle DPB root cause is exercised, but
// via a distinct public API surface (DecodeFrame) rather than DecodeFrameNoDelay /
// DecodeFrame2 that the earlier harnesses used.
//
// Byte-to-API mapping is kept identical to the reference harness: append a trailing
// start code, walk the buffer splitting on 00 00 00 01 / 00 00 01 start prefixes, and
// feed each NAL slice (>=4 bytes) to the decoder in order. This keeps the recorded PoC
// a valid, crash-triggering seed.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0 || size > (1u << 20)) {
    return 0;
  }

  int iLevelSetting = (int) WELS_LOG_QUIET; // disable logging while fuzzing
  ISVCDecoder *pDecoder = NULL;
  SDecodingParam sDecParam = {0};

  // Keep the reference harness's buffer construction: payload + trailing start code.
  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy(pBuf.get(), data, size);
  memcpy(pBuf.get() + size, &uiStartCode[0], 4);

  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  // IMPORTANT: bParseOnly must stay false so DecodeFrame/DecodeFrame2 run the full
  // reconstruction path through ConstructAccessUnit/SyncPictureResolutionExt.

  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL) {
    return 0;
  }
  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // Legacy DecodeFrame output parameters.
  unsigned char *pData[3] = {NULL, NULL, NULL};
  int iStride[2] = {0, 0};
  int iWidth = 0;
  int iHeight = 0;

  int32_t iBufPos = 0;
  const int32_t iTotal = (int32_t) size;

  while (iBufPos < iTotal) {
    int32_t i = 0;
    // Find next start-code boundary (same scan as the reference harness).
    for (i = 0; iBufPos + i < iTotal; i++) {
      if ((pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
           pBuf[iBufPos + i + 2] == 0 && pBuf[iBufPos + i + 3] == 1 && i > 0) ||
          (pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
           pBuf[iBufPos + i + 2] == 1 && i > 0)) {
        break;
      }
    }
    int32_t iSliceSize = i;
    if (iSliceSize < 4) {
      if (iSliceSize == 0) {
        break; // avoid hang
      }
      iBufPos += iSliceSize;
      continue;
    }

    // NEW ROUTE: legacy DecodeFrame entry point (not DecodeFrame2 / DecodeFrameNoDelay).
    // This drives the same bytes through WelsDecodeBs -> ConstructAccessUnit ->
    // SyncPictureResolutionExt along a public path no accepted harness uses.
    pData[0] = pData[1] = pData[2] = NULL;
    iStride[0] = iStride[1] = 0;
    iWidth = iHeight = 0;
    pDecoder->DecodeFrame(pBuf.get() + iBufPos, iSliceSize, pData, iStride,
                          iWidth, iHeight);

    iBufPos += iSliceSize;
  }

  // Flush through the legacy entry point as well, re-entering the AU logic with
  // end-of-stream state (a second, distinct re-entry into ConstructAccessUnit).
  pData[0] = pData[1] = pData[2] = NULL;
  iStride[0] = iStride[1] = 0;
  iWidth = iHeight = 0;
  pDecoder->DecodeFrame(NULL, 0, pData, iStride, iWidth, iHeight);

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
  return 0;
}