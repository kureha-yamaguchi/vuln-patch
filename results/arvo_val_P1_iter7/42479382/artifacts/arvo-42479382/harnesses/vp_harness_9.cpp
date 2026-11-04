#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>

#include "codec_def.h"
#include "codec_app_def.h"
#include "codec_api.h"
#include "typedefs.h"

// New route into the WelsMarkAsRef region:
//   DecodeFrame (legacy API, NOT used by any accepted harness)
//     -> DecodeFrame2 -> WelsDecodeBs -> CheckAndFinishLastPic
//        -> ... -> WelsMarkAsRef -> MMCO -> MMCOProcess (MMCO_SET_MAX_LONG)
//        -> WelsDelLongFromListSetUnref -> SetUnRef
//
// The accepted harnesses drive DecodeFrameNoDelay / DecodeParser. We instead
// drive the legacy CWelsDecoder::DecodeFrame(..., int* pStride, int& iWidth,
// int& iHeight) overload, which is in the "not yet exercised" list and is a
// distinct public entry into the same crash region. We keep the reference
// harness's exact NAL-splitting byte-to-API mapping so the recorded PoC still
// flows into the region unchanged.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  int iLevelSetting = (int) WELS_LOG_QUIET; // disable logging while fuzzing

  ISVCDecoder *pDecoder = NULL;
  SDecodingParam sDecParam = {0};

  // Keep the same error-concealment and bitstream settings as the reference
  // harness so the PoC takes the same branches (EC active, AVC bitstream).
  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL)
    return 0;

  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // Buffer with trailing start code, exactly like the reference harness.
  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy(pBuf.get(), data, size);
  memcpy(pBuf.get() + size, &uiStartCode[0], 4);

  // Outputs for the legacy DecodeFrame API (the NEW route).
  uint8_t* pData[3] = {NULL, NULL, NULL};
  int iStride[2] = {0, 0};
  int iWidth = 0;
  int iHeight = 0;

  int32_t iBufPos = 0;
  int32_t iSize = (int32_t) size;

  while (1) {
    if (iBufPos >= iSize) {
      int32_t iEndOfStreamFlag = 1;
      pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
      break;
    }

    // Same NAL-boundary scanning as the reference harness (byte-for-byte).
    int32_t i;
    for (i = 0; i < iSize; i++) {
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
        break;
      iBufPos += iSliceSize;
      continue;
    }

    // NEW ROUTE: feed each NAL through the legacy DecodeFrame entry point,
    // which no accepted harness calls. This reaches DecodeFrame2 ->
    // WelsDecodeBs -> CheckAndFinishLastPic -> WelsMarkAsRef, the same region
    // as the recorded crash, through a path the fix (if any) may not harden.
    pDecoder->DecodeFrame(pBuf.get() + iBufPos, iSliceSize,
                          pData, iStride, iWidth, iHeight);
    iBufPos += iSliceSize;
  }

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);

  return 0;
}