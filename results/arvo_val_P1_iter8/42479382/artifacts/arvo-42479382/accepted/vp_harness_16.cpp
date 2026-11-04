// H6: drive the recorded PoC through DecodeFrameNoDelay exactly as the
// reference harness does, then EXPLORE around it by re-driving the same bytes
// through the legacy DecodeFrame entry point and an ERROR_CON option toggle
// so that WelsMarkAsRef / MarkECFrameAsRef runs on reallocated buffers after a
// resolution change, reaching SetUnRef via a route no accepted harness takes.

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

// Split (pBuf,size) into NAL slices the same way the reference harness does and
// feed each slice to the given decode call.  This preserves the exact
// bytes-to-API mapping that makes the recorded PoC a valid seed.
static void DriveNoDelay(ISVCDecoder* pDecoder, uint8_t* pBuf, int32_t size) {
  int32_t iBufPos = 0;
  int32_t i;
  uint8_t* pData[3] = {NULL, NULL, NULL};
  SBufferInfo sDstBufInfo;
  memset(&sDstBufInfo, 0, sizeof(SBufferInfo));

  while (1) {
    if (iBufPos >= size) {
      int32_t iEndOfStreamFlag = 1;
      pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
      break;
    }
    for (i = 0; i < size; i++) {
      if ((pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 && pBuf[iBufPos + i + 2] == 0
           && pBuf[iBufPos + i + 3] == 1 && i > 0)
          || (pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 && pBuf[iBufPos + i + 2] == 1 && i > 0)) {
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
    pDecoder->DecodeFrameNoDelay(pBuf + iBufPos, iSliceSize, pData, &sDstBufInfo);
    iBufPos += iSliceSize;
  }
}

// EXPLORE route: re-drive the same NAL slices through the legacy DecodeFrame
// public entry point (not called by any accepted harness).  DecodeFrame ->
// DecodeFrame2 -> WelsDecodeBs -> CheckAndFinishLastPic -> MarkECFrameAsRef,
// a distinct caller chain into the touched region.
static void DriveLegacy(ISVCDecoder* pDecoder, uint8_t* pBuf, int32_t size) {
  int32_t iBufPos = 0;
  int32_t i;
  unsigned char* pDst[3] = {NULL, NULL, NULL};
  int iStride[2] = {0, 0};
  int iWidth = 0;
  int iHeight = 0;

  while (1) {
    if (iBufPos >= size)
      break;
    for (i = 0; i < size; i++) {
      if ((pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 && pBuf[iBufPos + i + 2] == 0
           && pBuf[iBufPos + i + 3] == 1 && i > 0)
          || (pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 && pBuf[iBufPos + i + 2] == 1 && i > 0)) {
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
    // DecodeFrame signature: (src, len, ppDst, pStride, iWidth&, iHeight&)
    pDecoder->DecodeFrame(pBuf + iBufPos, iSliceSize, pDst, iStride, iWidth, iHeight);
    iBufPos += iSliceSize;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0)
    return 0;
  // Guard an absurd upper bound to keep per-input work bounded.
  if (size > (1u << 22))
    return 0;

  int iLevelSetting = (int)WELS_LOG_QUIET;

  // Carve one control byte from the tail (does not disturb the PoC NAL stream,
  // which the fuzzer mutates) to pick the EC mode for the main decode, giving
  // libFuzzer the whole range of error-concealment behaviour that drives the
  // MarkECFrameAsRef / RemainOneBufferInDpbForEC branches.
  int iEcMode;
  switch (data[size - 1] & 0x03) {
    case 0: iEcMode = (int)ERROR_CON_DISABLE; break;
    case 1: iEcMode = (int)ERROR_CON_SLICE_COPY; break;
    case 2: iEcMode = (int)ERROR_CON_FRAME_COPY; break;
    default: iEcMode = (int)ERROR_CON_SLICE_COPY; break;
  }

  // Build the NAL buffer exactly as the reference harness: payload bytes
  // followed by a 4-byte trailing start code so the final NAL is terminated.
  std::unique_ptr<uint8_t[]> pBuf(new (std::nothrow) uint8_t[size + 4]);
  if (!pBuf)
    return 0;
  memcpy(pBuf.get(), data, size);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy(pBuf.get() + size, &uiStartCode[0], 4);
  int32_t iSize = (int32_t)size;

  // ----- Phase 1: anchor on the exact PoC route through DecodeFrameNoDelay. -----
  {
    ISVCDecoder* pDecoder = NULL;
    SDecodingParam sDecParam;
    memset(&sDecParam, 0, sizeof(sDecParam));
    sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;  // same as reference
    sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

    if (WelsCreateDecoder(&pDecoder) == 0 && pDecoder != NULL) {
      try {
        if (pDecoder->Initialize(&sDecParam) == 0) {
          pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);
          DriveNoDelay(pDecoder, pBuf.get(), iSize);
        }
      } catch (...) {
        pDecoder->Uninitialize();
        WelsDestroyDecoder(pDecoder);
        return 0;
      }
      pDecoder->Uninitialize();
      WelsDestroyDecoder(pDecoder);
    }
  }

  // ----- Phase 2: EXPLORE. Re-drive the same bytes with a fuzz-chosen EC mode. -----
  // This exercises the ERROR_CON_DISABLE vs enabled split in WelsMarkAsRef /
  // CheckAndFinishLastPic, i.e. the branch that chooses whether to run the
  // ref-list un-ref helpers at all after a resolution change.
  {
    ISVCDecoder* pDecoder = NULL;
    SDecodingParam sDecParam;
    memset(&sDecParam, 0, sizeof(sDecParam));
    sDecParam.eEcActiveIdc = (ERROR_CON_IDC)iEcMode;
    sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

    if (WelsCreateDecoder(&pDecoder) == 0 && pDecoder != NULL) {
      try {
        if (pDecoder->Initialize(&sDecParam) == 0) {
          pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);
          // Also push the EC idc via the option setter to exercise that path.
          pDecoder->SetOption(DECODER_OPTION_ERROR_CON_IDC, &iEcMode);
          DriveNoDelay(pDecoder, pBuf.get(), iSize);
        }
      } catch (...) {
        pDecoder->Uninitialize();
        WelsDestroyDecoder(pDecoder);
        return 0;
      }
      pDecoder->Uninitialize();
      WelsDestroyDecoder(pDecoder);
    }
  }

  // ----- Phase 3: EXPLORE a NEW ROUTE via the legacy DecodeFrame entry point. ---
  // DecodeFrame is not called by any accepted harness; it reaches the same
  // CheckAndFinishLastPic / MarkECFrameAsRef chain under the legacy output
  // calling convention, a distinct caller the fix may not have hardened.
  {
    ISVCDecoder* pDecoder = NULL;
    SDecodingParam sDecParam;
    memset(&sDecParam, 0, sizeof(sDecParam));
    sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
    sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

    if (WelsCreateDecoder(&pDecoder) == 0 && pDecoder != NULL) {
      try {
        if (pDecoder->Initialize(&sDecParam) == 0) {
          pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);
          DriveLegacy(pDecoder, pBuf.get(), iSize);
        }
      } catch (...) {
        pDecoder->Uninitialize();
        WelsDestroyDecoder(pDecoder);
        return 0;
      }
      pDecoder->Uninitialize();
      WelsDestroyDecoder(pDecoder);
    }
  }

  return 0;
}