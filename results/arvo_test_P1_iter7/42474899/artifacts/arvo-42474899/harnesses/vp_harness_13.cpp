// Variant-analysis harness for the DecreasePicBuff / WelsRequestMem DPB-shrink
// heap-use-after-free root cause.
//
// Anchor: keep the reference harness's exact byte-to-API mapping
//   (NAL-splitting loop + DecodeFrameNoDelay) so the recorded PoC still drives
//   SyncPictureResolutionExt -> WelsRequestMem -> DecreasePicBuff.
//
// New route: additionally exercise the public CWelsDecoder::DecodeFrame entry
//   point (the stride/width/height overload, not covered by any accepted
//   harness) with the same multi-SPS bitstream. DecodeFrame calls DecodeFrame2
//   internally, reaching the same DPB-shrink region through a distinct public
//   API surface that no earlier harness in this set calls.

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

// Drive a buffer through the standard DecodeFrameNoDelay path, splitting on
// NAL start codes exactly like the reference harness (this preserves the
// PoC's byte-to-API mapping so the seed still triggers the known site).
static void DriveNoDelay(ISVCDecoder* pDecoder, const uint8_t* buf, int32_t size) {
  int32_t i;
  int32_t iBufPos = 0;
  int32_t iEndOfStreamFlag;
  int32_t iSliceSize;
  uint8_t* pData[3] = {NULL};
  SBufferInfo sDstBufInfo;
  memset(&sDstBufInfo, 0, sizeof(SBufferInfo));

  while (1) {
    if (iBufPos >= size) {
      iEndOfStreamFlag = 1;
      pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
      break;
    }
    for (i = 0; i < size; i++) {
      if ((buf[iBufPos + i] == 0 && buf[iBufPos + i + 1] == 0 && buf[iBufPos + i + 2] == 0 &&
           buf[iBufPos + i + 3] == 1 && i > 0) ||
          (buf[iBufPos + i] == 0 && buf[iBufPos + i + 1] == 0 && buf[iBufPos + i + 2] == 1 && i > 0)) {
        break;
      }
    }
    iSliceSize = i;
    if (iSliceSize < 4) {
      if (iSliceSize == 0)
        break;
      iBufPos += iSliceSize;
      continue;
    }
    pDecoder->DecodeFrameNoDelay(buf + iBufPos, iSliceSize, pData, &sDstBufInfo);
    iBufPos += iSliceSize;
  }
}

// NEW ROUTE: drive the same buffer through the legacy CWelsDecoder::DecodeFrame
// (stride/width/height) public entry point. This overload is NOT called by any
// accepted harness; it funnels into DecodeFrame2 -> WelsDecodeBs ->
// ConstructAccessUnit -> SyncPictureResolutionExt, the same DPB-shrink region,
// through a distinct API surface.
static void DriveLegacyDecodeFrame(ISVCDecoder* pDecoder, const uint8_t* buf, int32_t size) {
  int32_t i;
  int32_t iBufPos = 0;
  int32_t iSliceSize;
  uint8_t* pData[3] = {NULL};
  int stride[2] = {0, 0};
  int iWidth = 0;
  int iHeight = 0;

  while (1) {
    if (iBufPos >= size)
      break;
    for (i = 0; i < size; i++) {
      if ((buf[iBufPos + i] == 0 && buf[iBufPos + i + 1] == 0 && buf[iBufPos + i + 2] == 0 &&
           buf[iBufPos + i + 3] == 1 && i > 0) ||
          (buf[iBufPos + i] == 0 && buf[iBufPos + i + 1] == 0 && buf[iBufPos + i + 2] == 1 && i > 0)) {
        break;
      }
    }
    iSliceSize = i;
    if (iSliceSize < 4) {
      if (iSliceSize == 0)
        break;
      iBufPos += iSliceSize;
      continue;
    }
    pDecoder->DecodeFrame(buf + iBufPos, iSliceSize, pData, stride, iWidth, iHeight);
    iBufPos += iSliceSize;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0)
    return 0;

  int iLevelSetting = (int)WELS_LOG_QUIET;

  // Reference-identical buffer construction: copy + trailing start code so the
  // NAL-splitting loop terminates the final NAL cleanly. This is what makes the
  // recorded PoC a valid seed for this harness.
  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  memcpy(pBuf.get(), data, size);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy(pBuf.get() + size, &uiStartCode[0], 4);
  int32_t iSize = (int32_t)size;

  // ---- Decoder A: the anchored route (DecodeFrameNoDelay), preserving the
  // reference harness mapping so the PoC still reaches DecreasePicBuff. ----
  {
    ISVCDecoder* pDecoder = NULL;
    SDecodingParam sDecParam;
    memset(&sDecParam, 0, sizeof(sDecParam));
    sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
    sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

    if (WelsCreateDecoder(&pDecoder) == 0 && pDecoder != NULL) {
      pDecoder->Initialize(&sDecParam);
      pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

      DriveNoDelay(pDecoder, pBuf.get(), iSize);

      pDecoder->Uninitialize();
      WelsDestroyDecoder(pDecoder);
    }
  }

  // ---- Decoder B: the NEW ROUTE via the legacy DecodeFrame entry point.
  // Same bytes, same multi-SPS DPB-shrink pressure, different public API into
  // the region. On the fixed build (where the known crash is gone) this gives
  // the fuzzer a second, unexplored surface into WelsRequestMem/DecreasePicBuff.
  {
    ISVCDecoder* pDecoder = NULL;
    SDecodingParam sDecParam;
    memset(&sDecParam, 0, sizeof(sDecParam));
    sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
    sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

    if (WelsCreateDecoder(&pDecoder) == 0 && pDecoder != NULL) {
      pDecoder->Initialize(&sDecParam);
      pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

      DriveLegacyDecodeFrame(pDecoder, pBuf.get(), iSize);

      // Flush to force any delayed access-unit construction through the region.
      int32_t iEnd = 1;
      pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEnd);
      {
        uint8_t* pData[3] = {NULL};
        int stride[2] = {0, 0};
        int w = 0, h = 0;
        pDecoder->DecodeFrame(NULL, 0, pData, stride, w, h);
      }

      pDecoder->Uninitialize();
      WelsDestroyDecoder(pDecoder);
    }
  }

  return 0;
}