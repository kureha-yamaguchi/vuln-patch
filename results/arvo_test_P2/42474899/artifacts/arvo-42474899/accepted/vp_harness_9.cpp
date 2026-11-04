// TODO: This should be moved to the openh264 repo.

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

// Drive the recorded PoC bytes into the touched region (WelsDecodeBs ->
// ConstructAccessUnit -> SyncPictureResolutionExt -> WelsRequestMem ->
// DecreasePicBuff) through a NEW public entry point that no accepted harness
// uses: ISVCDecoder::DecodeFrame2 called directly, plus the legacy
// DecodeFrame(ppDst, pStride, iWidth, iHeight) overload as a second route.
//
// The reference harness splits the input on NAL start codes and feeds each
// slice through DecodeFrameNoDelay. We keep that exact byte-to-API mapping for
// the anchor so the PoC still fires, but we route the slices through
// DecodeFrame2 directly (a distinct public entry point / call sequence into
// WelsDecodeBs) rather than the NoDelay wrapper.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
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

  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL)
    return 0;

  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // --- Route 1: drive slices through DecodeFrame2 directly (new entry point) ---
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
        goto route1_done;
      }
      iBufPos += iSliceSize;
      continue;
    }

    memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
    pData[0] = pData[1] = pData[2] = NULL;
    // New route: direct DecodeFrame2 (and its NULL-flush pair, mirroring the
    // NoDelay wrapper's two-call pattern but invoked explicitly here).
    pDecoder->DecodeFrame2(pBuf.get() + iBufPos, iSliceSize, pData, &sDstBufInfo);
    pDecoder->DecodeFrame2(NULL, 0, pData, &sDstBufInfo);
    iBufPos += iSliceSize;
  }

route1_done:
  // --- Route 2: replay the same stream through the legacy DecodeFrame overload
  // to re-exercise the region with a reconfigured decoder state. This forces a
  // second allocation/relocation pass through WelsRequestMem/DecreasePicBuff
  // via a distinct public API. ---
  {
    // reset decoder to a fresh state for a different call sequence
    pDecoder->Uninitialize();
    SDecodingParam sDecParam2 = {0};
    sDecParam2.eEcActiveIdc = ERROR_CON_SLICE_COPY;
    sDecParam2.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
    if (pDecoder->Initialize(&sDecParam2) == 0) {
      pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

      int32_t iBufPos2 = 0;
      unsigned char* ppDst2[3] = {NULL, NULL, NULL};
      int iStride2[2] = {0, 0};
      int iWidth2 = 0, iHeight2 = 0;

      while (1) {
        if (iBufPos2 >= (int32_t)size) {
          int32_t eos = 1;
          pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&eos);
          break;
        }
        for (i = 0; i < (int32_t)size; i++) {
          if ((pBuf[iBufPos2 + i] == 0 && pBuf[iBufPos2 + i + 1] == 0 && pBuf[iBufPos2 + i + 2] == 0 && pBuf[iBufPos2 + i + 3] == 1
              && i > 0) || (pBuf[iBufPos2 + i] == 0 && pBuf[iBufPos2 + i + 1] == 0 && pBuf[iBufPos2 + i + 2] == 1 && i > 0)) {
            break;
          }
        }
        iSliceSize = i;
        if (iSliceSize < 4) {
          if (iSliceSize == 0) break;
          iBufPos2 += iSliceSize;
          continue;
        }
        ppDst2[0] = ppDst2[1] = ppDst2[2] = NULL;
        pDecoder->DecodeFrame(pBuf.get() + iBufPos2, iSliceSize, ppDst2, iStride2, iWidth2, iHeight2);
        iBufPos2 += iSliceSize;
      }
    }
  }

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);

  return 0;
}