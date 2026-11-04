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

// H4: ConstructAccessUnit route into the DPB shrink-and-dangle region.
// NEW ROUTE: drive the parsed bitstream through the legacy public entry
// CWelsDecoder::DecodeFrame(kpSrc,kiSrcLen,ppDst,pStride,iWidth,iHeight),
// which no accepted harness calls, but which funnels into the same
// DecodeFrame2 -> WelsDecodeBs -> ConstructAccessUnit -> SyncPictureResolutionExt
// -> WelsRequestMem -> DecreasePicBuff chain.
//
// We keep the reference harness's byte-to-API mapping EXACTLY (same start-code
// scan, same per-NAL slice sizing, same +4 trailing start code) so the recorded
// PoC still reaches the anchored DPB-shrink site and crashes the vulnerable build.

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

  // Legacy-DecodeFrame outputs
  int iStride[2] = {0, 0};
  int iWidth = 0;
  int iHeight = 0;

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

  while (1) {
    if (iBufPos >= (int32_t)size) {
      iEndOfStreamFlag = 1;
      if (iEndOfStreamFlag)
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
        break;
      }
      iBufPos += iSliceSize;
      continue;
    }

    // NEW ROUTE: feed each NAL through the legacy DecodeFrame public entry point.
    // This is a distinct public API (not in the accepted set) that still funnels
    // into DecodeFrame2 -> WelsDecodeBs -> ConstructAccessUnit -> ... ->
    // DecreasePicBuff, so the same SPS num_ref_frames shrink-and-dangle sequence
    // reaches the anchored DPB-free logic along a path the fix did not harden.
    iStride[0] = iStride[1] = 0;
    iWidth = iHeight = 0;
    pData[0] = pData[1] = pData[2] = NULL;
    pDecoder->DecodeFrame(pBuf.get() + iBufPos, iSliceSize, pData, iStride, iWidth, iHeight);

    iBufPos += iSliceSize;
  }

  // Flush through the legacy entry too, re-entering the AU-construction logic
  // with end-of-stream state (a re-entrant path into the same DPB free logic).
  iStride[0] = iStride[1] = 0;
  iWidth = iHeight = 0;
  pData[0] = pData[1] = pData[2] = NULL;
  pDecoder->DecodeFrame(NULL, 0, pData, iStride, iWidth, iHeight);

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);

  return 0;
}