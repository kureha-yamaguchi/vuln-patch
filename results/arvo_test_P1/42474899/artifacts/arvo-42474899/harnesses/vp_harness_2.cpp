// Sibling-bug harness for the DecreasePicBuff heap-use-after-free root cause.
//
// Route-in strategy: the known crash was found through DecodeFrameNoDelay /
// DecodeFrame2. This harness instead drives the SAME parsed bitstream state
// into WelsRequestMem -> SyncPictureResolutionExt -> DecreasePicBuff through
// the DecodeParser public entry point (bParseOnly = true), which the accepted
// harnesses never exercise. DecodeParser calls WelsDecodeBs ->
// ConstructAccessUnit -> SyncPictureResolutionExt along a code path whose
// error/reset handling differs from DecodeFrame2, so the pic-buffer realloc
// (DecreasePicBuff) is reached from a distinct caller context. This opens a
// new route into the touched region while keeping the PoC's byte-to-API
// mapping intact: raw (data,size) is sliced on Annex-B start codes exactly as
// the reference harness does and fed, NAL-by-NAL, to the decoder.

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
  if (size == 0)
    return 0;

  int iLevelSetting = (int) WELS_LOG_QUIET;

  // Build a working buffer with a trailing start code, same as the reference
  // harness, so the PoC bytes map identically.
  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  memcpy(pBuf.get(), data, size);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy(pBuf.get() + size, &uiStartCode[0], 4);

  ISVCDecoder *pDecoder = NULL;
  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL)
    return 0;

  // Parser-only configuration: this exercises the DecodeParser entry point,
  // a sibling route into WelsDecodeBs/ConstructAccessUnit/SyncPictureResolutionExt
  // that the existing (non-parse-only) harnesses do not reach.
  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  sDecParam.bParseOnly = true;

  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  SParserBsInfo sParserInfo;
  memset(&sParserInfo, 0, sizeof(sParserInfo));

  // Slice the buffer on Annex-B start codes, identical to the reference
  // harness mapping, then feed each NAL through DecodeParser (the new route).
  int32_t iBufPos = 0;
  int32_t iTotal = (int32_t) size;
  while (iBufPos < iTotal) {
    int32_t i;
    for (i = 0; i < iTotal; i++) {
      if (((pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
            pBuf[iBufPos + i + 2] == 0 && pBuf[iBufPos + i + 3] == 1) && i > 0) ||
          ((pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
            pBuf[iBufPos + i + 2] == 1) && i > 0)) {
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

    memset(&sParserInfo, 0, sizeof(sParserInfo));
    pDecoder->DecodeParser(pBuf.get() + iBufPos, iSliceSize, &sParserInfo);
    iBufPos += iSliceSize;
  }

  // Flush: end-of-stream parse call, mirroring the console-mode drain. This
  // drives a final pass through WelsDecodeBs with the parsed DPB state.
  memset(&sParserInfo, 0, sizeof(sParserInfo));
  pDecoder->DecodeParser(NULL, 0, &sParserInfo);

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
  return 0;
}