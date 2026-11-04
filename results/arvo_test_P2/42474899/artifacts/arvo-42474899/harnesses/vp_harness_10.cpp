#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>

#include "codec_def.h"
#include "codec_app_def.h"
#include "codec_api.h"
#include "read_config.h"
#include "typedefs.h"
#include "measure_time.h"

// New route into WelsRequestMem/DecreasePicBuff:
//   DecodeParser -> WelsDecodeBs (parse-only branch) -> ConstructAccessUnit
//     -> SyncPictureResolutionExt -> WelsRequestMem -> DecreasePicBuff
// This path is reached only when the decoder is configured bParseOnly = true,
// which no accepted harness drives (they use DecodeFrameNoDelay/DecodeFrame2
// in the non-parse-only decode path). Same input bytes, different entry.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  int iLevelSetting = (int) WELS_LOG_QUIET; // disable logging while fuzzing

  ISVCDecoder *pDecoder = NULL;
  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));

  // Configure for the parse-only route (DecodeParser path).
  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  sDecParam.bParseOnly = true;

  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL)
    return 0;

  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }

  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // Copy input with a trailing start code, mirroring the reference harness's
  // bytes->API mapping so the recorded PoC remains a valid seed.
  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  memcpy(pBuf.get(), data, size);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy(pBuf.get() + size, &uiStartCode[0], 4);

  // Slice the stream on NAL start codes (same scheme as the reference harness),
  // but drive each slice through DecodeParser (the parse-only entry) instead of
  // DecodeFrameNoDelay. This funnels the same parsed SPS state into
  // SyncPictureResolutionExt -> WelsRequestMem -> DecreasePicBuff via a route
  // the existing harnesses never exercise.
  int32_t iBufPos = 0;
  const int32_t iTotal = (int32_t) size;

  while (true) {
    if (iBufPos >= iTotal) {
      int32_t iEndOfStreamFlag = 1;
      pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
      break;
    }

    int32_t i;
    for (i = 0; i < iTotal; i++) {
      if (iBufPos + i + 3 >= iTotal + 4)
        break;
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

    SParserBsInfo sParseInfo;
    memset(&sParseInfo, 0, sizeof(sParseInfo));

    // The distinct entry point: DecodeParser (bParseOnly route).
    pDecoder->DecodeParser(pBuf.get() + iBufPos, iSliceSize, &sParseInfo);

    iBufPos += iSliceSize;
  }

  // Flush end-of-stream through the parser once more to exercise any
  // deferred re-allocation of the DPB on teardown.
  {
    SParserBsInfo sParseInfo;
    memset(&sParseInfo, 0, sizeof(sParseInfo));
    pDecoder->DecodeParser(NULL, 0, &sParseInfo);
  }

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);

  return 0;
}