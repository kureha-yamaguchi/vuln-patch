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

// New route: drive the recorded PoC through the PARSE-ONLY public entry point
// CWelsDecoder::DecodeParser (bParseOnly = true). DecodeParser calls
// WelsDecodeBs -> ConstructAccessUnit -> SyncPictureResolutionExt ->
// WelsRequestMem -> DecreasePicBuff, i.e. the exact touched region, but along
// a path none of the accepted DecodeFrame/DecodeFrameNoDelay harnesses take.
// This exposes whether the DPB ref-pic reset bug generalises to the parser
// pipeline, where the DPB sizing / ref-list handling runs with parseOnly state.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  int iLevelSetting = (int) WELS_LOG_QUIET; // disable logging while fuzzing

  ISVCDecoder *pDecoder = NULL;
  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));

  sDecParam.eEcActiveIdc        = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  // Route divergence: force the parse-only pipeline.
  sDecParam.bParseOnly          = true;

  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL)
    return 0;

  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }

  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // Keep the reference harness's bytes-to-API mapping: the raw fuzz buffer is
  // the Annex-B byte stream, fed in slice-sized chunks split on start codes.
  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  memcpy(pBuf.get(), data, size);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy(pBuf.get() + size, &uiStartCode[0], 4);

  SParserBsInfo sParserInfo;
  memset(&sParserInfo, 0, sizeof(sParserInfo));

  int32_t iBufPos = 0;
  const int32_t iTotal = (int32_t) size;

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
    // Parse-only entry point into WelsDecodeBs and the touched DPB region.
    pDecoder->DecodeParser(pBuf.get() + iBufPos, iSliceSize, &sParserInfo);

    iBufPos += iSliceSize;
  }

  // Flush: end-of-stream parse call, exercising the re-entrant teardown path.
  memset(&sParserInfo, 0, sizeof(sParserInfo));
  pDecoder->DecodeParser(NULL, 0, &sParserInfo);

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);

  return 0;
}