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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  int32_t i;
  int32_t iBufPos = 0;
  int32_t iEndOfStreamFlag;
  int iLevelSetting = (int) WELS_LOG_QUIET; // disable logging while fuzzing
  int32_t iSliceSize;
  ISVCDecoder *pDecoder = NULL;
  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));

  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};

  memcpy(pBuf.get(), data, size);
  memcpy(pBuf.get() + size, &uiStartCode[0], 4);

  // Drive the PARSE-ONLY route: bParseOnly selects DecodeParser's path through
  // WelsDecodeBs -> ConstructAccessUnit -> SyncPictureResolutionExt ->
  // WelsRequestMem -> DecreasePicBuff. This is a different public entry point
  // (DecodeParser / SParserBsInfo) than the reference harness's DecodeFrameNoDelay.
  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  sDecParam.bParseOnly = true;

  WelsCreateDecoder(&pDecoder);
  if (pDecoder == NULL)
    return 0;

  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  SParserBsInfo sParserInfo;
  memset(&sParserInfo, 0, sizeof(sParserInfo));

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
        goto label_cleanup;
      }
      iBufPos += iSliceSize;
      continue;
    }

    // DecodeParser is the parse-only public entry point; it reaches WelsDecodeBs
    // which, on a new sequence, calls SyncPictureResolutionExt -> WelsRequestMem
    // -> DecreasePicBuff, the same reallocation region the fix touched, but via a
    // route no accepted harness walks.
    memset(&sParserInfo, 0, sizeof(sParserInfo));
    pDecoder->DecodeParser(pBuf.get() + iBufPos, iSliceSize, &sParserInfo);
    iBufPos += iSliceSize;
  }

label_cleanup:
  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);

  return 0;
}