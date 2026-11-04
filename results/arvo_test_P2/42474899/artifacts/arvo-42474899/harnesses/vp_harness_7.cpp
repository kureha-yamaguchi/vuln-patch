// Variant-analysis harness for OSS-Fuzz openh264 bug 14423 (DecreasePicBuff UAF).
// Anchors on the reference harness's exact byte-to-API mapping (DecodeFrameNoDelay),
// then opens a NEW route through DecodeParser (parse-only path) over the same NAL slices.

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
  int32_t i;
  int32_t iBufPos = 0;
  int32_t iEndOfStreamFlag;
  int iLevelSetting = (int) WELS_LOG_QUIET; // disable logging while fuzzing
  int32_t iSliceSize;

  ISVCDecoder *pDecoder = NULL;        // main decoder (anchor route, matches reference)
  ISVCDecoder *pParseDecoder = NULL;   // parse-only decoder (new route via DecodeParser)

  SDecodingParam sDecParam = {0};
  SDecodingParam sParseParam = {0};
  SBufferInfo sDstBufInfo;

  if (size == 0)
    return 0;

  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  uint8_t* pData[3] = {NULL};
  uint8_t uiStartCode[4] = {0, 0, 0, 1};

  memcpy(pBuf.get(), data, size);
  memcpy(pBuf.get() + size, &uiStartCode[0], 4);
  memset(&sDstBufInfo, 0, sizeof(SBufferInfo));

  // --- Main decoder: exact reference configuration (anchor) ---
  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  WelsCreateDecoder (&pDecoder);
  if (pDecoder == NULL)
    return 0;
  pDecoder->Initialize (&sDecParam);
  pDecoder->SetOption (DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // --- Parse-only decoder: NEW route into the same region via DecodeParser ---
  sParseParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sParseParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  sParseParam.bParseOnly = true;

  WelsCreateDecoder (&pParseDecoder);
  if (pParseDecoder != NULL) {
    pParseDecoder->Initialize (&sParseParam);
    pParseDecoder->SetOption (DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);
  }

  SParserBsInfo sParserInfo;
  memset(&sParserInfo, 0, sizeof(SParserBsInfo));

  while (1) {
    if (iBufPos >= (int32_t)size) {
      iEndOfStreamFlag = 1;
      if (iEndOfStreamFlag)
        pDecoder->SetOption (DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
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

    // NEW ROUTE FIRST: drive the same NAL slice through the parse-only path
    // (DecodeParser -> WelsDecodeBs -> ConstructAccessUnit -> SyncPictureResolutionExt
    //  -> WelsRequestMem -> DecreasePicBuff). This exercises the touched region via a
    // caller chain no accepted harness uses, so on the fixed build the fuzzer can
    // explore it after the anchored crash is gone.
    if (pParseDecoder != NULL) {
      memset(&sParserInfo, 0, sizeof(SParserBsInfo));
      pParseDecoder->DecodeParser (pBuf.get() + iBufPos, iSliceSize, &sParserInfo);
    }

    // ANCHOR: exact reference byte-to-API mapping that reproduces the PoC crash.
    pDecoder->DecodeFrameNoDelay (pBuf.get() + iBufPos, iSliceSize, pData, &sDstBufInfo);

    iBufPos += iSliceSize;
  }

label_cleanup:
  // Flush parse-only decoder with the end-of-stream convention to exercise
  // final-AU construction on the new route as well.
  if (pParseDecoder != NULL) {
    memset(&sParserInfo, 0, sizeof(SParserBsInfo));
    pParseDecoder->DecodeParser (NULL, 0, &sParserInfo);
    pParseDecoder->Uninitialize ();
    WelsDestroyDecoder (pParseDecoder);
  }

  pDecoder->Uninitialize ();
  WelsDestroyDecoder (pDecoder);

  return 0;
}