// Sibling-bug harness: drive the recorded PoC into the manage_dec_ref region
// through the ParseOnly / DecodeParser public entry point, a route the
// reference DecodeFrameNoDelay harness never walks.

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

  int32_t i;
  int32_t iBufPos = 0;
  int32_t iEndOfStreamFlag;
  int iLevelSetting = (int) WELS_LOG_QUIET; // disable logging while fuzzing
  int32_t iSliceSize;

  ISVCDecoder *pDecoder = NULL;

  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));

  // SAME byte-to-API mapping as the reference harness: copy input and append a
  // trailing start code so the generic slice splitter below works verbatim.
  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy(pBuf.get(), data, size);
  memcpy(pBuf.get() + size, &uiStartCode[0], 4);

  // Error concealment active so the EC ref-marking path (MarkECFrameAsRef ->
  // WelsMarkAsRef -> MMCO -> ... -> SetUnRef) stays reachable.
  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  // NEW ROUTE: configure the decoder in parse-only mode so DecodeParser is the
  // valid entry point into WelsDecodeBs instead of DecodeFrameNoDelay.
  sDecParam.bParseOnly = true;

  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL)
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

    // Identical slice-splitting logic to the reference harness: this is what
    // makes the recorded PoC a valid seed for this harness.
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

    // NEW ROUTE into the touched region: DecodeParser instead of
    // DecodeFrameNoDelay. DecodeParser -> WelsDecodeBs -> CheckAndFinishLastPic
    // -> MarkECFrameAsRef -> WelsMarkAsRef -> MMCO -> MMCOProcess ->
    // WelsDelLongFromListSetUnref -> SetUnRef.
    memset(&sParserInfo, 0, sizeof(sParserInfo));
    pDecoder->DecodeParser(pBuf.get() + iBufPos, iSliceSize, &sParserInfo);

    iBufPos += iSliceSize;
  }

  // Flush: a final parse-only call with no input drives the end-of-stream /
  // last-pic finishing path (CheckAndFinishLastPic on the pending AU).
  memset(&sParserInfo, 0, sizeof(sParserInfo));
  pDecoder->DecodeParser(NULL, 0, &sParserInfo);

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);

  return 0;
}