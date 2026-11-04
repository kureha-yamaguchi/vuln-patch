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

// H4 variant: drive the SAME bytes into the ref-marking / EC region through a
// DIFFERENT public entry point than the accepted harnesses.
//
// Accepted harnesses already reach WelsDecodeBs -> CheckAndFinishLastPic
// -> MarkECFrameAsRef -> WelsMarkAsRef via DecodeFrameNoDelay/DecodeFrame2.
// Here we route the identical container through CWelsDecoder::DecodeParser
// (DECODER_OPTION_IS_REF_PIC / parse-only mode), which is the *other* caller
// of WelsDecodeBs and is NOT exercised by any accepted harness. This reaches
// the same CheckAndFinishLastPic/MarkECFrameAsRef chain (and thus
// RemainOneBufferInDpbForEC via the EC fallback in WelsMarkAsRef) under the
// parse-only decoder state, a distinct path the fix may not harden.
//
// We keep the reference harness's bytes-to-API mapping for the payload: the
// fuzz bytes are the Annex-B elementary stream, split on start codes and fed
// one NAL at a time, so the recorded PoC remains a valid seed.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  int32_t i;
  int32_t iBufPos = 0;
  int32_t iEndOfStreamFlag;
  int iLevelSetting = (int) WELS_LOG_QUIET;
  int32_t iSliceSize;
  ISVCDecoder *pDecoder = NULL;
  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));

  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};

  memcpy(pBuf.get(), data, size);
  memcpy(pBuf.get() + size, &uiStartCode[0], 4);

  // Keep EC active (non-DISABLE) so the WelsMarkAsRef error fallback dives into
  // RemainOneBufferInDpbForEC rather than bailing out. ERROR_CON_SLICE_COPY
  // matches the reference harness/PoC shaping.
  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  // Request parse-only so the decoder takes the DecodeParser branch into
  // WelsDecodeBs (pDstBsInfo != NULL path) rather than the frame-output path.
  sDecParam.bParseOnly = true;

  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL)
    return 0;

  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // Explicitly flip the parse-only option on as well (belt-and-suspenders:
  // this is the public option that gates the DecodeParser code path, a
  // project function/option the accepted harnesses never set).
  int32_t iParseOnly = 1;
  pDecoder->SetOption(DECODER_OPTION_IS_REF_PIC, &iParseOnly);

  SParserBsInfo sParserInfo;
  memset(&sParserInfo, 0, sizeof(sParserInfo));

  while (1) {
    if (iBufPos >= (int32_t) size) {
      iEndOfStreamFlag = 1;
      pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
      break;
    }

    for (i = 0; iBufPos + i + 3 < (int32_t) size; i++) {
      if ((pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
           pBuf[iBufPos + i + 2] == 0 && pBuf[iBufPos + i + 3] == 1 && i > 0) ||
          (pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
           pBuf[iBufPos + i + 2] == 1 && i > 0)) {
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

    // NEW ROUTE: feed the same NAL bytes through DecodeParser (parse-only),
    // the sibling caller of WelsDecodeBs that no accepted harness exercises.
    memset(&sParserInfo, 0, sizeof(sParserInfo));
    pDecoder->DecodeParser(pBuf.get() + iBufPos, iSliceSize, &sParserInfo);

    iBufPos += iSliceSize;
  }

  // Flush: a final empty parse call to drive the end-of-stream handling through
  // the same chain (CheckAndFinishLastPic with pending AU data).
  {
    SParserBsInfo sFlush;
    memset(&sFlush, 0, sizeof(sFlush));
    pDecoder->DecodeParser(NULL, 0, &sFlush);
  }

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);

  return 0;
}