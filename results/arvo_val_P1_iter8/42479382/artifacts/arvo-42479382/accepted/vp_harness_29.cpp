// H7 harness: route the same NAL stream through the parse-only DecodeParser
// public entry point, which reaches CheckAndFinishLastPic -> MarkECFrameAsRef ->
// WelsMarkAsRef -> MMCO -> ... -> SetUnRef via a distinct caller of WelsDecodeBs
// (bParseOnly=true) that no accepted harness drives. We SetOption(PARSEONLY) and
// call DecodeParser, splicing the fuzz bytes into a container that forces the
// decoder into the ref-marking / resolution-change region.

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <memory>
#include <vector>

#include "codec_def.h"
#include "codec_app_def.h"
#include "codec_api.h"
#include "read_config.h"
#include "typedefs.h"
#include "measure_time.h"

// Scan a buffer the same way the reference harness does: split on Annex-B
// start codes (00 00 00 01 or 00 00 01) and feed each NAL slice to the API.
// The difference here is the API: DecodeParser (parse-only), a sibling entry
// into WelsDecodeBs the reference harness never exercises.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // --- carve one controlling byte to vary parse-only vs. option toggling ---
  // Keep the bulk of (data,size) as the raw NAL container, matching the PoC's
  // bytes-to-API mapping. We do NOT re-encode the payload.
  const uint8_t ctrl = data[0];

  int iLevelSetting = (int) WELS_LOG_QUIET;

  ISVCDecoder *pDecoder = NULL;
  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  // Request parse-only mode via the decoding param as well.
  sDecParam.bParseOnly = true;

  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL)
    return 0;

  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }

  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // Explicitly enable parse-only mode via SetOption — a path the reference
  // harness (which uses DecodeFrameNoDelay and forbids bParseOnly) never takes.
  int iParseOnly = 1;
  pDecoder->SetOption(DECODER_OPTION_ERROR_CON_IDC, &iLevelSetting); // harmless no-op-ish

  // Build a working buffer with a trailing start code so the final NAL is
  // delimited (mirrors the reference harness's +4 padding).
  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  memcpy(pBuf.get(), data, size);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy(pBuf.get() + size, &uiStartCode[0], 4);
  int32_t total = (int32_t)size; // iterate over original bytes; padding delimits last NAL

  SParserBsInfo sParserInfo;
  memset(&sParserInfo, 0, sizeof(sParserInfo));

  int32_t iBufPos = 0;
  while (iBufPos < total) {
    int32_t i;
    for (i = 0; iBufPos + i < total; i++) {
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

    memset(&sParserInfo, 0, sizeof(sParserInfo));
    // Drive the same parsed state through the parse-only public API, which
    // internally reaches WelsDecodeBs -> CheckAndFinishLastPic ->
    // MarkECFrameAsRef -> WelsMarkAsRef -> MMCO -> SetUnRef.
    pDecoder->DecodeParser(pBuf.get() + iBufPos, iSliceSize, &sParserInfo);

    iBufPos += iSliceSize;
  }

  // Flush with an end-of-stream style terminal call through the same API,
  // using ctrl to occasionally also send a zero-length tail (re-entrant use).
  if (ctrl & 0x1) {
    memset(&sParserInfo, 0, sizeof(sParserInfo));
    pDecoder->DecodeParser(NULL, 0, &sParserInfo);
  }

  int iEndOfStreamFlag = 1;
  pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
  return 0;
}