// Sibling-bug harness: drive the SAME bytes into the manage_dec_ref region
// through the DecodeParser (bParseOnly=true) public entry point + an
// explicit error-concealment option set, a route no accepted harness takes.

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

  int iLevelSetting = (int) WELS_LOG_QUIET; // disable logging while fuzzing

  ISVCDecoder *pDecoder = NULL;

  // Parse-only decoding param: this selects the DecodeParser route inside the
  // library (bParseOnly == true), a different mode into WelsDecodeBs than the
  // app-mode DecodeFrame2 path the existing harnesses use.
  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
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

  // Explicitly drive the error-concealment option path -- this is the state
  // that makes CheckAndFinishLastPic call MarkECFrameAsRef -> WelsMarkAsRef,
  // which is where the use-after-free of a freed SPicture is reached.
  int iErrorConIdc = (int) ERROR_CON_SLICE_COPY;
  pDecoder->SetOption(DECODER_OPTION_ERROR_CON_IDC, &iErrorConIdc);

  // Buffer with a trailing start code appended, mirroring the reference
  // harness's bytes-to-API mapping so the recorded PoC stays a valid seed.
  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  memcpy(pBuf.get(), data, size);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy(pBuf.get() + size, &uiStartCode[0], 4);

  SParserBsInfo sDstParseInfo;
  memset(&sDstParseInfo, 0, sizeof(sDstParseInfo));

  // Primary route: feed the whole blob (incl. the appended start code) into
  // the parse-only entry point. This walks WelsDecodeBs -> CheckAndFinishLastPic
  // -> MarkECFrameAsRef -> WelsMarkAsRef -> MMCO -> ... -> SetUnRef.
  pDecoder->DecodeParser(pBuf.get(), (int)(size + 4), &sDstParseInfo);

  // Re-enter with a flush (NULL / 0) to force end-of-stream handling through
  // the same parse-only path, exercising re-entrant reference management.
  SParserBsInfo sFlushInfo;
  memset(&sFlushInfo, 0, sizeof(sFlushInfo));
  pDecoder->DecodeParser(NULL, 0, &sFlushInfo);

  // Feed the original bytes a second time without the appended start code as a
  // sibling sub-route (different slicing of the same content) to let mutations
  // explore split-NAL boundaries through the parse-only DPB update path.
  SParserBsInfo sDstParseInfo2;
  memset(&sDstParseInfo2, 0, sizeof(sDstParseInfo2));
  pDecoder->DecodeParser(pBuf.get(), (int)size, &sDstParseInfo2);

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);

  return 0;
}