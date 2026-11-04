// H7: Drive the resolution-change / reference-marking region through the
// PARSE-ONLY public entry point CWelsDecoder::DecodeParser (bParseOnly=true),
// a different route into WelsDecodeBs -> CheckAndFinishLastPic ->
// MarkECFrameAsRef -> WelsMarkAsRef -> MMCO -> ... -> SetUnRef than the
// reference harness's DecodeFrameNoDelay path.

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

// The project's own OSS-Fuzz build links libopenh264; ISVCDecoder exposes
// DecodeParser(const unsigned char*, int, SParserBsInfo*) as a public virtual.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  int iLevelSetting = (int) WELS_LOG_QUIET;

  ISVCDecoder *pDecoder = NULL;
  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL)
    return 0;

  // Parse-only mode: this is the sibling entry point not exercised by the
  // reference harness. bParseOnly=1 routes DecodeParser -> WelsDecodeBs with
  // pDstBsInfo set, and CheckAndFinishLastPic still runs error concealment /
  // reference marking on the same stale-DPB state after a resolution change.
  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  sDecParam.bParseOnly = 1;
  // Keep EC active (default-ish) so MarkECFrameAsRef path is reachable.
  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // Build the Annex-B container: emit a leading start code so the parser
  // begins in the right dialect, then splice the fuzz bytes directly after it
  // (no re-encoding). A trailing start code bounds the final NAL. The PoC
  // bytes flow in verbatim, preserving the recorded bytes-to-API mapping.
  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 8]);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};
  size_t total = 0;
  memcpy(pBuf.get() + total, uiStartCode, 4);
  total += 4;
  memcpy(pBuf.get() + total, data, size);
  total += size;
  memcpy(pBuf.get() + total, uiStartCode, 4);
  total += 4;

  SParserBsInfo sParserInfo;
  memset(&sParserInfo, 0, sizeof(sParserInfo));

  // Feed the whole buffer so the stream can span an SPS resolution change plus
  // the adaptive marking / MMCO slices that drive the reference lists through
  // freed DPB memory in parse-only mode.
  pDecoder->DecodeParser(pBuf.get(), (int)total, &sParserInfo);

  // Re-drive the same parsed state with a flush call, exercising the AU
  // boundary / CheckAndFinishLastPic path once more under parse-only.
  memset(&sParserInfo, 0, sizeof(sParserInfo));
  pDecoder->DecodeParser(NULL, 0, &sParserInfo);

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
  return 0;
}