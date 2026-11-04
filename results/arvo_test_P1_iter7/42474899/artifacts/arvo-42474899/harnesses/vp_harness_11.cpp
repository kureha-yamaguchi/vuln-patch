// Variant harness H6: drive the parse-only route (DecodeParser) into the
// DPB-shrink region (SyncPictureResolutionExt -> WelsRequestMem -> DecreasePicBuff).
//
// Parse-only mode is enabled through SDecodingParam.bParseOnly at Initialize
// time, and the bitstream is fed through CWelsDecoder::DecodeParser -- a public
// entry point no accepted harness in this set uses. The DPB realloc happens in
// ConstructAccessUnit *before* DecodeCurrentAccessUnit, so a crafted multi-SPS
// annexB stream whose second new-sequence SPS shrinks num_ref_frames reaches
// DecreasePicBuff ahead of any CABAC slice decode.
//
// We deliberately steer away from the slice-decode / error-concealment paths
// (InitCabacDecEngineFromBS buffer realloc, NeedErrorCon overflow) by disabling
// error concealment and keeping the per-input work tiny.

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
  if (size < 8) return 0;

  // Carve a couple of controlling bytes from the head so libFuzzer owns the
  // SPS fields that drive num_ref_frames / resolution; the rest is the payload
  // we splice in. We do NOT clamp them -- give the fuzzer the full range.
  //
  // The fuzzer's mutations of the PoC naturally vary the SPS fields embedded in
  // the bitstream; we leave the bitstream shape itself to the input (the PoC is
  // already a multi-SPS annexB stream), only ensuring there is a leading start
  // code so DetectStartCodePrefix accepts it.

  int iLevelSetting = (int) WELS_LOG_QUIET; // disable logging while fuzzing

  ISVCDecoder *pDecoder = NULL;
  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));

  // Disable error concealment to steer away from the NeedErrorCon /
  // CheckAndFinishLastPic error-concealment defect.
  sDecParam.eEcActiveIdc = ERROR_CON_DISABLE;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  // Enable parse-only mode: this routes DecodeParser through WelsDecodeBs ->
  // ConstructAccessUnit -> SyncPictureResolutionExt -> WelsRequestMem ->
  // DecreasePicBuff, which is the under-fuzzed route for this region.
  sDecParam.bParseOnly = true;

  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL) {
    return 0;
  }

  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  int iEcIdc = (int) ERROR_CON_DISABLE;
  pDecoder->SetOption(DECODER_OPTION_ERROR_CON_IDC, &iEcIdc);

  // Build the container ourselves: guarantee a leading annexB start code so the
  // start-code detector accepts the stream, then splice the fuzz bytes in. If
  // the input already starts with a start code we just pass it through; this
  // keeps the recorded PoC (which begins 00 00 01) a valid seed.
  std::unique_ptr<uint8_t[]> pBuf;
  const uint8_t *pFeed = NULL;
  int32_t iFeedLen = 0;

  bool bHasStart =
      (size >= 4 && data[0] == 0 && data[1] == 0 && data[2] == 0 && data[3] == 1) ||
      (size >= 3 && data[0] == 0 && data[1] == 0 && data[2] == 1);

  if (bHasStart) {
    // Append a trailing start code to mimic the reference harness's framing so
    // the final NAL is flushed.
    pBuf.reset(new uint8_t[size + 4]);
    memcpy(pBuf.get(), data, size);
    uint8_t uiStartCode[4] = {0, 0, 0, 1};
    memcpy(pBuf.get() + size, uiStartCode, 4);
    pFeed = pBuf.get();
    iFeedLen = (int32_t)(size + 4);
  } else {
    uint8_t uiStartCode[4] = {0, 0, 0, 1};
    pBuf.reset(new uint8_t[size + 8]);
    memcpy(pBuf.get(), uiStartCode, 4);
    memcpy(pBuf.get() + 4, data, size);
    memcpy(pBuf.get() + 4 + size, uiStartCode, 4);
    pFeed = pBuf.get();
    iFeedLen = (int32_t)(size + 8);
  }

  // Parse-only entry point. This reaches ConstructAccessUnit ->
  // SyncPictureResolutionExt -> WelsRequestMem -> DecreasePicBuff for any
  // stream carrying multiple new-sequence SPS with differing num_ref_frames,
  // which is the region's root-cause assumption we are probing.
  SParserBsInfo sParserInfo;
  memset(&sParserInfo, 0, sizeof(sParserInfo));

  pDecoder->DecodeParser(pFeed, iFeedLen, &sParserInfo);

  // Flush: a NULL/0 parse re-enters the AU-construction logic with end-of-stream
  // state, a second (re-entrant) pass over the same DPB realloc logic.
  memset(&sParserInfo, 0, sizeof(sParserInfo));
  pDecoder->DecodeParser(NULL, 0, &sParserInfo);

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);

  return 0;
}