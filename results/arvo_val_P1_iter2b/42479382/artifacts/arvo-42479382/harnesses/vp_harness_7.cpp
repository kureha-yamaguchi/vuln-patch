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

// New route into the same region (WelsDecodeBs -> CheckAndFinishLastPic ->
// MarkECFrameAsRef -> WelsMarkAsRef -> MMCO -> MMCOProcess ->
// WelsDelLongFromListSetUnref -> SetUnRef) via the PARSE-ONLY public entry
// point DecodeParser, which routes through WelsDecodeBs along a path that no
// accepted harness exercises (all previous harnesses used DecodeFrame2 /
// DecodeFrameNoDelay / DecodeFrame with bParseOnly == false).
//
// DecodeParser is in the 'uncovered functions to steer toward' list and is a
// distinct public entry point. The SPS resolution-change re-allocation that
// frees the SPicture (SyncPictureResolutionExt -> WelsRequestMem ->
// DestroyPicBuff -> FreePicture) is driven the same way, so a sibling
// use-after-free (or a different fault along the parse-only path) can surface.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0) {
    return 0;
  }

  // Build a buffer identical in spirit to the reference harness: copy the
  // fuzzed bytes and append a trailing start code so the final NAL is flushed.
  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy(pBuf.get(), data, size);
  memcpy(pBuf.get() + size, &uiStartCode[0], 4);

  int iLevelSetting = (int) WELS_LOG_QUIET;

  ISVCDecoder *pDecoder = NULL;
  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL) {
    return 0;
  }

  // Parse-only decoding mode: this takes DecodeParser -> WelsDecodeBs,
  // distinct from the DecodeFrame2 route already covered.
  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  sDecParam.bParseOnly = true;

  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }

  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // Slice the input on start codes, exactly like the reference harness, but
  // feed each slice through DecodeParser (the parse-only public entry point).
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
      if (iSliceSize == 0) {
        break;
      }
      iBufPos += iSliceSize;
      continue;
    }

    memset(&sParserInfo, 0, sizeof(sParserInfo));
    pDecoder->DecodeParser(pBuf.get() + iBufPos, iSliceSize, &sParserInfo);
    iBufPos += iSliceSize;
  }

  // Flush: end-of-stream + a final empty parse call, which drives the tail of
  // WelsDecodeBs (CheckAndFinishLastPic) once more under parse-only mode.
  int32_t iEndOfStreamFlag = 1;
  pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
  memset(&sParserInfo, 0, sizeof(sParserInfo));
  pDecoder->DecodeParser(NULL, 0, &sParserInfo);

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);

  return 0;
}