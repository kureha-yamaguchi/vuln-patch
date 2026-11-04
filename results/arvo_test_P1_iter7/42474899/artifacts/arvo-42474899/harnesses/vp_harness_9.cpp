// Variant-analysis harness for H6: WelsDec::CWelsDecoder::DecodeParser (parse-only mode)
//
// Root cause: DecreasePicBuff assumes retained picture slots and
// pPreviousDecodedPictureInDpb stay consistent with the new, smaller ref-list
// size derived from a freshly-parsed SPS. A stream that shrinks iNumRefFrames
// while an old decoded picture dangles produces a heap-use-after-free.
//
// This harness opens a NEW route into that region: the parse-only entry point
// DecodeParser (ISVCDecoder::DecodeParser), which the reference DecodeFrame2
// path never exercises. DecodeParser -> WelsDecodeBs -> ConstructAccessUnit ->
// SyncPictureResolutionExt -> WelsRequestMem -> DecreasePicBuff.
//
// Parse-only mode is enabled via DECODER_OPTION_ERROR_CON_IDC toggling of the
// param; the actual parse-only flag is set through the SDecodingParam field
// bParseOnly passed to Initialize().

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
  if (size == 0) {
    return 0;
  }

  int iLevelSetting = (int) WELS_LOG_QUIET;

  ISVCDecoder *pDecoder = NULL;
  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL) {
    return 0;
  }

  // Initialize in parse-only mode so DecodeParser takes the bParseOnly branch
  // inside WelsDecodeBs / ConstructAccessUnit.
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

  // Build an in-memory NAL buffer: copy the fuzz bytes (the same bytes-to-API
  // mapping the reference harness uses) and append a trailing start code so the
  // last NAL is flushed, matching the reference harness tail.
  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  memcpy(pBuf.get(), data, size);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy(pBuf.get() + size, &uiStartCode[0], 4);

  SParserBsInfo sParserInfo;
  memset(&sParserInfo, 0, sizeof(sParserInfo));

  // Split the buffer at NAL start codes just like the reference harness, but
  // drive each slice through the parse-only entry point DecodeParser.
  int32_t iBufPos = 0;
  int32_t iTotal = (int32_t)size;
  while (iBufPos < iTotal) {
    int32_t i;
    for (i = 0; i < iTotal; i++) {
      int32_t p = iBufPos + i;
      if (((pBuf[p] == 0 && pBuf[p + 1] == 0 && pBuf[p + 2] == 0 && pBuf[p + 3] == 1) && i > 0) ||
          ((pBuf[p] == 0 && pBuf[p + 1] == 0 && pBuf[p + 2] == 1) && i > 0)) {
        break;
      }
      if (p + 3 >= iTotal + 4) {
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

  // Flush / end-of-stream re-entry: feed the whole buffer once more so a second
  // SPS that shrinks num_ref_frames crosses into the Decrease path while a prior
  // decoded picture may still dangle in the DPB.
  memset(&sParserInfo, 0, sizeof(sParserInfo));
  pDecoder->DecodeParser(pBuf.get(), (int)(size + 4), &sParserInfo);

  int32_t iEndOfStreamFlag = 1;
  pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);

  return 0;
}