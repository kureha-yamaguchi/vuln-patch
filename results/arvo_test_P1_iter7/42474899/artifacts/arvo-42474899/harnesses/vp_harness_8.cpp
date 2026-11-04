// H6: Reach WelsDec::DecreasePicBuff via the parse-only entry point DecodeParser.
// The reference harness drives DecodeFrameNoDelay (display mode). This harness
// instead flips bParseOnly=true and feeds the same annexB bitstream through
// CWelsDecoder::DecodeParser, a distinct public entry into
// WelsDecodeBs -> ConstructAccessUnit -> SyncPictureResolutionExt -> WelsRequestMem
// -> DecreasePicBuff. Parse-only mode is a code path the fix may not have hardened.

#include <cstddef>
#include <cstdint>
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

// We prepend a small, fixed annexB SPS that establishes a baseline sequence
// (so a *second* SPS in the fuzzed bytes that shrinks num_ref_frames drives the
// Decrease path rather than the initial Create path). The fuzzer owns the rest.
// This header is a well-formed-ish start-code + SPS NAL prefix; the real SPS
// fields come from the fuzzed payload, letting libFuzzer vary iNumRefFrames /
// iMbWidth / iMbHeight across the two sequences.
static const uint8_t kSeedSps[] = {
  0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x0a, 0x95, 0xa8, 0x3c, 0x01,
  0x00, 0x00, 0x01, 0x68, 0xce, 0x3c, 0x80
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  ISVCDecoder *pDecoder = NULL;
  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL)
    return 0;

  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  // Request parse-only mode so DecodeParser is the legal entry point.
  sDecParam.bParseOnly = true;

  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }

  int iLevelSetting = (int) WELS_LOG_QUIET;
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // Also explicitly toggle parse-only via SetOption to be sure the context
  // carries bParseOnly through the DecodeParser path.
  int iParseOnly = 1;
  pDecoder->SetOption(DECODER_OPTION_PARSE_ONLY, &iParseOnly);

  // Build container: fixed seed SPS/PPS first (establishes a baseline DPB),
  // then splice the fuzzed bytes. A second SPS in the fuzzed bytes that changes
  // num_ref_frames will drive the Increase/Decrease branch inside WelsRequestMem.
  size_t total = sizeof(kSeedSps) + size + 4;
  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[total]);
  memcpy(pBuf.get(), kSeedSps, sizeof(kSeedSps));
  memcpy(pBuf.get() + sizeof(kSeedSps), data, size);
  // trailing start code so the last NAL is flushed by the parser's scan
  uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy(pBuf.get() + sizeof(kSeedSps) + size, uiStartCode, 4);

  SParserBsInfo sParseInfo;
  memset(&sParseInfo, 0, sizeof(sParseInfo));

  // Split the combined stream at NAL boundaries and feed each unit through the
  // parse-only entry. This mirrors the reference harness's NAL walking but
  // dispatches to DecodeParser instead of DecodeFrameNoDelay.
  int32_t iTotal = (int32_t) total;
  int32_t iBufPos = 0;
  while (iBufPos < iTotal) {
    int32_t i;
    // find next start code after position iBufPos
    for (i = 1; iBufPos + i + 3 < iTotal; i++) {
      const uint8_t *p = pBuf.get() + iBufPos + i;
      if ((p[0] == 0 && p[1] == 0 && p[2] == 0 && p[3] == 1) ||
          (p[0] == 0 && p[1] == 0 && p[2] == 1)) {
        break;
      }
    }
    int32_t iSliceSize = i;
    if (iBufPos + iSliceSize > iTotal)
      iSliceSize = iTotal - iBufPos;
    if (iSliceSize < 4) {
      iBufPos += iSliceSize;
      if (iSliceSize == 0)
        break;
      continue;
    }

    memset(&sParseInfo, 0, sizeof(sParseInfo));
    pDecoder->DecodeParser(pBuf.get() + iBufPos, iSliceSize, &sParseInfo);
    iBufPos += iSliceSize;
  }

  // Flush: end-of-stream parse call re-enters the parse logic with EOS state.
  int iEndOfStreamFlag = 1;
  pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
  memset(&sParseInfo, 0, sizeof(sParseInfo));
  pDecoder->DecodeParser(NULL, 0, &sParseInfo);

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
  return 0;
}