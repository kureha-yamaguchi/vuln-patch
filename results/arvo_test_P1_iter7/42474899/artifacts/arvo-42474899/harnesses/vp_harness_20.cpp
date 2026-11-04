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

// H1: WelsDec::DecreasePicBuff
//
// Route: use the parse-only public entry (DecodeParser) to reach
// WelsDecodeBs -> ConstructAccessUnit -> SyncPictureResolutionExt ->
// WelsRequestMem -> DecreasePicBuff. This is a DISTINCT public route
// (bParseOnly = true) that no accepted harness exercises, and it drives
// the SAME multiple-SPS-with-shrinking-num_ref_frames bytes into the
// Decrease path before reproducing the UAF.
//
// We let the fuzzer own the whole bitstream (num_ref_frames, mb width/height,
// NAL ordering) while we build the AnnexB container framing around it.

static ISVCDecoder* g_pParser   = nullptr;  // parse-only decoder
static bool         g_init_done = false;

static void EnsureInit() {
  if (g_init_done) return;
  g_init_done = true;

  int iLevel = (int) WELS_LOG_QUIET;

  SDecodingParam sParserParam;
  memset(&sParserParam, 0, sizeof(sParserParam));
  sParserParam.eEcActiveIdc        = ERROR_CON_SLICE_COPY;
  sParserParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  sParserParam.bParseOnly          = true;   // <-- distinct mode: DecodeParser path

  if (WelsCreateDecoder(&g_pParser) == 0 && g_pParser) {
    g_pParser->Initialize(&sParserParam);
    g_pParser->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevel);
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  EnsureInit();
  if (g_pParser == nullptr) return 0;

  if (size == 0) return 0;

  // Build an AnnexB buffer: feed the fuzz bytes verbatim, append a trailing
  // start code so the final NAL is terminated like the reference harness does.
  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  memcpy(pBuf.get(), data, size);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy(pBuf.get() + size, uiStartCode, 4);

  const size_t total = size + 4;

  // Walk start-code-delimited NAL units and feed each to the parse-only API.
  // This re-enters WelsDecodeBs -> ConstructAccessUnit -> SyncPictureResolutionExt
  // -> WelsRequestMem -> (Increase|Decrease)PicBuff for every access unit,
  // so a second SPS that shrinks num_ref_frames triggers DecreasePicBuff.
  size_t iBufPos = 0;
  while (iBufPos < total) {
    // find next NAL boundary
    size_t i;
    for (i = 1; iBufPos + i + 3 < total; i++) {
      if (pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
          pBuf[iBufPos + i + 2] == 0 && pBuf[iBufPos + i + 3] == 1) {
        break;
      }
      if (pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
          pBuf[iBufPos + i + 2] == 1) {
        break;
      }
    }
    size_t iSliceSize = i;
    if (iBufPos + iSliceSize > total) {
      iSliceSize = total - iBufPos;
    }
    if (iSliceSize < 4) {
      if (iSliceSize == 0) break;
      iBufPos += iSliceSize;
      continue;
    }

    SParserBsInfo sParserInfo;
    memset(&sParserInfo, 0, sizeof(sParserInfo));

    g_pParser->DecodeParser(pBuf.get() + iBufPos, (int)iSliceSize, &sParserInfo);

    iBufPos += iSliceSize;
  }

  // Flush: end-of-stream re-entry through the parse-only path.
  {
    SParserBsInfo sParserInfo;
    memset(&sParserInfo, 0, sizeof(sParserInfo));
    g_pParser->DecodeParser(NULL, 0, &sParserInfo);
  }

  return 0;
}