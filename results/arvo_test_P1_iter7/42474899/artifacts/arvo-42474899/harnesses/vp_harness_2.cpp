// H3 sibling harness: drive SyncPictureResolutionExt via the PARSE-ONLY entry point
// CWelsDecoder::DecodeParser (bParseOnly=true), a public route NOT exercised by the
// accepted set (which only uses DecodeFrameNoDelay/DecodeFrame2). DecodeParser calls
// WelsDecodeBs -> ConstructAccessUnit -> SyncPictureResolutionExt -> WelsRequestMem ->
// Decrease/IncreasePicBuff with pCtx->pParam->bParseOnly set, a mode the fix may not
// have hardened. We build two concatenated annexB access units: a first IDR+SPS to
// allocate the DPB/pTempDec, then a second SPS of DIFFERENT size and smaller
// num_ref_frames, so SyncPictureResolutionExt frees pTempDec and reallocs while the
// retained DPB state is stale -- the same assumption as the PoC, reached through a
// distinct public mode.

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

// A minimal baseline annexB SPS/PPS/IDR scaffold. The fuzzer mutates these bytes
// (especially the SPS payload carved region) to vary iMbWidth/iMbHeight/num_ref_frames,
// which are exactly the fields that steer the Decrease-vs-Increase / resolution-change
// branches in WelsRequestMem reached from SyncPictureResolutionExt.
//
// We prepend a small fixed scaffold so the parser starts inside the right dialect, then
// splice the fuzz bytes in. We do NOT hard-code the PoC; the scaffold only guarantees
// start-code framing so mutations land on SPS fields.

static const uint8_t kStartCode[4] = {0, 0, 0, 1};

// A small canned SPS/PPS so the first AU establishes a sequence before fuzz bytes arrive.
// (NAL header 0x67 = SPS, 0x68 = PPS, 0x65/0x41 = slice). These mirror the shape of the
// recorded PoC's leading NALs; the fuzzer is free to mutate everything after.
static const uint8_t kSeedSps[] = {
  0x67, 0x42, 0x00, 0x0a, 0x95, 0x98, 0x2c, 0x4e
};
static const uint8_t kSeedPps[] = {
  0x68, 0xcb, 0x8c, 0xc0
};

static bool g_init = false;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 1) return 0;

  // Build a bitstream buffer: [startcode][seed SPS][startcode][seed PPS][startcode][fuzz...]
  // then a trailing start code so WelsDecodeBs can delimit the final NAL.
  // The fuzz bytes form the second / later access units: a new-sequence SPS of
  // potentially different size and ref count, driving SyncPictureResolutionExt.
  size_t cap = 4 + sizeof(kSeedSps) + 4 + sizeof(kSeedPps) + 4 + size + 4;
  std::unique_ptr<uint8_t[]> buf(new (std::nothrow) uint8_t[cap]);
  if (!buf) return 0;

  size_t pos = 0;
  memcpy(buf.get() + pos, kStartCode, 4); pos += 4;
  memcpy(buf.get() + pos, kSeedSps, sizeof(kSeedSps)); pos += sizeof(kSeedSps);
  memcpy(buf.get() + pos, kStartCode, 4); pos += 4;
  memcpy(buf.get() + pos, kSeedPps, sizeof(kSeedPps)); pos += sizeof(kSeedPps);
  memcpy(buf.get() + pos, kStartCode, 4); pos += 4;
  memcpy(buf.get() + pos, data, size); pos += size;
  memcpy(buf.get() + pos, kStartCode, 4); pos += 4;
  const size_t total = pos;

  // Create and initialize a PARSE-ONLY decoder: this is the distinct route. The accepted
  // harnesses never set bParseOnly / never call DecodeParser.
  ISVCDecoder *pDecoder = nullptr;
  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == nullptr) return 0;

  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  sDecParam.bParseOnly = true; // <-- the mode that routes through DecodeParser

  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }

  int iLevelSetting = (int)WELS_LOG_QUIET;
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // Split the bitstream into NALs on start codes and feed each to DecodeParser, exactly
  // the way the reference harness slices for DecodeFrameNoDelay, but through the
  // parse-only public entry. This drives WelsDecodeBs -> ConstructAccessUnit ->
  // SyncPictureResolutionExt across multiple access units with changing SPS state.
  SParserBsInfo sParserInfo;
  memset(&sParserInfo, 0, sizeof(sParserInfo));

  int32_t iBufPos = 0;
  const int32_t iTotal = (int32_t)total;
  while (iBufPos < iTotal) {
    int32_t i;
    for (i = 1; iBufPos + i + 3 < iTotal; i++) {
      const uint8_t *p = buf.get() + iBufPos + i;
      if (p[0] == 0 && p[1] == 0 && p[2] == 0 && p[3] == 1) break;
      if (p[0] == 0 && p[1] == 0 && p[2] == 1) break;
    }
    int32_t iSliceSize = i;
    if (iBufPos + iSliceSize > iTotal) iSliceSize = iTotal - iBufPos;
    if (iSliceSize <= 0) break;

    if (iSliceSize >= 4) {
      memset(&sParserInfo, 0, sizeof(sParserInfo));
      pDecoder->DecodeParser(buf.get() + iBufPos, iSliceSize, &sParserInfo);
    }
    iBufPos += iSliceSize;
  }

  // Flush: feed end-of-stream to the parse path, re-entering ConstructAccessUnit with
  // end-of-stream state -- another way to exercise the same DPB free logic.
  memset(&sParserInfo, 0, sizeof(sParserInfo));
  pDecoder->DecodeParser(nullptr, 0, &sParserInfo);

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
  (void)g_init;
  return 0;
}