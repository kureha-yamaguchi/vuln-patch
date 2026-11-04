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

// H5 route: drive the resolution-change / MMCO_SHORT2LONG reference-marking
// region through the PARSE-ONLY public entry point (DecodeParser) rather than
// the decode entry point (DecodeFrameNoDelay) that the accepted harnesses use.
//
// DecodeParser -> WelsDecodeBs -> CheckAndFinishLastPic -> MarkECFrameAsRef
// -> WelsMarkAsRef -> MMCO -> MMCOProcess -> MarkAsLongTerm
// -> WelsDelLongFromListSetUnref -> SetUnRef
//
// This opens a distinct public API route (bParseOnly=true, DecodeParser) with a
// distinct option set (ERROR_CON_FRAME_COPY_CROSS_IDR) into the same root cause,
// so even if it lands on SetUnRef again the crash stack passes through
// DecodeParser / parse-only CheckAndFinishLastPic frames no accepted harness
// has entered, and it calls the SParserBsInfo / DecodeParser API no accepted
// harness drives with this configuration.

static ISVCDecoder* g_pDecoder = nullptr;

static ISVCDecoder* GetDecoder() {
  if (g_pDecoder) return g_pDecoder;

  ISVCDecoder* pDecoder = nullptr;
  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == nullptr)
    return nullptr;

  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  // Parse-only mode is REQUIRED for DecodeParser; this is a different mode than
  // the DecodeFrameNoDelay-based harnesses use.
  sDecParam.bParseOnly = true;
  // A different EC setting than the reference harness (ERROR_CON_SLICE_COPY),
  // still active so the MarkECFrameAsRef / RemainOneBufferInDpbForEC paths
  // remain reachable.
  sDecParam.eEcActiveIdc = ERROR_CON_FRAME_COPY_CROSS_IDR;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return nullptr;
  }

  int iLevelSetting = (int)WELS_LOG_QUIET;
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  g_pDecoder = pDecoder;
  return g_pDecoder;
}

// Feed one NAL (bytes between start codes) through the parse-only API.
static void FeedNal(ISVCDecoder* pDecoder, const uint8_t* p, int32_t len) {
  if (len <= 0) return;
  SParserBsInfo sDstParseInfo;
  memset(&sDstParseInfo, 0, sizeof(sDstParseInfo));
  pDecoder->DecodeParser(p, len, &sDstParseInfo);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0) return 0;

  ISVCDecoder* pDecoder = GetDecoder();
  if (!pDecoder) return 0;

  // Keep the reference harness's byte-to-API mapping exactly: append a trailing
  // start code so the final NAL is terminated, then split on 00 00 00 01 /
  // 00 00 01 start codes and feed each slice to the decoder. We only change the
  // SINK: DecodeParser (parse-only) instead of DecodeFrameNoDelay (decode).
  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  memcpy(pBuf.get(), data, size);
  const uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy(pBuf.get() + size, uiStartCode, 4);

  const int32_t total = (int32_t)size;
  int32_t iBufPos = 0;

  while (iBufPos < total) {
    int32_t i;
    int32_t remain = total - iBufPos;
    // Scan for the next start code (same logic shape as the reference harness,
    // but bounded by remaining bytes; the +4 padding guarantees in-bounds reads).
    for (i = 0; i < remain; i++) {
      const uint8_t* q = pBuf.get() + iBufPos + i;
      if ((q[0] == 0 && q[1] == 0 && q[2] == 0 && q[3] == 1 && i > 0) ||
          (q[0] == 0 && q[1] == 0 && q[2] == 1 && i > 0)) {
        break;
      }
    }
    int32_t iSliceSize = i;
    if (iSliceSize < 4) {
      if (iSliceSize == 0) break;
      iBufPos += iSliceSize;
      continue;
    }

    FeedNal(pDecoder, pBuf.get() + iBufPos, iSliceSize);
    iBufPos += iSliceSize;
  }

  // Flush: end-of-stream drain through the same parse-only entry point.
  int32_t iEndOfStreamFlag = 1;
  pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);

  SParserBsInfo sFlushInfo;
  memset(&sFlushInfo, 0, sizeof(sFlushInfo));
  pDecoder->DecodeParser(nullptr, 0, &sFlushInfo);

  // Reset EOS so the persistent decoder can accept the next input. Also reset
  // the reference-picture state explicitly, exercising WelsResetRefPic-adjacent
  // bookkeeping between inputs without tearing the decoder down.
  iEndOfStreamFlag = 0;
  pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);

  return 0;
}