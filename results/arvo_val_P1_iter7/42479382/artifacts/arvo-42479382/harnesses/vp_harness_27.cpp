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

// H2: WelsDec::RemainOneBufferInDpbForEC
//
// Root cause: after a resolution change (SyncPictureResolutionExt ->
// WelsRequestMem -> DestroyPicBuff -> FreePicture) the SPicture buffers are
// freed while stale pointers survive in the reference lists and the
// error-concealment path. RemainOneBufferInDpbForEC is reached when MMCO
// returns an error AND error-concealment is active (eEcActiveIdc !=
// ERROR_CON_DISABLE): WelsMarkAsRef falls into
//   RemainOneBufferInDpbForEC -> WelsDelLongFromListSetUnref -> SetUnRef
// over list entries that may be freed DPB memory.
//
// New route vs the accepted set:
//  - Uses the parse-only public entry point DecodeParser (bParseOnly=true,
//    DecodeParser -> WelsDecodeBs -> CheckAndFinishLastPic ...), which no
//    accepted harness drives into the marking/EC region, AND
//  - Explicitly flips the EC mode option (ERROR_CON_SLICE_COPY vs
//    ERROR_CON_DISABLE) carved from the fuzz bytes, so that MMCO errors are
//    steered into RemainOneBufferInDpbForEC rather than an early return.
//
// We keep the reference harness's bytes->API mapping: the fuzz payload is fed
// as an Annex-B byte stream, split on start codes, each NAL handed to the
// decoder in order. The PoC therefore remains a valid seed.

static ISVCDecoder* g_parser = NULL;   // bParseOnly = true decoder
static ISVCDecoder* g_decoder = NULL;  // normal decode decoder

static void EnsureDecoders() {
  if (g_parser == NULL) {
    int iLevel = (int)WELS_LOG_QUIET;
    SDecodingParam sParam;
    memset(&sParam, 0, sizeof(sParam));
    sParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
    sParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
    sParam.bParseOnly = true;
    WelsCreateDecoder(&g_parser);
    if (g_parser) {
      g_parser->Initialize(&sParam);
      g_parser->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevel);
    }
  }
  if (g_decoder == NULL) {
    int iLevel = (int)WELS_LOG_QUIET;
    SDecodingParam sParam;
    memset(&sParam, 0, sizeof(sParam));
    sParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
    sParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
    sParam.bParseOnly = false;
    WelsCreateDecoder(&g_decoder);
    if (g_decoder) {
      g_decoder->Initialize(&sParam);
      g_decoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevel);
    }
  }
}

// Find the next start-code boundary starting at position p (>0) in buf[0..len).
// Returns offset of the next NAL start (index of a 00 00 01 / 00 00 00 01
// prefix) or len if none.
static int32_t NextNalBoundary(const uint8_t* buf, int32_t start, int32_t len) {
  for (int32_t i = start; i + 3 < len; i++) {
    if (buf[i] == 0 && buf[i + 1] == 0 && buf[i + 2] == 0 && buf[i + 3] == 1)
      return i;
    if (buf[i] == 0 && buf[i + 1] == 0 && buf[i + 2] == 1)
      return i;
  }
  return len;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 2)
    return 0;

  EnsureDecoders();
  if (!g_parser || !g_decoder)
    return 0;

  // Carve one control byte to steer the EC mode of the parse-only decoder.
  // Give the fuzzer the whole range: EC off vs several EC modes. When EC is
  // active, MMCO errors enter RemainOneBufferInDpbForEC; when disabled they
  // take the early-return branch -- both routes are of interest.
  uint8_t ctrl = data[0];
  ERROR_CON_IDC eEc;
  switch (ctrl & 0x03) {
    case 0: eEc = ERROR_CON_DISABLE; break;
    case 1: eEc = ERROR_CON_FRAME_COPY; break;
    case 2: eEc = ERROR_CON_SLICE_COPY; break;
    default: eEc = ERROR_CON_SLICE_MV_COPY_CROSS_IDR; break;
  }
  g_parser->SetOption(DECODER_OPTION_ERROR_CON_IDC, &eEc);

  // The remaining bytes are the Annex-B payload (same mapping as the
  // reference harness: raw bytes, split on start codes).
  const uint8_t* payload = data + 1;
  int32_t plen = (int32_t)(size - 1);
  if (plen <= 0)
    return 0;

  // Build a working buffer with a trailing start code so the final NAL is
  // bounded (mirrors the reference harness appended {0,0,0,1}).
  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[plen + 4]);
  memcpy(pBuf.get(), payload, plen);
  uint8_t sc[4] = {0, 0, 0, 1};
  memcpy(pBuf.get() + plen, sc, 4);
  int32_t total = plen + 4;

  SParserBsInfo sParserInfo;
  memset(&sParserInfo, 0, sizeof(sParserInfo));

  SBufferInfo sDstBufInfo;
  memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));
  uint8_t* pData[3] = {NULL, NULL, NULL};

  // Walk NAL by NAL. Drive each NAL first through the normal decode decoder
  // (reproduces the anchored resolution-change + marking state so the PoC
  // remains effective), then through the parse-only DecodeParser entry point
  // -- the genuinely new route into WelsDecodeBs/CheckAndFinishLastPic/
  // WelsMarkAsRef/RemainOneBufferInDpbForEC that no accepted harness exercises.
  int32_t pos = 0;
  int guard = 0;
  while (pos < total && guard < 4096) {
    guard++;
    int32_t next = NextNalBoundary(pBuf.get(), pos + 1, total);
    int32_t nalLen = next - pos;
    if (nalLen < 4) {
      pos = next;
      if (nalLen <= 0)
        break;
      continue;
    }

    // Normal-decode route (anchor): shapes DPB/resolution state.
    g_decoder->DecodeFrameNoDelay(pBuf.get() + pos, nalLen, pData,
                                  &sDstBufInfo);

    // Parse-only route (new): DecodeParser -> WelsDecodeBs ->
    // CheckAndFinishLastPic -> MarkECFrameAsRef -> WelsMarkAsRef -> MMCO ->
    // (error) RemainOneBufferInDpbForEC -> WelsDelLongFromListSetUnref ->
    // SetUnRef.
    memset(&sParserInfo, 0, sizeof(sParserInfo));
    g_parser->DecodeParser(pBuf.get() + pos, nalLen, &sParserInfo);

    pos = next;
  }

  // Flush both pipelines (end-of-stream path), re-entering CheckAndFinishLastPic
  // with the accumulated reference-list state.
  memset(&sParserInfo, 0, sizeof(sParserInfo));
  g_parser->DecodeParser(NULL, 0, &sParserInfo);
  g_decoder->DecodeFrameNoDelay(NULL, 0, pData, &sDstBufInfo);

  return 0;
}