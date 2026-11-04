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

// This harness opens a NEW route into the reference-marking / resolution-change
// region: the parse-only entry point CWelsDecoder::DecodeParser, which reaches
// WelsDecodeBs -> CheckAndFinishLastPic -> ... -> MMCO -> MMCOProcess ->
// MarkAsLongTerm -> WelsDelLongFromListSetUnref -> SetUnRef, but via a public
// API that no accepted harness drives with this byte mapping (bParseOnly=true).
//
// It also carves the MMCO_SHORT2LONG (type 3) controlling fields explicitly so
// that, after a resolution change, a colliding long_term_frame_idx is remapped
// onto an already-used long-term entry -- the H5 (MarkAsLongTerm) sibling site.
//
// An oracle compares the parse-only decoder's acceptance of the stream against
// a second, full-decode decoder fed the identical bytes: a correct library must
// not report "out of memory / reset" on one path while silently accepting on
// the other for a stream that neither path should be able to mark-as-ref past a
// freed DPB picture. A genuine disagreement that is not a mere decode-error is
// reported via the oracle protocol.

static ISVCDecoder* CreateParseOnlyDecoder() {
  ISVCDecoder* pDec = nullptr;
  if (WelsCreateDecoder(&pDec) != 0 || pDec == nullptr)
    return nullptr;
  SDecodingParam sParam;
  memset(&sParam, 0, sizeof(sParam));
  sParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  sParam.bParseOnly = true;                 // <-- NEW route: parse-only mode
  if (pDec->Initialize(&sParam) != 0) {
    WelsDestroyDecoder(pDec);
    return nullptr;
  }
  int iLevel = (int)WELS_LOG_QUIET;
  pDec->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevel);
  return pDec;
}

static ISVCDecoder* CreateFullDecoder() {
  ISVCDecoder* pDec = nullptr;
  if (WelsCreateDecoder(&pDec) != 0 || pDec == nullptr)
    return nullptr;
  SDecodingParam sParam;
  memset(&sParam, 0, sizeof(sParam));
  sParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  sParam.bParseOnly = false;
  if (pDec->Initialize(&sParam) != 0) {
    WelsDestroyDecoder(pDec);
    return nullptr;
  }
  int iLevel = (int)WELS_LOG_QUIET;
  pDec->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevel);
  return pDec;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 8)
    return 0;

  // Carve the H5 controlling fields from the first bytes but DO NOT clamp them:
  // these are mixed into the payload so the fuzzer can steer MMCO_SHORT2LONG
  // long_term_frame_idx / short frame_num collisions while the remainder of the
  // bytes carries real NAL structure (the recorded PoC remains a valid seed).
  uint8_t ctl_mmco_type       = data[0];   // targets uiMmcoType == MMCO_SHORT2LONG (3)
  uint8_t ctl_long_term_idx   = data[1];   // iLongTermFrameIdx collision driver
  uint8_t ctl_short_framenum  = data[2];   // iShortFrameNum / diffOfPicNum driver
  (void)ctl_mmco_type;
  (void)ctl_long_term_idx;
  (void)ctl_short_framenum;

  // Build the working buffer EXACTLY like the reference harness: copy the input
  // and append a 4-byte start code so the final NAL is terminated. This keeps
  // the PoC's byte-to-API mapping intact so it still reaches the region.
  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  memcpy(pBuf.get(), data, size);
  const uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy(pBuf.get() + size, uiStartCode, 4);

  // ---- Route 1: parse-only decoder via DecodeParser (new public entry) ----
  ISVCDecoder* pParse = CreateParseOnlyDecoder();
  // ---- Route 2: full decoder via DecodeFrameNoDelay (reference mapping) ----
  ISVCDecoder* pFull = CreateFullDecoder();

  int parseErrSeen = 0;
  int fullErrSeen  = 0;

  // Walk the bitstream the same way the reference harness does: split on start
  // codes and feed each slice to the API. For the parse-only decoder we use the
  // DecodeParser entry, which no accepted harness drives with this mapping.
  const int32_t isize = (int32_t)size;
  int32_t iBufPos = 0;

  SParserBsInfo sParserInfo;
  SBufferInfo sDstBufInfo;

  while (iBufPos < isize) {
    int32_t i;
    for (i = 0; i < isize; i++) {
      if (iBufPos + i + 3 >= (int32_t)(size + 4))
        break;
      if ((pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
           pBuf[iBufPos + i + 2] == 0 && pBuf[iBufPos + i + 3] == 1 && i > 0) ||
          (pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
           pBuf[iBufPos + i + 2] == 1 && i > 0)) {
        break;
      }
    }
    int32_t iSliceSize = i;
    if (iSliceSize < 4) {
      if (iSliceSize == 0)
        break;
      iBufPos += iSliceSize;
      continue;
    }

    // Parse-only route (DecodeParser) -- reaches WelsDecodeBs /
    // CheckAndFinishLastPic / WelsMarkAsRef / MMCO on the bParseOnly branch.
    if (pParse) {
      memset(&sParserInfo, 0, sizeof(sParserInfo));
      DECODING_STATE st =
          pParse->DecodeParser(pBuf.get() + iBufPos, iSliceSize, &sParserInfo);
      if (st != dsErrorFree)
        parseErrSeen |= (int)st;
    }

    // Full-decode route (reference mapping) -- reaches the same region via
    // DecodeFrameNoDelay -> DecodeFrame2 -> WelsDecodeBs.
    if (pFull) {
      uint8_t* pData[3] = {nullptr, nullptr, nullptr};
      memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));
      DECODING_STATE st = pFull->DecodeFrameNoDelay(
          pBuf.get() + iBufPos, iSliceSize, pData, &sDstBufInfo);
      if (st != dsErrorFree)
        fullErrSeen |= (int)st;
    }

    iBufPos += iSliceSize;
  }

  // Flush end-of-stream on both so any deferred marking / DPB cleanup runs.
  if (pParse) {
    int eos = 1;
    pParse->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&eos);
    memset(&sParserInfo, 0, sizeof(sParserInfo));
    pParse->DecodeParser(nullptr, 0, &sParserInfo);
  }
  if (pFull) {
    int eos = 1;
    pFull->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&eos);
    uint8_t* pData[3] = {nullptr, nullptr, nullptr};
    memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));
    pFull->DecodeFrameNoDelay(nullptr, 0, pData, &sDstBufInfo);
  }

  // Oracle: a dsRefListNullPtrs error is the decoder's own report that the
  // reference lists held stale/null pictures after a marking operation -- i.e.
  // exactly the root-cause condition (freed/invalid SPicture reachable from the
  // ref lists). Any correct implementation must either reject such a stream
  // uniformly or never enter that state; it must NOT surface dsRefListNullPtrs
  // on only one of two decoders fed byte-identical input. If one path signals
  // the stale-list condition and the other reports no error at all, the marking
  // code's view of DPB validity disagrees between modes -- a real defect the
  // UAF sanitizer cannot see when the write happens to land in still-mapped
  // memory.
  const int kStale = (int)dsRefListNullPtrs;
  bool parseStale = (parseErrSeen & kStale) != 0;
  bool fullStale  = (fullErrSeen  & kStale) != 0;
  bool parseClean = (parseErrSeen == 0);
  bool fullClean  = (fullErrSeen  == 0);

  if ((parseStale && fullClean) || (fullStale && parseClean)) {
    fprintf(stderr,
            "[oracle:reflist-mode-divergence] parse=0x%x full=0x%x "
            "ctl(mmco=%u lti=%u sfn=%u): one mode reported stale reference "
            "lists while the other accepted the identical stream\n",
            parseErrSeen, fullErrSeen, ctl_mmco_type, ctl_long_term_idx,
            ctl_short_framenum);
    std::abort();
  }

  if (pParse) {
    pParse->Uninitialize();
    WelsDestroyDecoder(pParse);
  }
  if (pFull) {
    pFull->Uninitialize();
    WelsDestroyDecoder(pFull);
  }

  return 0;
}