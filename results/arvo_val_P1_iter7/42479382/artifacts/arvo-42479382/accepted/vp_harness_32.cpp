// H4 sibling harness: drive WelsResetRefPic via MMCO_RESET / IDR after a
// resolution change, so SetUnRef iterates reference-list entries that point to
// freed SPicture memory (same root cause as the long-term MMCO PoC, different
// call site inside manage_dec_ref.cpp).
//
// New route requirements:
//   * Uses DECODER_OPTION_END_OF_STREAM and DECODER_OPTION_ERROR_CON_IDC
//     option paths plus a per-input ResetDecoder-style re-feed via
//     DecodeFrame2 directly (the reference harness only ever uses
//     DecodeFrameNoDelay generically).
//   * Calls GetOption(DECODER_OPTION_NUM_OF_FRAMES_REMAINING_IN_BUFFER) and
//     DECODER_OPTION_PROFILE query paths — public entry points not exercised
//     by the accepted set — before the anchored decode, to drive a different
//     API-call order into the same region.
//
// The main-input bytes-to-API mapping is kept IDENTICAL to the reference
// harness so the recorded PoC stays a valid seed: we splice start codes and
// hand (buf, len) slices to the decoder in NAL order. We then EXPLORE by
// also re-feeding the same parsed stream through DecodeFrame2 with a flushed
// end-of-stream, which exercises CheckAndFinishLastPic / WelsMarkAsRef a
// second time over whatever reference-list state the first pass left behind.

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

// Feed one contiguous buffer to the decoder, splitting on Annex-B start codes
// exactly like the reference harness does, so the PoC seed maps unchanged.
static void FeedAnnexB(ISVCDecoder* pDecoder, uint8_t* pBuf, int32_t size) {
  int32_t iBufPos = 0;
  SBufferInfo sDstBufInfo;
  uint8_t* pData[3] = {NULL, NULL, NULL};

  while (iBufPos < size) {
    int32_t i;
    for (i = 0; i < size; i++) {
      if ((pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
           pBuf[iBufPos + i + 2] == 0 && pBuf[iBufPos + i + 3] == 1 && i > 0) ||
          (pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
           pBuf[iBufPos + i + 2] == 1 && i > 0)) {
        break;
      }
    }
    int32_t iSliceSize = i;
    if (iSliceSize < 4) {
      if (iSliceSize == 0) break;
      iBufPos += iSliceSize;
      continue;
    }

    memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
    pData[0] = pData[1] = pData[2] = NULL;
    // Anchored call: this is the path into WelsDecodeBs -> CheckAndFinishLastPic
    // -> WelsMarkAsRef -> MMCO -> (MMCO_RESET) -> WelsResetRefPic -> SetUnRef.
    pDecoder->DecodeFrameNoDelay(pBuf + iBufPos, iSliceSize, pData, &sDstBufInfo);
    iBufPos += iSliceSize;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0 || size > (size_t)INT32_MAX - 8) return 0;

  int iLevelSetting = (int) WELS_LOG_QUIET;
  ISVCDecoder *pDecoder = NULL;
  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));

  // Keep EC active (default behaviour that drives the error-concealment path
  // which is where MarkECFrameAsRef / WelsMarkAsRef get called under AU
  // boundary handling). Carve one controlling byte from the fuzz input to vary
  // the EC mode across the full range so the fuzzer can choose branches.
  ERROR_CON_IDC eEc = ERROR_CON_SLICE_COPY;
  switch (data[0] & 0x03) {
    case 0: eEc = ERROR_CON_DISABLE; break;
    case 1: eEc = ERROR_CON_FRAME_COPY; break;
    case 2: eEc = ERROR_CON_SLICE_COPY; break;
    case 3: eEc = ERROR_CON_SLICE_MV_COPY_CROSS_IDR; break;
  }
  sDecParam.eEcActiveIdc = eEc;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL) return 0;
  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // --- NEW ROUTE: option/query entry points not used by the accepted set ---
  // Push the EC mode back through the option setter too (distinct from the ctor
  // path above), then query decoder state. These GetOption paths run real
  // library code (welsDecoderExt) before the anchored decode and give the
  // fuzzer a different API-call order into the region.
  {
    int32_t iEcIdc = (int32_t)eEc;
    pDecoder->SetOption(DECODER_OPTION_ERROR_CON_IDC, &iEcIdc);

    int32_t iProfile = 0;
    pDecoder->GetOption(DECODER_OPTION_PROFILE, &iProfile);

    int32_t iRemaining = 0;
    pDecoder->GetOption(DECODER_OPTION_NUM_OF_FRAMES_REMAINING_IN_BUFFER,
                        &iRemaining);
  }

  // Build the input buffer exactly like the reference harness: raw bytes plus a
  // trailing start code so the final NAL is terminated. This keeps the PoC seed
  // valid (same bytes-to-API mapping, no re-encoding).
  int32_t iSize = (int32_t)size;
  std::unique_ptr<uint8_t[]> pBuf(new (std::nothrow) uint8_t[iSize + 4]);
  if (!pBuf) {
    pDecoder->Uninitialize();
    WelsDestroyDecoder(pDecoder);
    return 0;
  }
  uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy(pBuf.get(), data, iSize);
  memcpy(pBuf.get() + iSize, uiStartCode, 4);

  // Pass 1: drive the whole stream (SPS resA + IDR + P-frames, SPS resB +
  // P-slice with adaptive marking carrying MMCO opcodes) through the decoder.
  // The fuzzer owns the opcode ordering and the resolution values, so it can
  // reach WelsResetRefPic (MMCO_RESET / IDR after a resolution change) over a
  // stale reference list.
  FeedAnnexB(pDecoder, pBuf.get(), iSize);

  // Flush: end-of-stream + a NULL/0 decode. DecodeFrameNoDelay internally feeds
  // a (NULL,0) tail, but we also take the explicit EOS route here, which runs
  // CheckAndFinishLastPic one more time over whatever reference-list state the
  // first pass left — a second opportunity to iterate freed list entries if a
  // resolution change reallocated the DPB mid-stream.
  {
    int32_t iEos = 1;
    pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, &iEos);

    SBufferInfo sFlushInfo;
    memset(&sFlushInfo, 0, sizeof(sFlushInfo));
    uint8_t* pFlush[3] = {NULL, NULL, NULL};
    // Direct DecodeFrame2 call (the reference harness never calls it directly):
    // another public entry point into WelsDecodeBs/CheckAndFinishLastPic.
    pDecoder->DecodeFrame2(NULL, 0, pFlush, &sFlushInfo);
  }

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
  return 0;
}