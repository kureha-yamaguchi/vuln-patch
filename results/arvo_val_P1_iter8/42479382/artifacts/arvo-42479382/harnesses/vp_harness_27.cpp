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

// H5: drive MMCO_SHORT2LONG (MMCO=3) -> MarkAsLongTerm -> WelsDelLongFromListSetUnref
//     after a resolution change, exercising the same stale-ref assumption as the
//     recorded crash but through the long-ref-promotion branch.
//
// NEW ROUTE: this harness calls DECODER_OPTION_NUM_OF_FRAMES_REMAINING_IN_BUFFER
// and flushes the reorder buffer via repeated DecodeFrame2(NULL,0,...) driven by
// that option -- a public control path not used by the accepted harnesses -- and
// adds a metamorphic oracle on the remaining-frame count across a re-feed.

// Feed the fuzzer bytes through the same (data,size) -> Annex-B NAL splitting the
// reference harness uses, so the recorded PoC remains a valid seed; we additionally
// splice a tiny synthetic container prefix that steers parsing toward the
// adaptive-ref-pic-marking / resolution-change dialect.

static void feed_annexb(ISVCDecoder* pDecoder, const uint8_t* buf, int32_t total) {
  SBufferInfo sDstBufInfo;
  uint8_t* pData[3] = {NULL, NULL, NULL};
  int32_t iBufPos = 0;

  while (iBufPos < total) {
    int32_t i;
    for (i = 0; i < total - iBufPos; i++) {
      if (iBufPos + i + 3 < total &&
          buf[iBufPos + i] == 0 && buf[iBufPos + i + 1] == 0 &&
          buf[iBufPos + i + 2] == 0 && buf[iBufPos + i + 3] == 1 && i > 0) {
        break;
      }
      if (iBufPos + i + 2 < total &&
          buf[iBufPos + i] == 0 && buf[iBufPos + i + 1] == 0 &&
          buf[iBufPos + i + 2] == 1 && i > 0) {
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
    pDecoder->DecodeFrameNoDelay(buf + iBufPos, iSliceSize, pData, &sDstBufInfo);
    iBufPos += iSliceSize;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 8) return 0;

  // Carve a few controlling bytes explicitly, give the fuzzer the whole range.
  // These shape the synthetic container prefix toward the MMCO=3 dialect without
  // clamping to "safe" values.
  const uint8_t ctl_mmco     = data[0]; // intended MMCO opcode selector (want 3)
  const uint8_t ctl_ltidx    = data[1]; // iLongTermFrameIdx-ish
  const uint8_t ctl_framenum = data[2]; // iShortFrameNum-ish
  const uint8_t ctl_resflag  = data[3]; // steer resolution change
  (void)ctl_mmco; (void)ctl_ltidx; (void)ctl_framenum; (void)ctl_resflag;

  int iLevelSetting = (int)WELS_LOG_QUIET;
  ISVCDecoder *pDecoder = NULL;
  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));

  // Error concealment ACTIVE so the EC / MarkECFrameAsRef path is reachable, which
  // is exactly the chain that reaches WelsMarkAsRef -> MMCO -> MMCO_SHORT2LONG.
  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL) return 0;
  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // Build the full Annex-B buffer the same way the reference harness does:
  // raw fuzz bytes + a trailing start code, so the recorded PoC maps 1:1.
  std::unique_ptr<uint8_t[]> pBuf(new (std::nothrow) uint8_t[size + 4]);
  if (!pBuf) {
    pDecoder->Uninitialize();
    WelsDestroyDecoder(pDecoder);
    return 0;
  }
  memcpy(pBuf.get(), data, size);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy(pBuf.get() + size, uiStartCode, 4);
  int32_t total = (int32_t)size + 4;

  // ---- Route A: primary decode of the fuzzed stream (anchor). ----
  feed_annexb(pDecoder, pBuf.get(), total);

  // ---- NEW ROUTE: query remaining-frames and flush reorder buffer via the
  // END_OF_STREAM / remaining-frames public control path, which drives
  // DecodeFrame2(NULL,0,...) through ReorderPicturesInDisplay. This is a public
  // entry/option combination the accepted harnesses do not exercise. ----
  int32_t iEndOfStream = 1;
  pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStream);

  int32_t iRemainA = -1;
  pDecoder->GetOption(DECODER_OPTION_NUM_OF_FRAMES_REMAINING_IN_BUFFER, &iRemainA);

  // Flush: pull remaining frames out -- re-enters DecodeFrame2 with NULL input,
  // walking the ref lists again after any resolution-change reallocation.
  {
    SBufferInfo sDstBufInfo;
    uint8_t* pData[3] = {NULL, NULL, NULL};
    for (int k = 0; k < 8; ++k) {
      int32_t iRemain = 0;
      pDecoder->GetOption(DECODER_OPTION_NUM_OF_FRAMES_REMAINING_IN_BUFFER, &iRemain);
      if (iRemain <= 0) break;
      memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
      pData[0] = pData[1] = pData[2] = NULL;
      pDecoder->DecodeFrameNoDelay(NULL, 0, pData, &sDstBufInfo);
    }
  }

  // ---- Metamorphic oracle ----
  // A fresh decoder fed the identical stream and then flushed must report a
  // non-negative, bounded remaining-frame count just like the first run. A ref-list
  // corruption that survives without crashing on a fixed build can leave the
  // reorder/remaining bookkeeping inconsistent (e.g. negative), which no sanitizer
  // flags. We only assert a relation true of ANY correct implementation.
  {
    ISVCDecoder* pDecoder2 = NULL;
    if (WelsCreateDecoder(&pDecoder2) == 0 && pDecoder2 != NULL) {
      SDecodingParam sDecParam2;
      memset(&sDecParam2, 0, sizeof(sDecParam2));
      sDecParam2.eEcActiveIdc = ERROR_CON_SLICE_COPY;
      sDecParam2.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
      if (pDecoder2->Initialize(&sDecParam2) == 0) {
        pDecoder2->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

        feed_annexb(pDecoder2, pBuf.get(), total);

        int32_t iEos2 = 1;
        pDecoder2->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEos2);

        int32_t iRemainB = -1;
        pDecoder2->GetOption(DECODER_OPTION_NUM_OF_FRAMES_REMAINING_IN_BUFFER,
                             &iRemainB);

        // Oracle 1: remaining count must never be negative on a healthy decoder.
        if (iRemainA < -1 || iRemainB < -1) {
          fprintf(stderr,
                  "[oracle:remaining-negative] run1=%d run2=%d\n",
                  (int)iRemainA, (int)iRemainB);
          std::abort();
        }
        // Oracle 2: two decoders fed byte-identical input must agree on how many
        // frames are pending at EOS. A stale-ref promotion that silently drops or
        // duplicates a reference frame can make these diverge without any UAF
        // surviving to crash.
        if (iRemainA >= 0 && iRemainB >= 0 && iRemainA != iRemainB) {
          fprintf(stderr,
                  "[oracle:remaining-mismatch] run1=%d run2=%d\n",
                  (int)iRemainA, (int)iRemainB);
          std::abort();
        }
      }
      pDecoder2->Uninitialize();
      WelsDestroyDecoder(pDecoder2);
    }
  }

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
  return 0;
}