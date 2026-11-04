// Variant-analysis harness for H2: WelsDec::RemainOneBufferInDpbForEC
// Anchor: reference harness byte-to-API mapping (NAL split + DecodeFrameNoDelay).
// Explore: drive same bytes through DecodeFrame2 directly with EC active so that
// MMCO returning an error forces RemainOneBufferInDpbForEC -> WelsDelLongFromListSetUnref
// -> SetUnRef over stale DPB list entries after a resolution change.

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

// Run the reference harness's exact NAL-splitting drive, but allow choosing the
// public entry point so we can reach the same region through a route the
// accepted harnesses do not take (direct DecodeFrame2), with EC mode fuzzed.
static void DriveStream(ISVCDecoder* pDecoder, const uint8_t* data, int32_t size,
                        bool bUseDecodeFrame2) {
  int32_t i;
  int32_t iBufPos = 0;
  int32_t iEndOfStreamFlag;
  int32_t iSliceSize;
  SBufferInfo sDstBufInfo;
  uint8_t* pData[3] = {NULL, NULL, NULL};
  uint8_t uiStartCode[4] = {0, 0, 0, 1};

  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  memcpy(pBuf.get(), data, size);
  memcpy(pBuf.get() + size, &uiStartCode[0], 4);
  memset(&sDstBufInfo, 0, sizeof(SBufferInfo));

  while (1) {
    if (iBufPos >= size) {
      iEndOfStreamFlag = 1;
      if (iEndOfStreamFlag)
        pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
      break;
    }

    for (i = 0; i < size; i++) {
      if ((pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 && pBuf[iBufPos + i + 2] == 0 &&
           pBuf[iBufPos + i + 3] == 1 && i > 0) ||
          (pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 && pBuf[iBufPos + i + 2] == 1 && i > 0)) {
        break;
      }
    }
    iSliceSize = i;
    if (iSliceSize < 4) {
      if (iSliceSize == 0) {
        break;
      }
      iBufPos += iSliceSize;
      continue;
    }

    if (bUseDecodeFrame2) {
      // Distinct public entry point (not DecodeFrameNoDelay). Reaches the same
      // WelsDecodeBs -> CheckAndFinishLastPic -> WelsMarkAsRef region.
      pDecoder->DecodeFrame2(pBuf.get() + iBufPos, iSliceSize, pData, &sDstBufInfo);
    } else {
      pDecoder->DecodeFrameNoDelay(pBuf.get() + iBufPos, iSliceSize, pData, &sDstBufInfo);
    }
    iBufPos += iSliceSize;
  }

  // Flush a trailing empty AU through DecodeFrame2 (the console-mode EOS path)
  // to exercise CheckAndFinishLastPic once more with EC state resolved.
  if (bUseDecodeFrame2) {
    memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
    pDecoder->DecodeFrame2(NULL, 0, pData, &sDstBufInfo);
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0) return 0;
  if (size > (1 << 20)) return 0;  // keep per-input work bounded

  int iLevelSetting = (int)WELS_LOG_QUIET;

  // Carve one control byte from the tail WITHOUT disturbing the PoC's byte split:
  // the NAL scan only cares about start-code positions, and the trailing byte we
  // read is also the one consumed as EC-mode selector. We DO NOT clamp it to a
  // "safe" value -- the fuzzer owns the full range of EC idc values.
  uint8_t ctrl = data[size - 1];

  // Map control byte onto the full error-concealment enum range so the fuzzer can
  // drive EC active / disabled and reach (or miss) RemainOneBufferInDpbForEC.
  ERROR_CON_IDC eEc;
  switch (ctrl & 0x07) {
    case 0: eEc = ERROR_CON_DISABLE; break;
    case 1: eEc = ERROR_CON_FRAME_COPY; break;
    case 2: eEc = ERROR_CON_SLICE_COPY; break;
    case 3: eEc = ERROR_CON_FRAME_COPY_CROSS_IDR; break;
    case 4: eEc = ERROR_CON_SLICE_COPY_CROSS_IDR; break;
    case 5: eEc = ERROR_CON_SLICE_COPY_CROSS_IDR_FREEZE_RES_CHANGE; break;
    case 6: eEc = ERROR_CON_SLICE_MV_COPY_CROSS_IDR; break;
    default: eEc = ERROR_CON_SLICE_MV_COPY_CROSS_IDR_FREEZE_RES_CHANGE; break;
  }

  // ---- Route A (anchor): reference mapping, DecodeFrameNoDelay, EC default ----
  {
    ISVCDecoder* pDecoder = NULL;
    SDecodingParam sDecParam;
    memset(&sDecParam, 0, sizeof(sDecParam));
    sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;  // same as reference harness
    sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

    WelsCreateDecoder(&pDecoder);
    if (pDecoder) {
      pDecoder->Initialize(&sDecParam);
      pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);
      DriveStream(pDecoder, data, (int32_t)size, /*bUseDecodeFrame2=*/false);
      pDecoder->Uninitialize();
      WelsDestroyDecoder(pDecoder);
    }
  }

  // ---- Route B (new): DecodeFrame2 direct entry + fuzzed EC idc via SetOption ----
  // This takes a different public call path into WelsDecodeBs and lets the fuzzer
  // choose the EC mode at runtime (DECODER_OPTION_ERROR_CON_IDC), which decides
  // whether an MMCO error funnels into RemainOneBufferInDpbForEC (H2) vs. a plain
  // return. Driving the same bytes here first means that on a FIXED build the whole
  // harness runs and the fuzzer explores this route.
  {
    ISVCDecoder* pDecoder = NULL;
    SDecodingParam sDecParam;
    memset(&sDecParam, 0, sizeof(sDecParam));
    sDecParam.eEcActiveIdc = eEc;
    sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

    WelsCreateDecoder(&pDecoder);
    if (pDecoder) {
      pDecoder->Initialize(&sDecParam);
      pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

      // Explicitly set the EC mode at runtime as well (distinct option path).
      int32_t iEcIdc = (int32_t)eEc;
      pDecoder->SetOption(DECODER_OPTION_ERROR_CON_IDC, &iEcIdc);

      DriveStream(pDecoder, data, (int32_t)size, /*bUseDecodeFrame2=*/true);

      pDecoder->Uninitialize();
      WelsDestroyDecoder(pDecoder);
    }
  }

  return 0;
}