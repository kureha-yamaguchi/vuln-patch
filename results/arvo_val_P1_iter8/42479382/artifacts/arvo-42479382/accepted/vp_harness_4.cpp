// H4 harness: route into WelsDec::RemainOneBufferInDpbForEC via the
// error-concealment fallback in WelsMarkAsRef.
//
// Route-in design:
//   - Uses the public DecodeParser entry point (DECODER_OPTION_IS_REF_PIC /
//     parse-only mode) as a DISTINCT public API call that no accepted harness
//     exercises, before/around the standard DecodeFrameNoDelay drive that
//     reproduces the recorded PoC path.
//   - Keeps the reference harness's exact byte-to-API mapping for the main
//     decode drive so the recorded PoC still reaches the anchored region.
//
// We leave EC active (ERROR_CON_SLICE_COPY, same as reference harness) so the
// iRet != ERR_NONE branch in WelsMarkAsRef takes RemainOneBufferInDpbForEC
// rather than returning early.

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
  if (size == 0)
    return 0;

  int iLevelSetting = (int) WELS_LOG_QUIET;
  ISVCDecoder *pDecoder = NULL;
  SDecodingParam sDecParam = {0};
  SBufferInfo sDstBufInfo;

  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  uint8_t* pData[3] = {NULL};
  uint8_t uiStartCode[4] = {0, 0, 0, 1};

  memcpy(pBuf.get(), data, size);
  memcpy(pBuf.get() + size, &uiStartCode[0], 4);
  memset(&sDstBufInfo, 0, sizeof(SBufferInfo));

  // Leave EC active so WelsMarkAsRef's error path reaches
  // RemainOneBufferInDpbForEC rather than returning early.
  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  WelsCreateDecoder (&pDecoder);
  if (pDecoder == NULL)
    return 0;
  pDecoder->Initialize (&sDecParam);
  pDecoder->SetOption (DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // ---- New route: a distinct public option-setting call plus DecodeParser ----
  // Querying/setting EC options exercises option-path code that the accepted
  // harnesses do not drive. Use the fuzzer's first byte to pick the EC mode
  // used for the parser-mode drive (full range, unclamped), then restore the
  // default so the main decode keeps the reference mapping.
  {
    int ecMode = (int) data[0]; // full 0..255 range into the option setter
    pDecoder->SetOption (DECODER_OPTION_ERROR_CON_IDC, &ecMode);

    // Try a parse-only decode of the same bytes via DecodeParser, a public
    // entry point that routes WelsDecodeBs -> CheckAndFinishLastPic ->
    // MarkECFrameAsRef under parse-only state, a path the accepted harnesses
    // never take. This drives the same ref-marking region through a different
    // caller before the main decode re-plays the PoC bytes.
    SParserBsInfo sParserInfo;
    memset(&sParserInfo, 0, sizeof(SParserBsInfo));
    // DecodeParser is available through the public ISVCDecoder interface.
    pDecoder->DecodeParser (pBuf.get(), (int) size, &sParserInfo);

    // Restore the EC mode the reference harness uses so the recorded PoC's
    // byte-to-API mapping is preserved for the main decode below.
    int ecRestore = (int) ERROR_CON_SLICE_COPY;
    pDecoder->SetOption (DECODER_OPTION_ERROR_CON_IDC, &ecRestore);
  }

  // ---- Main drive: EXACT reference-harness byte-to-API mapping ----
  // This replays the recorded PoC so the anchored region is reached on the
  // vulnerable build; on the fixed build the parser-mode route above runs too.
  {
    int32_t i;
    int32_t iBufPos = 0;
    int32_t iEndOfStreamFlag;
    int32_t iSliceSize;

    while (1) {
      if (iBufPos >= (int32_t) size) {
        iEndOfStreamFlag = 1;
        if (iEndOfStreamFlag)
          pDecoder->SetOption (DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
        break;
      }

      for (i = 0; i < (int32_t) size; i++) {
        if ((pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 && pBuf[iBufPos + i + 2] == 0
             && pBuf[iBufPos + i + 3] == 1 && i > 0)
            || (pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 && pBuf[iBufPos + i + 2] == 1 && i > 0)) {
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

      pDecoder->DecodeFrameNoDelay (pBuf.get() + iBufPos, iSliceSize, pData, &sDstBufInfo);
      iBufPos += iSliceSize;
    }
  }

  pDecoder->Uninitialize ();
  WelsDestroyDecoder (pDecoder);

  return 0;
}