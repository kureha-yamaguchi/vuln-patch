// TODO: This should be moved to the openh264 repo.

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

// Explore the EC region through a DIFFERENT error-concealment mode set at
// runtime via DECODER_OPTION_ERROR_CON_IDC (a route no accepted harness takes),
// while keeping the reference harness's exact byte-to-API mapping so the
// recorded PoC still drives MarkECFrameAsRef -> WelsMarkAsRef -> MMCO ->
// WelsDelLongFromListSetUnref -> SetUnRef.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  int32_t i;
  int32_t iBufPos = 0;
  int32_t iEndOfStreamFlag;
  int iLevelSetting = (int) WELS_LOG_QUIET; // disable logging while fuzzing
  int32_t iSliceSize;
  ISVCDecoder *pDecoder = NULL;
  SDecodingParam sDecParam = {0};
  SBufferInfo sDstBufInfo;
  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  uint8_t* pData[3] = {NULL};
  uint8_t uiStartCode[4] = {0, 0, 0, 1};

  memcpy(pBuf.get(), data, size);
  memcpy(pBuf.get() + size, &uiStartCode[0], 4);
  memset(&sDstBufInfo, 0, sizeof(SBufferInfo));

  // Initialize with a *different* error-concealment idc than the reference
  // harness (which uses ERROR_CON_SLICE_COPY). Choosing frame-copy drives
  // MarkECFrameAsRef via a distinct NeedErrorCon/ImplementErrorCon branch.
  sDecParam.eEcActiveIdc = ERROR_CON_FRAME_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL)
    return 0;

  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }

  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // NEW ROUTE: drive the error-concealment mode through the runtime option
  // path (DECODER_OPTION_ERROR_CON_IDC) rather than fixing it only at
  // Initialize time. Use a byte from the fuzz input to vary which EC mode is
  // active, so mutations explore multiple EC branches into the touched region
  // while the unmutated PoC keeps a valid EC path.
  {
    int32_t iEcIdc = ERROR_CON_FRAME_COPY;
    if (size > 0) {
      switch (data[0] & 0x03) {
        case 0: iEcIdc = ERROR_CON_FRAME_COPY; break;
        case 1: iEcIdc = ERROR_CON_SLICE_COPY; break;
        case 2: iEcIdc = ERROR_CON_FRAME_COPY_CROSS_IDR; break;
        case 3: iEcIdc = ERROR_CON_SLICE_COPY_CROSS_IDR; break;
      }
    }
    pDecoder->SetOption(DECODER_OPTION_ERROR_CON_IDC, &iEcIdc);
  }

  // Query a couple of options first; this walks GetOption state-setup paths
  // before we feed the stream, keeping the context fully established.
  {
    int32_t iTmp = 0;
    pDecoder->GetOption(DECODER_OPTION_ERROR_CON_IDC, &iTmp);
  }

  // --- Identical NAL-splitting loop and DecodeFrameNoDelay call as the
  //     reference harness: this preserves the exact byte-to-API mapping so the
  //     recorded PoC triggers the known region. ---
  while (1) {
    if (iBufPos >= (int32_t)size) {
      iEndOfStreamFlag = 1;
      if (iEndOfStreamFlag)
        pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
      break;
    }

    for (i = 0; i < (int32_t)size; i++) {
      if ((pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 && pBuf[iBufPos + i + 2] == 0 && pBuf[iBufPos + i + 3] == 1
          && i > 0) || (pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 && pBuf[iBufPos + i + 2] == 1 && i > 0)) {
        break;
      }
    }
    iSliceSize = i;
    if (iSliceSize < 4) {
      if (iSliceSize == 0) {
        goto label_cleanup;
      }
      iBufPos += iSliceSize;
      continue;
    }

    pDecoder->DecodeFrameNoDelay(pBuf.get() + iBufPos, iSliceSize, pData, &sDstBufInfo);
    iBufPos += iSliceSize;
  }

  // After the stream has been consumed, flush with a final delayed-output call
  // (NULL/0 — the console/no-delay drain path). On a correctly-fixed build
  // this runs to completion; on the vulnerable build the EC-driven free has
  // already occurred during the loop above.
  {
    uint8_t* pFlush[3] = {NULL};
    SBufferInfo sFlushInfo;
    memset(&sFlushInfo, 0, sizeof(SBufferInfo));
    pDecoder->DecodeFrameNoDelay(NULL, 0, pFlush, &sFlushInfo);
  }

label_cleanup:
  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);

  return 0;
}