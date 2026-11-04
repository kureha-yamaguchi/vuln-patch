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

// H4: Drive into WelsDec::RemainOneBufferInDpbForEC via the EC fallback inside
// WelsMarkAsRef. Route: DecodeFrameNoDelay with error-concealment active; craft
// MMCO opcodes whose iLongTermFrameIdx exceeds iMaxLongTermFrameIdx so that MMCO
// returns an error and (because eEcActiveIdc != ERROR_CON_DISABLE) WelsMarkAsRef
// calls RemainOneBufferInDpbForEC, which hands a possibly-freed long-ref to
// SetUnRef after a resolution change reallocated the pic buffer.
//
// New route vs. the accepted set: we re-apply the EC mode through SetOption
// (DECODER_OPTION_ERROR_CON_IDC) AFTER Initialize, and we also drive the EC
// mode selection from the fuzz bytes so the fuzzer can toggle between the EC
// modes (distinct from the reference harness, which hardwires ERROR_CON_SLICE_COPY
// at init time only). The fuzzer owns the MMCO idx values spliced into the stream.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 2) return 0;

  // Carve a control byte for the EC mode selection; the rest is the H.264 payload.
  uint8_t ctrl = data[0];
  const uint8_t *payload = data + 1;
  size_t payloadSize = size - 1;

  // Map the control byte to an EC mode. Give the fuzzer the whole set of enabled
  // EC modes (never DISABLE here: this harness is specifically about the EC path).
  int32_t ecMode;
  switch (ctrl & 0x3) {
    case 0:  ecMode = (int32_t)ERROR_CON_SLICE_COPY; break;
    case 1:  ecMode = (int32_t)ERROR_CON_FRAME_COPY; break;
    case 2:  ecMode = (int32_t)ERROR_CON_SLICE_MV_COPY_CROSS_IDR; break;
    default: ecMode = (int32_t)ERROR_CON_SLICE_COPY_CROSS_IDR_FREEZE_RES_CHANGE; break;
  }

  int iLevelSetting = (int)WELS_LOG_QUIET;

  ISVCDecoder *pDecoder = NULL;
  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  sDecParam.eEcActiveIdc = (ERROR_CON_IDC)ecMode;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL) {
    return 0;
  }

  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }

  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // NEW ROUTE: re-apply the EC mode through SetOption after Initialize. This
  // exercises the DECODER_OPTION_ERROR_CON_IDC setter path that no accepted
  // harness drives, and guarantees eEcActiveIdc != ERROR_CON_DISABLE so the
  // RemainOneBufferInDpbForEC fallback in WelsMarkAsRef is reachable.
  {
    int32_t ecOpt = ecMode;
    pDecoder->SetOption(DECODER_OPTION_ERROR_CON_IDC, &ecOpt);
  }

  // Prepare a working buffer the same way the reference harness does: copy the
  // payload bytes verbatim (no re-encoding, so the recorded PoC stays valid when
  // fed as the seed to the first input) and append a trailing start code so the
  // final NAL is terminated.
  std::unique_ptr<uint8_t[]> pBuf(new (std::nothrow) uint8_t[payloadSize + 4]);
  if (!pBuf) {
    pDecoder->Uninitialize();
    WelsDestroyDecoder(pDecoder);
    return 0;
  }
  memcpy(pBuf.get(), payload, payloadSize);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy(pBuf.get() + payloadSize, &uiStartCode[0], 4);

  SBufferInfo sDstBufInfo;
  memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
  uint8_t *pData[3] = {NULL, NULL, NULL};

  // Walk the payload NAL-by-NAL (start-code split) exactly like the reference
  // harness, but feed each slice through DecodeFrameNoDelay so the EC path in
  // CheckAndFinishLastPic -> MarkECFrameAsRef -> WelsMarkAsRef is driven at AU
  // boundaries. The fuzzer's mutations of the MMCO fields in the P-slices drive
  // the iLongTermFrameIdx > iMaxLongTermFrameIdx condition that triggers the
  // EC fallback into RemainOneBufferInDpbForEC.
  int32_t iBufPos = 0;
  const int32_t total = (int32_t)payloadSize;

  while (iBufPos < total) {
    int32_t i;
    int32_t limit = total - iBufPos;
    for (i = 0; i < limit; i++) {
      if ((pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
           pBuf[iBufPos + i + 2] == 0 && pBuf[iBufPos + i + 3] == 1 && i > 0) ||
          (pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
           pBuf[iBufPos + i + 2] == 1 && i > 0)) {
        break;
      }
    }
    int32_t iSliceSize = i;
    if (iSliceSize < 4) {
      if (iSliceSize == 0) {
        break;
      }
      iBufPos += iSliceSize;
      continue;
    }

    pDecoder->DecodeFrameNoDelay(pBuf.get() + iBufPos, iSliceSize, pData, &sDstBufInfo);
    iBufPos += iSliceSize;
  }

  // Signal end-of-stream so any pending AU is flushed through the EC path,
  // giving a last chance to drive WelsMarkAsRef / RemainOneBufferInDpbForEC
  // on the final (possibly resolution-changed) frame.
  int32_t iEndOfStreamFlag = 1;
  pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void *)&iEndOfStreamFlag);

  // Final no-delay drain call (NULL/0) mirrors DecodeFrameNoDelay's internal
  // second DecodeFrame2(NULL,0,...) semantics at stream end.
  memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
  pDecoder->DecodeFrameNoDelay(NULL, 0, pData, &sDstBufInfo);

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);

  return 0;
}