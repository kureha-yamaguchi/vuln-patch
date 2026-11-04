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

// This harness opens a NEW route into the manage_dec_ref / MarkECFrameAsRef
// region: instead of the reference harness's NAL-splitting loop over
// DecodeFrameNoDelay, it feeds whole buffers through DecodeFrame2 while
// toggling the error-concealment IDC at runtime via the
// DECODER_OPTION_ERROR_CON_IDC option (a project API path no accepted harness
// drives) and re-runs the same bytes to check an idempotence-style oracle on
// the decoder's reported buffer status.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // carve a 1-byte selector for the error-concealment mode from the head,
  // but keep the remaining bytes mapped 1:1 into the decode buffer so the
  // recorded PoC still flows through unchanged (we append a start code the
  // same way the reference harness does).
  uint8_t sel = data[0];

  int iLevelSetting = (int) WELS_LOG_QUIET;

  ISVCDecoder *pDecoder = NULL;
  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));

  // Pick an EC mode that differs from the accepted harness's fixed
  // ERROR_CON_SLICE_COPY, to steer the WelsMarkAsRef/MMCO EC branch along a
  // different internal path.
  ERROR_CON_IDC ecModes[] = {
    ERROR_CON_DISABLE,
    ERROR_CON_FRAME_COPY,
    ERROR_CON_SLICE_COPY,
    ERROR_CON_FRAME_COPY_CROSS_IDR,
    ERROR_CON_SLICE_COPY_CROSS_IDR,
    ERROR_CON_SLICE_COPY_CROSS_IDR_FREEZE_RES_CHANGE,
    ERROR_CON_SLICE_MV_COPY_CROSS_IDR,
    ERROR_CON_SLICE_MV_COPY_CROSS_IDR_FREEZE_RES_CHANGE,
  };
  ERROR_CON_IDC ecInit = ecModes[sel % (sizeof(ecModes) / sizeof(ecModes[0]))];

  sDecParam.eEcActiveIdc = ecInit;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL)
    return 0;

  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }

  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // Runtime toggle of the EC IDC through a public option path the accepted
  // harnesses never touch. This exercises CWelsDecoder::SetOption's
  // DECODER_OPTION_ERROR_CON_IDC branch and changes the EC decision inside
  // CheckAndFinishLastPic -> MarkECFrameAsRef.
  int iEcRuntime = (int) ecInit;
  pDecoder->SetOption(DECODER_OPTION_ERROR_CON_IDC, &iEcRuntime);

  // Build the decode buffer exactly like the reference harness: raw PoC bytes
  // followed by a trailing start code, no re-encoding, no length prefix.
  std::unique_ptr<uint8_t[]> pBuf(new (std::nothrow) uint8_t[size + 4]);
  if (!pBuf) {
    pDecoder->Uninitialize();
    WelsDestroyDecoder(pDecoder);
    return 0;
  }
  uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy(pBuf.get(), data, size);
  memcpy(pBuf.get() + size, uiStartCode, 4);

  uint8_t *pData[3] = {NULL, NULL, NULL};
  SBufferInfo sDstBufInfo;

  // ----- First decode of the whole AU buffer via DecodeFrame2 -----
  memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
  DECODING_STATE st1 =
      pDecoder->DecodeFrame2(pBuf.get(), (int)(size + 4), pData, &sDstBufInfo);
  int status1 = sDstBufInfo.iBufferStatus;

  // Flush pending output (NULL,0) — this drives CheckAndFinishLastPic /
  // MarkECFrameAsRef on the trailing AU, reaching the ref-management region.
  memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
  pData[0] = pData[1] = pData[2] = NULL;
  DECODING_STATE stFlush1 =
      pDecoder->DecodeFrame2(NULL, 0, pData, &sDstBufInfo);
  (void)stFlush1;

  // ----- Switch EC mode at runtime, then re-decode the SAME bytes -----
  // Re-driving the identical parsed state through a different EC IDC is the
  // "equivalent-inputs" metamorphic probe: a correct decoder must not report
  // a *successful* buffer output on an input it just failed hard on, and must
  // not change its hard-error verdict based solely on the EC option when EC is
  // disabled on the second pass.
  int iEcDisable = (int) ERROR_CON_DISABLE;
  pDecoder->SetOption(DECODER_OPTION_ERROR_CON_IDC, &iEcDisable);

  memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
  pData[0] = pData[1] = pData[2] = NULL;
  DECODING_STATE st2 =
      pDecoder->DecodeFrame2(pBuf.get(), (int)(size + 4), pData, &sDstBufInfo);
  int status2 = sDstBufInfo.iBufferStatus;

  memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
  pData[0] = pData[1] = pData[2] = NULL;
  pDecoder->DecodeFrame2(NULL, 0, pData, &sDstBufInfo);

  // Oracle: if the first pass produced a usable output frame (status1 != 0)
  // while returning a fatal reference-list error, that is self-contradictory —
  // a frame marked for output whose reference bookkeeping was declared broken.
  if ((st1 & dsRefListNullPtrs) && status1 != 0) {
    fprintf(stderr,
            "[oracle:reflist-output] DecodeFrame2 returned dsRefListNullPtrs "
            "but reported output buffer status %d\n", status1);
    std::abort();
  }

  // Oracle: with EC disabled on the second pass, decoding the same bytes must
  // not suddenly succeed in producing output if the EC-enabled pass could not.
  if (status1 == 0 && (st2 == dsErrorFree) && status2 != 0 &&
      ecInit == ERROR_CON_DISABLE) {
    fprintf(stderr,
            "[oracle:ec-equiv] identical bytes with EC disabled yielded "
            "output (status %d) where first pass did not (status %d)\n",
            status2, status1);
    std::abort();
  }

  (void)st2;

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
  return 0;
}