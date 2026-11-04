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

// Sibling-route harness for the SetUnRef heap-use-after-free root cause.
//
// Root cause: during reference-picture marking (WelsMarkAsRef -> MMCO ->
// MMCOProcess -> WelsDelLongFromListSetUnref -> SetUnRef, and the EC path
// MarkECFrameAsRef -> WelsMarkAsRef), a picture is taken off a DPB list and
// SetUnRef'd while another list / pRefPic slot still references it, leading to
// use-after-free when the stale pointer is dereferenced.
//
// The accepted harnesses already drive DecodeFrameNoDelay / DecodeFrame2 /
// DecodeFrame / DecodeParser with ERROR_CON_SLICE_COPY. This harness opens a
// NEW route into the same region by:
//   * configuring a DIFFERENT error-concealment mode (ERROR_CON_FRAME_COPY)
//     which drives a different branch of ImplementErrorCon / MarkECFrameAsRef,
//   * querying decoder statistics / buffer state via GetOption with option IDs
//     the other harnesses do not use, and
//   * performing an explicit end-of-stream flush loop so the display-reorder /
//     DPB teardown paths (which also call SetUnRef via WelsResetRefPic) run on
//     the same fuzzed references.
// It also installs a lightweight oracle over the decoder statistics to catch a
// fix that merely hides the symptom while leaving the reference bookkeeping
// inconsistent.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 8)
    return 0;

  // Carve a 1-byte mode selector so the fuzzer can steer which EC path we use;
  // the remainder is the H.264 payload (kept compatible with the recorded PoC).
  uint8_t modeSel = data[0];
  const uint8_t *payload = data + 1;
  size_t payloadLen = size - 1;

  ISVCDecoder *pDecoder = NULL;
  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL)
    return 0;

  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));

  // Choose a DIFFERENT error-concealment idc than the accepted harnesses so a
  // different branch of ImplementErrorCon -> MarkECFrameAsRef -> WelsMarkAsRef
  // is exercised against the same marking/unref machinery.
  switch (modeSel & 0x03) {
    case 0: sDecParam.eEcActiveIdc = ERROR_CON_FRAME_COPY; break;
    case 1: sDecParam.eEcActiveIdc = ERROR_CON_FRAME_COPY_CROSS_IDR; break;
    case 2:
      sDecParam.eEcActiveIdc =
          ERROR_CON_SLICE_COPY_CROSS_IDR_FREEZE_RES_CHANGE;
      break;
    default:
      sDecParam.eEcActiveIdc = ERROR_CON_SLICE_MV_COPY_CROSS_IDR;
      break;
  }
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }

  int iLevelSetting = (int)WELS_LOG_QUIET;
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // Feed as a single AU. Append a trailing start code like the reference
  // harness so the last NAL is terminated.
  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[payloadLen + 4]);
  memcpy(pBuf.get(), payload, payloadLen);
  const uint8_t kStart[4] = {0, 0, 0, 1};
  memcpy(pBuf.get() + payloadLen, kStart, 4);

  uint8_t *pData[3] = {NULL, NULL, NULL};
  SBufferInfo sDstBufInfo;
  memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));

  // Drive the main decode path (WelsDecodeBs -> CheckAndFinishLastPic ->
  // MarkECFrameAsRef -> WelsMarkAsRef -> MMCO -> SetUnRef).
  pDecoder->DecodeFrame2(pBuf.get(), (int)(payloadLen + 4), pData, &sDstBufInfo);

  // Query decoder statistics / buffer state via option IDs the accepted
  // harnesses do not use. This routes through CWelsDecoder option handling and
  // gives us an oracle over the reference bookkeeping.
  SDecoderStatistics sStat0;
  memset(&sStat0, 0, sizeof(sStat0));
  pDecoder->GetOption(DECODER_OPTION_GET_STATISTICS, &sStat0);

  int iRemaining = -1;
  pDecoder->GetOption(DECODER_OPTION_NUM_OF_FRAMES_REMAINING_IN_BUFFER,
                      &iRemaining);

  int iEndOfStream = 1;
  pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, &iEndOfStream);

  // Flush loop: drain buffered frames. This runs the display-reorder and DPB
  // teardown (WelsResetRefPic -> SetUnRef) against the same reference state,
  // which is a distinct way to reach the unref machinery from the decode path.
  for (int i = 0; i < 4; ++i) {
    uint8_t *pFlush[3] = {NULL, NULL, NULL};
    SBufferInfo sFlushInfo;
    memset(&sFlushInfo, 0, sizeof(sFlushInfo));
    DECODING_STATE st =
        pDecoder->DecodeFrame2(NULL, 0, pFlush, &sFlushInfo);
    (void)st;
    if (sFlushInfo.iBufferStatus == 0)
      break;
  }

  SDecoderStatistics sStat1;
  memset(&sStat1, 0, sizeof(sStat1));
  pDecoder->GetOption(DECODER_OPTION_GET_STATISTICS, &sStat1);

  // Oracle: statistics are monotonic cumulative counters within one decoder
  // lifetime. The number of received and decoded frames must never decrease
  // across successive queries for any correct implementation. A fix that
  // silently drops / double-processes references to dodge the UAF can manifest
  // here as a non-monotonic counter.
  if (sStat1.uiDecodedFrameCount < sStat0.uiDecodedFrameCount ||
      sStat1.uiResolutionChangeTimes < sStat0.uiResolutionChangeTimes) {
    fprintf(stderr,
            "[oracle:stat-monotonic] decoded %u->%u resChg %u->%u\n",
            sStat0.uiDecodedFrameCount, sStat1.uiDecodedFrameCount,
            sStat0.uiResolutionChangeTimes, sStat1.uiResolutionChangeTimes);
    std::abort();
  }

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
  return 0;
}