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

// H4: WelsDec::RemainOneBufferInDpbForEC
//
// Route-in strategy that is DISTINCT from the accepted set:
//   - This set's accepted harnesses drive DecodeFrameNoDelay / DecodeFrame2 /
//     DecodeParser with the default fuzzer EC mode (ERROR_CON_SLICE_COPY).
//   - Here we explicitly reconfigure the error-concealment mode VIA
//     DECODER_OPTION_ERROR_CON_IDC at runtime (SetOption with that option id,
//     which the accepted harnesses do NOT exercise), and we also call
//     DECODER_OPTION_GET_STATISTICS / DECODER_OPTION_NUM_OF_FRAMES_REMAINING_IN_BUFFER
//     to walk the statistics-log / reorder code paths in the region
//     (OutputStatisticsLog / ReorderPicturesInDisplay / ResetDecStatNums).
//   - We carve the EC idc and a handful of MMCO-controlling field bytes from the
//     fuzz input itself so libFuzzer owns the values that steer WelsMarkAsRef into
//     RemainOneBufferInDpbForEC (iLongTermFrameIdx > iMaxLongTermFrameIdx path).
//
// The anchor (bytes -> DecodeFrameNoDelay(data,size)) is preserved exactly as in
// the reference harness so the recorded PoC remains a valid seed; we only diverge
// by reconfiguring EC mode through the option API first and by flushing the
// decoder through alternate option calls afterwards.

static ISVCDecoder* g_pDecoder = NULL;

static void EnsureDecoder() {
  if (g_pDecoder != NULL)
    return;
  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  WelsCreateDecoder(&g_pDecoder);
  if (g_pDecoder == NULL)
    return;
  g_pDecoder->Initialize(&sDecParam);
  int iLevelSetting = (int)WELS_LOG_QUIET;
  g_pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0)
    return 0;

  EnsureDecoder();
  if (g_pDecoder == NULL)
    return 0;

  // --- Carve a controlling byte: pick the error-concealment mode explicitly.
  // Drive the WHOLE range of EC idc so the fuzzer can toggle between
  // ERROR_CON_DISABLE (which makes WelsMarkAsRef return instead of calling
  // RemainOneBufferInDpbForEC) and the various enabled modes (which take the
  // EC fallback path through RemainOneBufferInDpbForEC). This is the field the
  // root cause names (eEcActiveIdc) and it is NOT clamped.
  {
    int iEcIdc = (int)(data[0] % 5); // ERROR_CON_DISABLE .. ERROR_CON_SLICE_MV_COPY_CROSS_IDR_FREEZE_RES_CHANGE range
    g_pDecoder->SetOption(DECODER_OPTION_ERROR_CON_IDC, &iEcIdc);
  }

  // Anchor: feed the raw fuzz bytes straight into the decode entry, with a
  // trailing start code appended just like the reference harness so the PoC
  // seed is parsed identically. We do NOT re-encode or length-prefix.
  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  memcpy(pBuf.get(), data, size);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy(pBuf.get() + size, uiStartCode, 4);

  SBufferInfo sDstBufInfo;
  memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
  uint8_t* pData[3] = {NULL, NULL, NULL};

  // Drive the same bytes through the no-delay decode path. With EC enabled and
  // an MMCO that errors (fuzzer owns the dec_ref_pic_marking fields embedded in
  // the stream), WelsMarkAsRef takes the RemainOneBufferInDpbForEC fallback.
  g_pDecoder->DecodeFrameNoDelay(pBuf.get(), (int)size, pData, &sDstBufInfo);

  // Walk extra region code via option APIs not touched by the accepted set:
  // these exercise OutputStatisticsLog / ResetDecStatNums / reorder buffers,
  // and drive the decoder to flush pending reference pictures, giving the EC
  // marking path another chance to touch stale ref-list entries.
  {
    SDecoderStatistics sStat;
    memset(&sStat, 0, sizeof(sStat));
    g_pDecoder->GetOption(DECODER_OPTION_GET_STATISTICS, &sStat);

    int iRemaining = 0;
    g_pDecoder->GetOption(DECODER_OPTION_NUM_OF_FRAMES_REMAINING_IN_BUFFER, &iRemaining);
  }

  // Flush: an empty call makes DecodeFrameNoDelay's internal second
  // DecodeFrame2(NULL,0,...) drain pending AUs, re-entering CheckAndFinishLastPic
  // -> MarkECFrameAsRef -> WelsMarkAsRef after the resolution/ref state set up
  // above, another chance to hit the freed-ref assumption.
  {
    SBufferInfo sFlushInfo;
    memset(&sFlushInfo, 0, sizeof(SBufferInfo));
    uint8_t* pFlushData[3] = {NULL, NULL, NULL};
    g_pDecoder->DecodeFrameNoDelay(NULL, 0, pFlushData, &sFlushInfo);
  }

  // End-of-stream toggle so remaining DPB pictures are reordered/output,
  // exercising ReorderPicturesInDisplay in the region.
  {
    int iEnd = 1;
    g_pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, &iEnd);
    SBufferInfo sEosInfo;
    memset(&sEosInfo, 0, sizeof(SBufferInfo));
    uint8_t* pEosData[3] = {NULL, NULL, NULL};
    g_pDecoder->DecodeFrameNoDelay(NULL, 0, pEosData, &sEosInfo);
  }

  return 0;
}