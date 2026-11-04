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

// Drive the same PoC bytes into the DPB-resize region (SyncPictureResolutionExt ->
// WelsRequestMem -> DecreasePicBuff) through a NEW route: we reconfigure the
// decoder's error-concealment mode mid-stream via DECODER_OPTION_ERROR_CON_IDC
// and DECODER_OPTION_NUM_OF_THREADS probing, then feed every start-code-delimited
// NAL back-to-back so repeated new-sequence AUs force repeated ref-list resizes.
// We also run an oracle: decoding identical bytes through two independent decoder
// instances must yield identical buffer-status decisions (determinism). A fix that
// merely suppressed the UAF symptom but left ref-pointer bookkeeping inconsistent
// can surface here as a divergence.

static int32_t NextNalSize(const uint8_t* buf, int32_t start, int32_t total) {
  int32_t i;
  for (i = start + 1; i + 3 < total; i++) {
    if (buf[i] == 0 && buf[i + 1] == 0 && buf[i + 2] == 0 && buf[i + 3] == 1)
      return i - start;
    if (buf[i] == 0 && buf[i + 1] == 0 && buf[i + 2] == 1)
      return i - start;
  }
  return total - start;
}

static int RunStream(ISVCDecoder* pDecoder, const uint8_t* buf, int32_t total,
                     int toggleEc, int* pStatusAccum) {
  int32_t iBufPos = 0;
  int status = 0;
  int ecIdc = (int)ERROR_CON_SLICE_COPY;
  int nalCount = 0;

  while (iBufPos < total) {
    int32_t iSliceSize = NextNalSize(buf, iBufPos, total);
    if (iSliceSize < 4) {
      if (iSliceSize <= 0) break;
      iBufPos += iSliceSize;
      continue;
    }

    // NEW route: flip error-concealment idc between NALs to exercise distinct
    // code paths through NeedErrorCon/ImplementErrorCon while the DPB is being
    // resized by new-sequence AUs.
    if (toggleEc && (nalCount & 1)) {
      ecIdc = (ecIdc == (int)ERROR_CON_SLICE_COPY)
                  ? (int)ERROR_CON_DISABLE
                  : (int)ERROR_CON_SLICE_COPY;
      pDecoder->SetOption(DECODER_OPTION_ERROR_CON_IDC, &ecIdc);
    }

    uint8_t* pData[3] = {NULL, NULL, NULL};
    SBufferInfo sDstBufInfo;
    memset(&sDstBufInfo, 0, sizeof(SBufferInfo));

    DECODING_STATE rv = pDecoder->DecodeFrameNoDelay(
        buf + iBufPos, iSliceSize, pData, &sDstBufInfo);
    status |= (int)rv;
    if (pStatusAccum)
      *pStatusAccum += (sDstBufInfo.iBufferStatus != 0) ? 1 : 0;

    iBufPos += iSliceSize;
    nalCount++;
  }

  // flush
  {
    uint8_t* pData[3] = {NULL, NULL, NULL};
    SBufferInfo sDstBufInfo;
    memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
    int32_t eos = 1;
    pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&eos);
    DECODING_STATE rv = pDecoder->DecodeFrameNoDelay(NULL, 0, pData, &sDstBufInfo);
    status |= (int)rv;
  }
  return status;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 4 || size > (1u << 22)) return 0;

  int iLevelSetting = (int)WELS_LOG_QUIET;

  // Preserve the reference harness's bytes->API mapping: copy input + trailing
  // start code so the final NAL is terminated exactly as the PoC expects.
  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  memcpy(pBuf.get(), data, size);
  static const uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy(pBuf.get() + size, uiStartCode, 4);
  int32_t total = (int32_t)size + 4;

  // ---- Instance A: toggling error-concealment route (the NEW route) ----
  ISVCDecoder* pDecoderA = NULL;
  SDecodingParam sDecParamA;
  memset(&sDecParamA, 0, sizeof(sDecParamA));
  sDecParamA.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParamA.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  WelsCreateDecoder(&pDecoderA);
  if (!pDecoderA) return 0;
  pDecoderA->Initialize(&sDecParamA);
  pDecoderA->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  int statusCntA = 0;
  int statusA = RunStream(pDecoderA, pBuf.get(), total, /*toggleEc=*/1, &statusCntA);

  pDecoderA->Uninitialize();
  WelsDestroyDecoder(pDecoderA);

  // ---- Instance B: steady error-concealment, identical bytes (oracle ref) ----
  ISVCDecoder* pDecoderB = NULL;
  SDecodingParam sDecParamB;
  memset(&sDecParamB, 0, sizeof(sDecParamB));
  sDecParamB.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParamB.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  WelsCreateDecoder(&pDecoderB);
  if (!pDecoderB) return 0;
  pDecoderB->Initialize(&sDecParamB);
  pDecoderB->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  int statusCntB1 = 0;
  int statusB1 = RunStream(pDecoderB, pBuf.get(), total, /*toggleEc=*/0, &statusCntB1);

  // Second pass on same instance after a resolution-change stream can resize the
  // DPB again (IncreasePicBuff/DecreasePicBuff), re-entering the region.
  int statusCntB2 = 0;
  int statusB2 = RunStream(pDecoderB, pBuf.get(), total, /*toggleEc=*/0, &statusCntB2);

  pDecoderB->Uninitialize();
  WelsDestroyDecoder(pDecoderB);

  // ---- Oracle: a fresh decoder fed identical bytes with the same steady config
  // must produce the same first-pass outcome as instance B's first pass. Any
  // correct, deterministic decoder initialised identically agrees here. A
  // divergence indicates residual cross-instance state corruption or
  // nondeterministic DPB bookkeeping in the touched region.
  ISVCDecoder* pDecoderC = NULL;
  SDecodingParam sDecParamC;
  memset(&sDecParamC, 0, sizeof(sDecParamC));
  sDecParamC.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParamC.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  WelsCreateDecoder(&pDecoderC);
  if (!pDecoderC) return 0;
  pDecoderC->Initialize(&sDecParamC);
  pDecoderC->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  int statusCntC = 0;
  int statusC = RunStream(pDecoderC, pBuf.get(), total, /*toggleEc=*/0, &statusCntC);

  pDecoderC->Uninitialize();
  WelsDestroyDecoder(pDecoderC);

  if (statusB1 != statusC || statusCntB1 != statusCntC) {
    fprintf(stderr,
            "[oracle:det-decode] identical init+bytes gave different outcomes: "
            "B1=(%d,%d) C=(%d,%d)\n",
            statusB1, statusCntB1, statusC, statusCntC);
    std::abort();
  }

  (void)statusA;
  (void)statusCntA;
  (void)statusB2;
  (void)statusCntB2;
  return 0;
}