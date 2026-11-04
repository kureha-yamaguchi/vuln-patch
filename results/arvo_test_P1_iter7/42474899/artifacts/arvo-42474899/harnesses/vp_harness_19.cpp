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

// H1: reach WelsDec::DecreasePicBuff through the public decoder API, but open a
// NEW ROUTE by driving the same parsed state through DECODER_OPTION query calls
// (GetOption on DECODER_OPTION_NUM_OF_FRAMES_REMAINING_IN_BUFFER and the size
// options) that the accepted harnesses do not use, and by adding an oracle that
// cross-checks the decoder-reported picture dimensions against the dimensions it
// claims to have allocated. A DecreasePicBuff shrink that carries a stale /
// freed SPicture into the smaller pic buffer leaves the reported resolution and
// the surviving-slot state inconsistent; the oracle catches that even when ASAN
// does not fire on the fixed build.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need enough bytes to form at least a couple of NAL units with start codes.
  if (size < 8 || size > (1u << 20)) return 0;

  int iLevelSetting = (int) WELS_LOG_QUIET;

  // Build an annexB buffer: feed the fuzz bytes verbatim (same mapping as the
  // reference harness), appending a trailing start code so the last NAL closes.
  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy(pBuf.get(), data, size);
  memcpy(pBuf.get() + size, &uiStartCode[0], 4);

  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  ISVCDecoder *pDecoder = NULL;
  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL) return 0;
  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  SBufferInfo sDstBufInfo;
  uint8_t* pData[3] = {NULL, NULL, NULL};

  // Walk the annexB stream NAL by NAL exactly like the reference harness, so the
  // recorded PoC's first SPS+IDR establishes a pic buffer and a later SPS with a
  // different num_ref_frames / mb width/height drives the Increase/Decrease path
  // inside WelsRequestMem -> DecreasePicBuff.
  int32_t iTotal = (int32_t) size;
  int32_t iBufPos = 0;

  while (iBufPos < iTotal) {
    int32_t i;
    // find next start code boundary (search within the total original range)
    for (i = 0; iBufPos + i + 3 < iTotal + 4; i++) {
      if (iBufPos + i + 3 >= iTotal + 4) break;
      if (((pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
            pBuf[iBufPos + i + 2] == 0 && pBuf[iBufPos + i + 3] == 1) ||
           (pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
            pBuf[iBufPos + i + 2] == 1)) && i > 0) {
        break;
      }
    }
    int32_t iSliceSize = i;
    if (iSliceSize < 4) {
      if (iSliceSize == 0) break;
      iBufPos += iSliceSize;
      continue;
    }
    if (iBufPos + iSliceSize > iTotal + 4) {
      iSliceSize = iTotal + 4 - iBufPos;
      if (iSliceSize <= 0) break;
    }

    memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
    pData[0] = pData[1] = pData[2] = NULL;

    // Anchored call: this drives the stream into WelsDecodeBs ->
    // ConstructAccessUnit -> SyncPictureResolutionExt -> WelsRequestMem ->
    // DecreasePicBuff, the region named in the crash report.
    DECODING_STATE eState =
        pDecoder->DecodeFrameNoDelay(pBuf.get() + iBufPos, iSliceSize,
                                     pData, &sDstBufInfo);

    // NEW ROUTE: query decoder options the accepted harnesses never touch. These
    // reach into the decoder context's current DPB/size bookkeeping right after a
    // potential pic-buffer shrink, exercising paths beyond the raw decode call.
    int32_t iEndOfStreamFlag = 0;
    pDecoder->GetOption(DECODER_OPTION_END_OF_STREAM, &iEndOfStreamFlag);

    int32_t iNumRemaining = 0;
    pDecoder->GetOption(DECODER_OPTION_NUM_OF_FRAMES_REMAINING_IN_BUFFER,
                        &iNumRemaining);

    int32_t iNumThreads = 0;
    pDecoder->GetOption(DECODER_OPTION_NUM_OF_THREADS, &iNumThreads);

    // ORACLE: if the decoder reported a completed output frame, its advertised
    // dimensions (sDstBufInfo) must be consistent and positive. A DecreasePicBuff
    // that carried a stale/freed slot into the shrunken buffer can surface a
    // "ready" buffer whose geometry disagrees with the picture it points at.
    if (eState == dsErrorFree && sDstBufInfo.iBufferStatus == 1) {
      int32_t w = sDstBufInfo.UsrData.sSystemBuffer.iWidth;
      int32_t h = sDstBufInfo.UsrData.sSystemBuffer.iHeight;
      int32_t sY = sDstBufInfo.UsrData.sSystemBuffer.iStride[0];
      int32_t sC = sDstBufInfo.UsrData.sSystemBuffer.iStride[1];

      // Any correct decode that signals a ready frame must have sane geometry.
      if (w <= 0 || h <= 0) {
        fprintf(stderr,
                "[oracle:ready-frame-nonpositive-dim] w=%d h=%d\n", w, h);
        std::abort();
      }
      // Luma stride must cover the advertised width; chroma stride must cover
      // half the width (4:2:0). A buffer whose backing was shrunk/freed while a
      // stale slot was retained can advertise width > stride.
      if (sY < w) {
        fprintf(stderr,
                "[oracle:luma-stride-below-width] stride=%d width=%d\n", sY, w);
        std::abort();
      }
      if (sC != 0 && sC < (w >> 1)) {
        fprintf(stderr,
                "[oracle:chroma-stride-below-halfwidth] stride=%d width=%d\n",
                sC, w);
        std::abort();
      }
      // Plane pointers for a ready frame must be present.
      if (sDstBufInfo.pDst[0] == NULL) {
        fprintf(stderr, "[oracle:ready-frame-null-luma-plane]\n");
        std::abort();
      }
    }

    // A negative "frames remaining" count is never valid for any correct
    // implementation: it would indicate corrupted DPB accounting after a shrink.
    if (iNumRemaining < 0) {
      fprintf(stderr, "[oracle:negative-frames-remaining] %d\n", iNumRemaining);
      std::abort();
    }

    iBufPos += iSliceSize;
  }

  // Flush: a final empty decode drains the reorder buffer, re-entering the same
  // DPB logic with end-of-stream state (a distinct re-entry than the per-NAL
  // calls above).
  memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
  pData[0] = pData[1] = pData[2] = NULL;
  int32_t iEos = 1;
  pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEos);
  pDecoder->DecodeFrameNoDelay(NULL, 0, pData, &sDstBufInfo);

  // Drain any reordered pictures still held, re-querying remaining count so the
  // DPB-accounting oracle also covers the flush path.
  int32_t iNumRemaining = 0;
  pDecoder->GetOption(DECODER_OPTION_NUM_OF_FRAMES_REMAINING_IN_BUFFER,
                      &iNumRemaining);
  if (iNumRemaining < 0) {
    fprintf(stderr, "[oracle:negative-frames-remaining-flush] %d\n",
            iNumRemaining);
    std::abort();
  }

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
  return 0;
}