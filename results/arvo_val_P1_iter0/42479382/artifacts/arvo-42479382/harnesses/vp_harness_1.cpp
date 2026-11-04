// Sibling-bug harness for the heap-use-after-free rooted in
// WelsDec::SetUnRef, reached via the MMCO / MarkECFrameAsRef path during
// error concealment in CheckAndFinishLastPic -> WelsMarkAsRef.
//
// Root cause: a reference picture pointer kept in the DPB reference lists
// (short/long term) becomes stale after the picture buffer is torn down and
// reallocated (DestroyPicBuff -> FreePicture on a resolution change inside
// SyncPictureResolutionExt), yet MMCO/SlidingWindow/error-concealment ref
// marking later dereferences and writes through that freed SPicture in
// SetUnRef.
//
// Reaching strategy: drive the public ISVCDecoder::DecodeFrameNoDelay /
// DecodeFrame2 API with the fuzzed bitstream, split into NAL units exactly
// the way the reference harness does (so the recorded PoC remains a valid
// seed), while turning error concealment ON and feeding multiple decode
// passes so that resolution changes + MMCO ref marking + EC ref marking
// all interleave on the same decoder instance -- the conditions under which
// stale DPB pointers get written through in SetUnRef.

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

// Feed one contiguous buffer to the decoder, split into NAL-delimited slices
// the same way the reference harness does. Exercises both the no-delay path
// (two DecodeFrame2 calls incl. the NULL flush) which is where the EC ref
// marking in CheckAndFinishLastPic fires.
static void FeedBuffer(ISVCDecoder* pDecoder, const uint8_t* buf, int32_t size,
                       bool useNoDelay) {
  if (size <= 0) return;

  int32_t iBufPos = 0;
  int32_t i;
  int32_t iSliceSize;
  uint8_t* pData[3] = {NULL, NULL, NULL};
  SBufferInfo sDstBufInfo;

  while (1) {
    if (iBufPos >= size) {
      int32_t iEndOfStreamFlag = 1;
      pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
      break;
    }

    for (i = 0; i < size; i++) {
      // Guard against reading past the padded buffer end (buffer has 4 extra
      // bytes appended by the caller, mirroring the reference harness).
      if (iBufPos + i + 3 >= size + 4) {
        break;
      }
      if ((buf[iBufPos + i] == 0 && buf[iBufPos + i + 1] == 0 &&
           buf[iBufPos + i + 2] == 0 && buf[iBufPos + i + 3] == 1 && i > 0) ||
          (buf[iBufPos + i] == 0 && buf[iBufPos + i + 1] == 0 &&
           buf[iBufPos + i + 2] == 1 && i > 0)) {
        break;
      }
    }
    iSliceSize = i;
    if (iSliceSize < 4) {
      if (iSliceSize == 0) {
        break;  // avoid hang
      }
      iBufPos += iSliceSize;
      continue;
    }

    memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
    pData[0] = pData[1] = pData[2] = NULL;

    if (useNoDelay) {
      pDecoder->DecodeFrameNoDelay(buf + iBufPos, iSliceSize, pData, &sDstBufInfo);
    } else {
      pDecoder->DecodeFrame2(buf + iBufPos, iSliceSize, pData, &sDstBufInfo);
    }
    iBufPos += iSliceSize;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0 || size > (1u << 20)) {
    return 0;
  }

  // Carve a single control byte off the front WITHOUT re-encoding the payload:
  // the recorded PoC is used verbatim as the slice buffer below. We only derive
  // a mode selector so the fuzzer can explore sibling entry points; even then
  // the full (data, size) is still fed as the bitstream so the seed stays
  // valid.
  const uint8_t modeSel = data[0];

  // Build the padded bitstream buffer the same way the reference harness does:
  // raw bytes followed by a 00 00 00 01 start-code terminator.
  const int32_t iSize = (int32_t)size;
  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  memcpy(pBuf.get(), data, size);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy(pBuf.get() + size, uiStartCode, 4);

  ISVCDecoder* pDecoder = NULL;
  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL) {
    return 0;
  }

  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));

  // Error concealment ON is REQUIRED to reach MarkECFrameAsRef -> WelsMarkAsRef
  // -> MMCO -> SetUnRef, the crash path. Vary EC idc via the fuzzer to explore
  // the different concealment code paths (slice copy / frame copy / MV copy)
  // that all converge on the same ref-marking logic.
  switch (modeSel & 0x03) {
    case 0: sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY; break;
    case 1: sDecParam.eEcActiveIdc = ERROR_CON_FRAME_COPY; break;
    case 2: sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY_CROSS_IDR; break;
    default: sDecParam.eEcActiveIdc = ERROR_CON_SLICE_MV_COPY_CROSS_IDR; break;
  }
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (pDecoder->Initialize(&sDecParam) != 0) {
    pDecoder->Uninitialize();
    WelsDestroyDecoder(pDecoder);
    return 0;
  }

  int iLevelSetting = (int)WELS_LOG_QUIET;
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // First pass: drive the primary decode path. This populates the DPB with
  // reference pictures and parses SPS which may change resolution, invoking
  // SyncPictureResolutionExt -> WelsRequestMem -> DestroyPicBuff -> FreePicture
  // (the allocation/free site named in the crash report).
  const bool useNoDelay = (modeSel & 0x04) != 0;
  FeedBuffer(pDecoder, pBuf.get(), iSize, useNoDelay);

  // Second pass over the SAME input on the SAME decoder instance. Re-feeding
  // the bitstream forces another round of resolution sync / ref-list churn on
  // top of DPB state built by the first pass -- maximising the chance that a
  // reference-list entry points at a picture buffer freed during the earlier
  // SyncPictureResolutionExt, then written through by SetUnRef when MMCO or
  // error concealment marks it unused. The alternate entry-point selection
  // exercises both DecodeFrameNoDelay (double DecodeFrame2) and the single
  // DecodeFrame2 route into WelsDecodeBs -> CheckAndFinishLastPic.
  FeedBuffer(pDecoder, pBuf.get(), iSize, !useNoDelay);

  // Explicit end-of-stream flush to run any deferred DPB bumping / ref marking.
  {
    int32_t iEnd = 1;
    pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEnd);
    uint8_t* pData[3] = {NULL, NULL, NULL};
    SBufferInfo sDstBufInfo;
    memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
    pDecoder->DecodeFrame2(NULL, 0, pData, &sDstBufInfo);
  }

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
  return 0;
}