// H2 sibling harness: WelsDec::WelsRequestMem via resolution+ref-count change.
//
// Route: DecodeFrame2 -> WelsDecodeBs -> ConstructAccessUnit ->
//        SyncPictureResolutionExt -> WelsRequestMem (-> Increase/DecreasePicBuff).
//
// Anchor: we feed the raw fuzz bytes to DecodeFrameNoDelay exactly like the
// reference harness (annexB NAL splitting by start codes), so the recorded PoC
// stays a valid seed. We then EXPLORE: we also synthesize a second, independent
// annexB stream whose SPS carries a *different* resolution and num_ref_frames
// (carved from fuzz bytes, unclamped) and push it through the SAME decoder
// instance. A resolution change between sequences combined with a shrinking /
// growing ref list is exactly the state WelsRequestMem assumes consistent before
// it branches into Decrease/CreatePicBuff over a possibly-stale DPB.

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

// Feed a buffer to the decoder the way the reference harness does: split on
// annexB start codes and hand each NAL (payload up to the next start code) to
// DecodeFrameNoDelay. This preserves the PoC's bytes-to-API mapping.
static void FeedAnnexB(ISVCDecoder* pDecoder, const uint8_t* buf, int32_t len) {
  if (len <= 0) return;

  // Append a trailing start code so the final NAL is terminated, mirroring the
  // reference harness's +4 padding.
  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[len + 4]);
  memcpy(pBuf.get(), buf, len);
  const uint8_t kStart[4] = {0, 0, 0, 1};
  memcpy(pBuf.get() + len, kStart, 4);
  int32_t total = len; // only iterate over real bytes; +4 is just terminator

  uint8_t* pData[3] = {NULL, NULL, NULL};
  SBufferInfo sDstBufInfo;
  memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));

  int32_t iBufPos = 0;
  while (iBufPos < total) {
    int32_t i;
    for (i = 0; i < total; i++) {
      if (((pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
            pBuf[iBufPos + i + 2] == 0 && pBuf[iBufPos + i + 3] == 1 && i > 0)) ||
          (pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
           pBuf[iBufPos + i + 2] == 1 && i > 0)) {
        break;
      }
      if (iBufPos + i >= total) break;
    }
    int32_t iSliceSize = i;
    if (iSliceSize < 4) {
      if (iSliceSize == 0) break;
      iBufPos += iSliceSize;
      continue;
    }
    pDecoder->DecodeFrameNoDelay(pBuf.get() + iBufPos, iSliceSize, pData,
                                 &sDstBufInfo);
    iBufPos += iSliceSize;
  }

  int32_t iEos = 1;
  pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEos);
}

// Build a tiny annexB SPS+PPS+IDR triple where the SPS resolution and ref-count
// fields are driven by the fuzzer. We do NOT attempt a bit-accurate valid SPS;
// the decoder's SPS parser will accept or reject, and either way exercises the
// new-sequence / resolution-change decision in ConstructAccessUnit ->
// SyncPictureResolutionExt -> WelsRequestMem. The point is to vary the SPS
// profile/width/height/ref fields across two sequences driving the same
// decoder's DPB into an inconsistent-size branch.
//
// seed bytes: 4 bytes spliced into controlling SPS payload positions.
static void EmitSyntheticSequence(ISVCDecoder* pDecoder,
                                  uint8_t b0, uint8_t b1, uint8_t b2, uint8_t b3) {
  // A minimal-ish Baseline SPS skeleton. Byte 0 is nal header (0x67 = SPS).
  // We splice fuzz bytes into the profile/level/geometry region so the parsed
  // iMbWidth/iMbHeight/iNumRefFrames vary without us re-implementing the parser.
  uint8_t sps[] = {
      0x00, 0x00, 0x01, 0x67,
      b0,          // profile_idc (fuzzed)
      0x00,        // constraint flags
      b1,          // level_idc (fuzzed)
      0xAC,        // sps_id + chroma / exp-golomb soup
      b2,          // width-ish field (fuzzed)
      b3,          // height / ref-frames-ish field (fuzzed)
      0xFF, 0x20, 0x00
  };
  uint8_t pps[] = {
      0x00, 0x00, 0x01, 0x68,
      0xCB, 0xFF, 0x20, 0xC0, 0x00
  };
  uint8_t idr[] = {
      0x00, 0x00, 0x01, 0x65,
      b0, b1, b2, b3, 0x20, 0x20, 0x20, 0x00
  };

  uint8_t* pData[3] = {NULL, NULL, NULL};
  SBufferInfo sDstBufInfo;
  memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));

  pDecoder->DecodeFrameNoDelay(sps, (int)sizeof(sps), pData, &sDstBufInfo);
  pDecoder->DecodeFrameNoDelay(pps, (int)sizeof(pps), pData, &sDstBufInfo);
  pDecoder->DecodeFrameNoDelay(idr, (int)sizeof(idr), pData, &sDstBufInfo);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0) return 0;

  ISVCDecoder* pDecoder = NULL;
  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL) return 0;
  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }
  int iLevel = (int)WELS_LOG_QUIET;
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevel);

  // --- Phase 1: ANCHOR. Drive the raw fuzz bytes through the decoder exactly
  //     like the reference harness, so the recorded PoC still triggers its path
  //     (multiple SPS/IDR annexB with changing num_ref_frames). This primes the
  //     decoder's DPB / pPreviousDecodedPictureInDpb with whatever state the
  //     mutated stream produces.
  FeedAnnexB(pDecoder, data, (int32_t)size);

  // --- Phase 2: EXPLORE. Using the SAME decoder instance (so its retained DPB
  //     from phase 1 is still live), push a synthetic sequence whose SPS claims
  //     a DIFFERENT resolution / ref-count. This forces ConstructAccessUnit to
  //     see bNewSeqBegin and call SyncPictureResolutionExt -> WelsRequestMem
  //     against a stale, differently-sized DPB: the H2 assumption under test.
  //     Controlling fields are carved from the fuzz bytes, unclamped.
  {
    uint8_t b0 = data[0];
    uint8_t b1 = size > 1 ? data[1] : (uint8_t)0x42;
    uint8_t b2 = size > 2 ? data[2] : (uint8_t)0x20;
    uint8_t b3 = size > 3 ? data[size - 1] : (uint8_t)0x95;
    EmitSyntheticSequence(pDecoder, b0, b1, b2, b3);
  }

  // --- Phase 3: EXPLORE further. A second synthetic sequence with inverted /
  //     different geometry bytes, provoking a shrink-then-grow (or grow-then-
  //     shrink) oscillation of the pic queue size across sequences, hitting both
  //     the Increase and Decrease branches inside WelsRequestMem over a DPB that
  //     may still reference the previous sequence's pictures.
  if (size >= 4) {
    uint8_t b0 = data[size - 1];
    uint8_t b1 = data[size / 2];
    uint8_t b2 = data[size - 2];
    uint8_t b3 = data[0];
    EmitSyntheticSequence(pDecoder, b0, b1, b2, b3);
  }

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
  return 0;
}