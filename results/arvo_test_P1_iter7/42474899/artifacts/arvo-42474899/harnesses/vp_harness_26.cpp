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

// H4: ConstructAccessUnit route.
// Open a NEW route: use the legacy CWelsDecoder::DecodeFrame entry point
// (not exercised by the accepted set) which internally calls DecodeFrame2 ->
// WelsDecodeBs -> ConstructAccessUnit -> SyncPictureResolutionExt ->
// WelsRequestMem -> DecreasePicBuff. We build a multi-AU H.264 annexB stream in
// the harness: SPS/PPS/IDR followed by a SECOND SPS whose num_ref_frames is
// carved from the fuzz bytes (giving libFuzzer the whole range), driving the
// shrink-and-dangle PicBuff resize that is the root cause.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 8)
    return 0;

  // Carve the controlling fields explicitly from the first bytes.
  // These shape the SECOND SPS so that iNumRefFrames / resolution can differ
  // from the first sequence, forcing Increase vs Decrease PicBuff selection.
  uint8_t ctl_numref   = data[0];   // num_ref_frames control for 2nd SPS
  uint8_t ctl_width    = data[1];   // mb width-ish control for 2nd SPS
  uint8_t ctl_height   = data[2];   // mb height-ish control for 2nd SPS
  uint8_t ctl_order    = data[3];   // ordering / which AU to emit first
  const uint8_t *payload = data + 4;
  size_t payload_len = size - 4;

  // Build the annexB bitstream in-harness. Fixed start codes make the library
  // take the NAL-parsing branch immediately; the PoC seed (a raw annexB stream)
  // is still a valid/explorable input because we splice the fuzzer payload in
  // directly after our scaffold prefix.
  std::unique_ptr<uint8_t[]> buf(new uint8_t[size + 512]);
  size_t pos = 0;

  auto emit_start = [&]() {
    buf[pos++] = 0x00; buf[pos++] = 0x00; buf[pos++] = 0x00; buf[pos++] = 0x01;
  };

  // --- First SPS (nal_unit_type 7). Minimal-ish header bytes; fuzzer-shaped
  //     controlling fields follow so the SPS parse yields a concrete config.
  emit_start();
  buf[pos++] = 0x67;              // forbidden_zero=0, nal_ref_idc=3, type=7 (SPS)
  buf[pos++] = 0x42;              // profile_idc (baseline)
  buf[pos++] = 0x00;             // constraint flags
  buf[pos++] = 0x1e;             // level_idc
  buf[pos++] = (uint8_t)(0x80 | (ctl_width & 0x7f));
  buf[pos++] = (uint8_t)(0x40 | (ctl_height & 0x3f));
  buf[pos++] = (uint8_t)(0x20 | (ctl_numref & 0x1f));
  buf[pos++] = 0x20;

  // --- First PPS (nal_unit_type 8)
  emit_start();
  buf[pos++] = 0x68;             // type 8 PPS
  buf[pos++] = 0xcb;
  buf[pos++] = 0xff;
  buf[pos++] = 0x20;
  buf[pos++] = 0xc0;

  // --- First IDR slice (nal_unit_type 5). This allocates the DPB /PicBuff and
  //     leaves pPreviousDecodedPictureInDpb populated.
  emit_start();
  buf[pos++] = 0x65;             // type 5 IDR
  buf[pos++] = 0x88;
  buf[pos++] = 0x84;
  buf[pos++] = 0x00;
  buf[pos++] = 0x21;

  // --- SECOND SPS with fuzzer-controlled num_ref_frames / resolution, which
  //     triggers a new-sequence SyncPictureResolutionExt and the Decrease/
  //     Increase branch while the previous decoded picture may be dangling.
  emit_start();
  buf[pos++] = 0x67;
  buf[pos++] = 0x42;
  buf[pos++] = 0x00;
  buf[pos++] = 0x1e;
  buf[pos++] = (uint8_t)(0x80 | ((ctl_width ^ ctl_order) & 0x7f));
  buf[pos++] = (uint8_t)(0x40 | ((ctl_height ^ ctl_order) & 0x3f));
  buf[pos++] = (uint8_t)(0x20 | ((ctl_numref ^ ctl_order) & 0x1f));
  buf[pos++] = 0x20;

  // --- Second PPS
  emit_start();
  buf[pos++] = 0x68;
  buf[pos++] = 0xcb;
  buf[pos++] = 0xff;
  buf[pos++] = 0x20;

  // --- Splice the raw fuzz payload (the PoC seed body) directly in. This keeps
  //     the recorded PoC a valid, explorable input: its own start codes and
  //     NALs are parsed verbatim after our scaffold, so the mutator can grow
  //     additional SPS/IDR with differing ref counts across access units.
  memcpy(buf.get() + pos, payload, payload_len);
  pos += payload_len;

  // Trailing start code so the last NAL is flushed by the parser.
  emit_start();

  const int total = (int)pos;

  ISVCDecoder *pDecoder = NULL;
  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL)
    return 0;

  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }

  int iLevelSetting = (int)WELS_LOG_QUIET;
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // NEW ROUTE: legacy DecodeFrame entry (not exercised by the accepted set).
  // It internally funnels into DecodeFrame2 -> WelsDecodeBs -> ConstructAccessUnit.
  {
    unsigned char *pDst[3] = {NULL, NULL, NULL};
    int iStride[2] = {0, 0};
    int iWidth = 0, iHeight = 0;

    // Feed the whole scaffolded stream through the legacy API. Split into a
    // couple of chunks at NAL boundaries so multiple access units are built,
    // exercising re-entrant ConstructAccessUnit with changing SPS state.
    int half = total / 2;
    // find a start code at/after half to split on a NAL boundary
    int splitPos = half;
    for (int i = half; i + 3 < total; i++) {
      if (buf[i] == 0 && buf[i+1] == 0 && buf[i+2] == 0 && buf[i+3] == 1) {
        splitPos = i;
        break;
      }
    }
    if (splitPos <= 0 || splitPos >= total)
      splitPos = total;

    pDecoder->DecodeFrame(buf.get(), splitPos, pDst, iStride, iWidth, iHeight);
    if (splitPos < total) {
      pDecoder->DecodeFrame(buf.get() + splitPos, total - splitPos, pDst,
                            iStride, iWidth, iHeight);
    }
  }

  // Second pass through DecodeFrame2 / NoDelay flush on the SAME decoder state,
  // re-entering the DPB free logic from a different call order than the legacy
  // path above. This drives the retained-but-resized PicBuff through the flush
  // (end-of-stream) branch, another route into ConstructAccessUnit.
  {
    unsigned char *pData[3] = {NULL, NULL, NULL};
    SBufferInfo sDstBufInfo;
    memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));
    pDecoder->DecodeFrameNoDelay(buf.get(), total, pData, &sDstBufInfo);
    // flush
    pDecoder->DecodeFrame2(NULL, 0, pData, &sDstBufInfo);
  }

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
  return 0;
}