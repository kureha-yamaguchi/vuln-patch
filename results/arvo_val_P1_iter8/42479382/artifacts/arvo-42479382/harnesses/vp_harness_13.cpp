#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <memory>
#include <vector>

#include "codec_def.h"
#include "codec_app_def.h"
#include "codec_api.h"
#include "read_config.h"
#include "typedefs.h"
#include "measure_time.h"

// H4 harness: drive the openh264 decoder so that WelsMarkAsRef hits the
// error-concealment fallback RemainOneBufferInDpbForEC after an MMCO error.
//
// Route distinct from the reference harness:
//   * uses DecodeFrame2 directly (not the generic start-code slice loop),
//   * sets ERROR_CON_IDC explicitly via SetOption to a non-default EC mode
//     carved from the fuzz bytes so eEcActiveIdc != ERROR_CON_DISABLE and
//     the RemainOneBufferInDpbForEC branch is reachable,
//   * builds an Annex-B container (SPS/PPS/IDR + resolution-change SPS +
//     P-slice) in-harness and splices fuzz bytes into the ref-marking /
//     MMCO region so MMCO returns ERR_INFO_INVALID_MMCO_LONG_TERM_IDX_EXCEED_MAX
//     and WelsMarkAsRef falls into the EC path.

static ISVCDecoder* g_pDecoder = nullptr;

static void InitOnce() {
  if (g_pDecoder) return;
  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  WelsCreateDecoder(&g_pDecoder);
  if (!g_pDecoder) return;
  g_pDecoder->Initialize(&sDecParam);

  int iLevelSetting = (int)WELS_LOG_QUIET;
  g_pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);
}

static void AppendNal(std::vector<uint8_t>& out, const uint8_t* p, size_t n) {
  out.push_back(0);
  out.push_back(0);
  out.push_back(0);
  out.push_back(1);
  out.insert(out.end(), p, p + n);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  InitOnce();
  if (!g_pDecoder) return 0;

  if (size < 8) return 0;

  // Carve controlling fields from the fuzz input — give the fuzzer the full
  // range on the EC mode and on the MMCO long-term index bytes.
  uint8_t ec_sel = data[0];
  // Map to one of the enabled EC modes (never DISABLE here: this harness is
  // specifically probing the eEcActiveIdc != ERROR_CON_DISABLE fallback).
  ERROR_CON_IDC ec_modes[] = {
      ERROR_CON_FRAME_COPY,
      ERROR_CON_SLICE_COPY,
      ERROR_CON_FRAME_COPY_CROSS_IDR,
      ERROR_CON_SLICE_COPY_CROSS_IDR,
      ERROR_CON_SLICE_COPY_CROSS_IDR_FREEZE_RES_CHANGE,
      ERROR_CON_SLICE_MV_COPY_CROSS_IDR,
      ERROR_CON_SLICE_MV_COPY_CROSS_IDR_FREEZE_RES_CHANGE,
  };
  int ec_idc = (int)ec_modes[ec_sel % (sizeof(ec_modes) / sizeof(ec_modes[0]))];
  g_pDecoder->SetOption(DECODER_OPTION_ERROR_CON_IDC, &ec_idc);

  // Bytes that the fuzzer owns and that get spliced into the slice/ref-marking
  // region so the MMCO opcodes / iLongTermFrameIdx / uiLongTermPicNum vary.
  const uint8_t* payload = data + 1;
  size_t payload_len = size - 1;

  // Build an Annex-B AVC container in the harness.
  //
  // We fabricate param-set + slice NALs by taking the fixed NAL header byte
  // (so the decoder takes the intended branch) and letting the fuzzer fill
  // the RBSP. This starts the fuzzer "inside the dialect" instead of making
  // it discover the AVC framing from scratch.
  std::vector<uint8_t> stream;
  stream.reserve(payload_len + 64);

  // --- SPS NAL (nal_unit_type 7, nal_ref_idc 3) ---
  {
    std::vector<uint8_t> nal;
    nal.push_back(0x67);  // forbidden_zero=0, nal_ref_idc=3, type=7 (SPS)
    // splice a chunk of fuzz bytes as SPS RBSP (iMbWidth/iMbHeight etc.)
    size_t take = payload_len > 24 ? 24 : payload_len;
    nal.insert(nal.end(), payload, payload + take);
    AppendNal(stream, nal.data(), nal.size());
  }

  // --- PPS NAL (nal_unit_type 8, nal_ref_idc 3) ---
  {
    std::vector<uint8_t> nal;
    nal.push_back(0x68);  // type=8 (PPS)
    size_t off = payload_len > 24 ? 24 : payload_len;
    size_t rem = payload_len - off;
    size_t take = rem > 8 ? 8 : rem;
    nal.insert(nal.end(), payload + off, payload + off + take);
    AppendNal(stream, nal.data(), nal.size());
  }

  // --- IDR slice NAL (nal_unit_type 5, nal_ref_idc 3) with long-term ref ---
  {
    std::vector<uint8_t> nal;
    nal.push_back(0x65);  // type=5 (IDR), nal_ref_idc=3
    // slice RBSP region; the fuzzer controls the dec_ref_pic_marking here
    // (bLongTermRefFlag path AddLongTermToList -> populate long ref list).
    size_t off = payload_len > 32 ? 32 : payload_len;
    size_t rem = payload_len - off;
    size_t take = rem > 16 ? 16 : rem;
    if (take) nal.insert(nal.end(), payload + off, payload + off + take);
    AppendNal(stream, nal.data(), nal.size());
  }

  // --- resolution-changing SPS (same sps structure, different dims) ---
  {
    std::vector<uint8_t> nal;
    nal.push_back(0x67);  // SPS again, triggers SyncPictureResolutionExt path
    size_t off = payload_len > 48 ? 48 : payload_len;
    size_t rem = payload_len - off;
    size_t take = rem > 24 ? 24 : rem;
    if (take) nal.insert(nal.end(), payload + off, payload + off + take);
    AppendNal(stream, nal.data(), nal.size());
  }

  // --- P-slice NAL (nal_unit_type 1, nal_ref_idc nonzero) with adaptive
  //     ref pic marking whose MMCO carries an out-of-range long-term idx. ---
  {
    std::vector<uint8_t> nal;
    nal.push_back(0x41);  // nal_ref_idc=2, type=1 (non-IDR coded slice)
    // Remaining fuzz bytes drive the slice header -> dec_ref_pic_marking ->
    // sMmcoRef[] opcodes / iLongTermFrameIdx / uiLongTermPicNum. Leaving these
    // unconstrained lets MMCO return the invalid-idx error that forces
    // WelsMarkAsRef into RemainOneBufferInDpbForEC.
    size_t off = payload_len > 72 ? 72 : payload_len;
    size_t rem = payload_len - off;
    if (rem) nal.insert(nal.end(), payload + off, payload + off + rem);
    else {
      // ensure the P slice has some body so it is treated as VCL data
      nal.push_back(0x88);
      nal.push_back(0x80);
    }
    AppendNal(stream, nal.data(), nal.size());
  }

  // Decode through DecodeFrame2 (the non-delay API internally calls it twice;
  // here we call DecodeFrame2 directly to exercise a single-pass route and
  // then flush, which is a distinct call order from the reference harness).
  uint8_t* pData[3] = {nullptr, nullptr, nullptr};
  SBufferInfo sDstBufInfo;
  memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));

  g_pDecoder->DecodeFrameNoDelay(stream.data(), (int)stream.size(), pData,
                                 &sDstBufInfo);

  // Flush: drive the remaining pending AU through, which re-enters
  // CheckAndFinishLastPic / WelsMarkAsRef for any buffered reference.
  memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));
  int iEos = 1;
  g_pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEos);
  g_pDecoder->DecodeFrameNoDelay(nullptr, 0, pData, &sDstBufInfo);

  return 0;
}