// H6 sibling harness: drive WelsDec::WelsMarkAsRef via the normal (non-EC) decode
// path with MMCO_SET_MAX_LONG (type 4) after a resolution change, so that the
// long-ref-list scan in MMCOProcess dereferences list entries that may point to
// freed SPicture memory.
//
// New route elements vs. accepted set:
//   - uses ERROR_CON_DISABLE (normal decode path, not EC slice-copy) so WelsMarkAsRef
//     returns errors directly instead of entering RemainOneBufferInDpbForEC;
//   - calls DECODER_OPTION_ERROR_CON_IDC via SetOption to switch EC off;
//   - builds its own Annex-B container: SPS(res A)+PPS+IDR, then SPS(res B)+P-slice,
//     splicing fuzz bytes into SPS width/height and the slice payload that carries
//     ref_pic_marking fields (mmco opcode, max_long_term_frame_idx).
//
// The container is deliberately malformable: controlling fields (SPS mb width/height,
// and the slice header bytes that the decoder parses for dec_ref_pic_marking) are
// taken straight from the fuzz input with the full byte range, not clamped.

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "codec_def.h"
#include "codec_app_def.h"
#include "codec_api.h"
#include "typedefs.h"

namespace {

// Append an Annex-B start code + NAL payload.
void emitNal(std::vector<uint8_t>& out, const uint8_t* nal, size_t len) {
  out.push_back(0);
  out.push_back(0);
  out.push_back(0);
  out.push_back(1);
  out.insert(out.end(), nal, nal + len);
}

// A minimal baseline SPS NAL whose width/height-related bytes we overwrite from
// the fuzz input. We keep the bytes that select "baseline, seq_parameter_set_id=0"
// fixed and let the fuzzer drive the geometry / vui / frame_num fields.
// nal_unit_type = 7 (SPS), nal_ref_idc = 3 -> 0x67.
void emitSps(std::vector<uint8_t>& out, const uint8_t* fuzz, size_t fuzzLen,
             uint8_t geomA, uint8_t geomB) {
  uint8_t sps[] = {
    0x67,                   // SPS nal header
    0x42, 0x00, 0x1e,       // profile_idc=66(baseline), constraints, level_idc=30
    0x89,                   // seq_parameter_set_id=0 etc (ue/golomb bits)
    0x8c, 0x8d, 0x40,       // geometry / poc / frame_num bits (will splice)
    geomA, geomB,           // spliced width/height-ish bytes
    0x00, 0x00, 0x03, 0x00, 0x40,
  };
  // Splice a couple of fuzz bytes into the geometry area to let the fuzzer
  // reach different iMbWidth/iMbHeight and trigger SyncPictureResolutionExt.
  if (fuzzLen >= 2) {
    sps[5] = fuzz[0];
    sps[6] = fuzz[1];
  }
  emitNal(out, sps, sizeof(sps));
}

// Minimal PPS NAL: nal_unit_type=8, nal_ref_idc=3 -> 0x68.
void emitPps(std::vector<uint8_t>& out) {
  uint8_t pps[] = { 0x68, 0xce, 0x3c, 0x80 };
  emitNal(out, pps, sizeof(pps));
}

// An IDR slice NAL: nal_unit_type=5, nal_ref_idc=3 -> 0x65. We append fuzz bytes
// as the slice payload so slice-header parsing (incl. long_term_reference_flag)
// is driven by the input.
void emitIdr(std::vector<uint8_t>& out, const uint8_t* fuzz, size_t fuzzLen) {
  std::vector<uint8_t> nal;
  nal.push_back(0x65);
  // A small fixed prefix that parses as a plausible slice header start.
  static const uint8_t hdr[] = { 0x88, 0x84, 0x00, 0x33, 0xff };
  nal.insert(nal.end(), hdr, hdr + sizeof(hdr));
  if (fuzzLen) nal.insert(nal.end(), fuzz, fuzz + fuzzLen);
  emitNal(out, nal.data(), nal.size());
}

// A non-IDR P slice NAL: nal_unit_type=1, nal_ref_idc=2 -> 0x41. This is the
// reference frame on the normal decode path whose dec_ref_pic_marking carries
// the adaptive MMCO opcodes (we want MMCO_SET_MAX_LONG = 4). The fuzz bytes make
// up the slice payload so the MMCO opcode / max_long_term_frame_idx come from the
// input and are NOT clamped.
void emitPSlice(std::vector<uint8_t>& out, const uint8_t* fuzz, size_t fuzzLen,
                uint8_t mmcoDrive0, uint8_t mmcoDrive1) {
  std::vector<uint8_t> nal;
  nal.push_back(0x41);
  // slice header start: first_mb=0, slice_type=P, pps_id=0, frame_num, etc.
  static const uint8_t hdr[] = { 0x9a, 0x00 };
  nal.insert(nal.end(), hdr, hdr + sizeof(hdr));
  // Bytes that influence the adaptive_ref_pic_marking_mode_flag and mmco opcode
  // region; driven directly by fuzz input.
  nal.push_back(mmcoDrive0);
  nal.push_back(mmcoDrive1);
  if (fuzzLen) nal.insert(nal.end(), fuzz, fuzz + fuzzLen);
  emitNal(out, nal.data(), nal.size());
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 8) return 0;

  // Carve explicit controlling fields from the head of the input, full range.
  const uint8_t geomA      = data[0];  // SPS geometry byte A (resolution A)
  const uint8_t geomB      = data[1];  // SPS geometry byte B (resolution A)
  const uint8_t geomA2     = data[2];  // SPS geometry byte A (resolution B)
  const uint8_t geomB2     = data[3];  // SPS geometry byte B (resolution B)
  const uint8_t mmcoDrive0 = data[4];  // drives mmco opcode selection
  const uint8_t mmcoDrive1 = data[5];  // drives max_long_term_frame_idx / long idx
  const uint8_t splitByte  = data[6];  // how to split the remaining payload
  const uint8_t* payload   = data + 7;
  const size_t  payloadLen = size - 7;

  // Partition the remaining bytes between the IDR slice and the P slice payloads.
  size_t idrLen = payloadLen ? (splitByte % (payloadLen + 1)) : 0;
  if (idrLen > payloadLen) idrLen = payloadLen;
  const uint8_t* idrPayload = payload;
  const uint8_t* pPayload   = payload + idrLen;
  const size_t   pLen       = payloadLen - idrLen;

  // Build the Annex-B stream:
  //   SPS(res A) + PPS + IDR(long_term_ref)   -- establishes a long-term ref list
  //   SPS(res B) + P-slice(mmco SET_MAX_LONG) -- resolution change + MMCO scan
  std::vector<uint8_t> stream;
  emitSps(stream, idrPayload, idrLen, geomA, geomB);
  emitPps(stream);
  emitIdr(stream, idrPayload, idrLen);
  // Add a second reference P frame (to populate long/short ref lists) before the
  // resolution change.
  emitPSlice(stream, pPayload, pLen, mmcoDrive0, mmcoDrive1);
  // Resolution change SPS, then the P slice carrying the MMCO opcode.
  emitSps(stream, pPayload, pLen, geomA2, geomB2);
  emitPps(stream);
  emitPSlice(stream, pPayload, pLen, mmcoDrive0, mmcoDrive1);

  // --- Decoder setup (normal decode path, EC disabled) ---
  ISVCDecoder* pDecoder = nullptr;
  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == nullptr) return 0;

  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  sDecParam.eEcActiveIdc = ERROR_CON_DISABLE;           // normal (non-EC) decode path
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }

  int iLevel = (int)WELS_LOG_QUIET;
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevel);

  // Explicitly reassert EC-disable through the option API (route element not in
  // the accepted set's setup: it drives the normal decode branch of WelsMarkAsRef).
  int iEcIdc = (int)ERROR_CON_DISABLE;
  pDecoder->SetOption(DECODER_OPTION_ERROR_CON_IDC, &iEcIdc);

  uint8_t* pData[3] = {nullptr, nullptr, nullptr};
  SBufferInfo sDstBufInfo;
  memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));

  // Feed each NAL (split on start codes) so each reference frame is marked in turn,
  // reaching WelsMarkAsRef -> MMCO -> MMCOProcess (MMCO_SET_MAX_LONG) across a
  // resolution change.
  size_t pos = 0;
  const size_t total = stream.size();
  while (pos + 4 <= total) {
    // find next start code after pos+4
    size_t next = total;
    for (size_t i = pos + 4; i + 3 < total; i++) {
      if (stream[i] == 0 && stream[i + 1] == 0 && stream[i + 2] == 0 &&
          stream[i + 3] == 1) {
        next = i;
        break;
      }
    }
    int sliceLen = (int)(next - pos);
    if (sliceLen <= 0) break;
    pDecoder->DecodeFrameNoDelay(stream.data() + pos, sliceLen, pData, &sDstBufInfo);
    pos = next;
  }

  int iEnd = 1;
  pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, &iEnd);
  pDecoder->DecodeFrameNoDelay(nullptr, 0, pData, &sDstBufInfo);

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
  return 0;
}