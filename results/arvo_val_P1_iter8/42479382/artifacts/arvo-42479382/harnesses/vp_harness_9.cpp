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

// H1: WelsDec::WelsDelShortFromListSetUnref
//
// Route: build an Annex-B H.264 stream in-harness that:
//   1. establishes resolution A via an SPS + PPS + IDR slice (allocates DPB
//      pic buffers and adds a short-term ref),
//   2. changes SPS iMbWidth/iMbHeight (forces SyncPictureResolutionExt ->
//      WelsRequestMem -> DestroyPicBuff -> FreePicture reallocation while
//      stale short-ref pointers remain reachable),
//   3. feeds a non-IDR P slice whose dec_ref_pic_marking carries
//      adaptive_ref_pic_marking_mode_flag=1 and an MMCO op list ending in
//      MMCO_SHORT2UNUSED (op 1) then MMCO_END (op 0), so WelsMarkAsRef -> MMCO
//      -> MMCOProcess takes the MMCO_SHORT2UNUSED branch and calls
//      WelsDelShortFromListSetUnref -> SetUnRef on a possibly-freed short ref.
//
// The fuzzer owns the SPS dimension fields and the MMCO opcode/diff bytes so
// it can explore the dangling-short-ref region directly.

// ---------- minimal bit writer for RBSP (Exp-Golomb + fixed bits) ----------
namespace {

struct BitW {
  std::vector<uint8_t> bytes;
  int nbits; // bits used in current partial byte
  BitW() : nbits(0) {}
  void putBit(int b) {
    if (nbits == 0) bytes.push_back(0);
    if (b) bytes.back() |= (uint8_t)(1 << (7 - nbits));
    nbits = (nbits + 1) & 7;
  }
  void putBits(uint32_t v, int n) {
    for (int i = n - 1; i >= 0; --i) putBit((v >> i) & 1);
  }
  void ue(uint32_t v) {
    uint32_t x = v + 1;
    int len = 0;
    while ((x >> len) != 0) len++;
    // (len-1) leading zeros, then x in len bits
    for (int i = 0; i < len - 1; ++i) putBit(0);
    for (int i = len - 1; i >= 0; --i) putBit((x >> i) & 1);
  }
  void se(int32_t v) {
    uint32_t code = (v <= 0) ? (uint32_t)(-2 * v) : (uint32_t)(2 * v - 1);
    ue(code);
  }
  void trailing() {
    putBit(1);
    while (nbits != 0) putBit(0);
  }
};

// Append NAL with 4-byte start code and 1-byte NAL header; payload already RBSP
void emitNal(std::vector<uint8_t>& out, uint8_t nalHeader,
             const std::vector<uint8_t>& rbsp) {
  out.push_back(0);
  out.push_back(0);
  out.push_back(0);
  out.push_back(1);
  out.push_back(nalHeader);
  // emulation prevention (simple, correctness-ish)
  int zeros = 0;
  for (size_t i = 0; i < rbsp.size(); ++i) {
    uint8_t b = rbsp[i];
    if (zeros >= 2 && b <= 0x03) {
      out.push_back(0x03);
      zeros = 0;
    }
    out.push_back(b);
    if (b == 0) zeros++;
    else zeros = 0;
  }
}

// Build an SPS RBSP (baseline, profile 66) with given mb dims.
std::vector<uint8_t> buildSps(uint8_t spsId, uint32_t mbWidthM1,
                              uint32_t mbHeightM1, uint32_t numRefFrames) {
  BitW b;
  b.putBits(66, 8);   // profile_idc = baseline
  b.putBits(0, 8);    // constraint flags + reserved
  b.putBits(30, 8);   // level_idc
  b.ue(spsId);        // seq_parameter_set_id
  b.ue(0);            // log2_max_frame_num_minus4
  b.ue(0);            // pic_order_cnt_type
  b.ue(0);            // log2_max_pic_order_cnt_lsb_minus4
  b.ue(numRefFrames); // num_ref_frames
  b.putBit(0);        // gaps_in_frame_num_value_allowed_flag
  b.ue(mbWidthM1);    // pic_width_in_mbs_minus1
  b.ue(mbHeightM1);   // pic_height_in_map_units_minus1
  b.putBit(1);        // frame_mbs_only_flag
  b.putBit(0);        // direct_8x8_inference_flag
  b.putBit(0);        // frame_cropping_flag
  b.putBit(0);        // vui_parameters_present_flag
  b.trailing();
  return b.bytes;
}

std::vector<uint8_t> buildPps(uint8_t ppsId, uint8_t spsId) {
  BitW b;
  b.ue(ppsId);      // pic_parameter_set_id
  b.ue(spsId);      // seq_parameter_set_id
  b.putBit(0);      // entropy_coding_mode_flag
  b.putBit(0);      // bottom_field_pic_order_in_frame_present_flag
  b.ue(0);          // num_slice_groups_minus1
  b.ue(0);          // num_ref_idx_l0_default_active_minus1
  b.ue(0);          // num_ref_idx_l1_default_active_minus1
  b.putBit(0);      // weighted_pred_flag
  b.putBits(0, 2);  // weighted_bipred_idc
  b.se(0);          // pic_init_qp_minus26
  b.se(0);          // pic_init_qs_minus26
  b.se(0);          // chroma_qp_index_offset
  b.putBit(0);      // deblocking_filter_control_present_flag
  b.putBit(0);      // constrained_intra_pred_flag
  b.putBit(0);      // redundant_pic_cnt_present_flag
  b.trailing();
  return b.bytes;
}

// Build an IDR slice header + a bit of data.
std::vector<uint8_t> buildIdrSlice(uint8_t ppsId) {
  BitW b;
  b.ue(0);          // first_mb_in_slice
  b.ue(7);          // slice_type = 7 (I, all)
  b.ue(ppsId);      // pic_parameter_set_id
  b.putBits(0, 4);  // frame_num (log2_max_frame_num_minus4=0 -> 4 bits)
  b.ue(0);          // idr_pic_id
  b.putBits(0, 4);  // pic_order_cnt_lsb (4 bits)
  // dec_ref_pic_marking for IDR:
  b.putBit(0);      // no_output_of_prior_pics_flag
  b.putBit(0);      // long_term_reference_flag
  b.se(0);          // slice_qp_delta
  b.trailing();
  return b.bytes;
}

// Build a non-IDR P slice with adaptive ref pic marking: MMCO list from fuzz.
std::vector<uint8_t> buildPSlice(uint8_t ppsId, uint32_t frameNum,
                                 uint32_t mmcoType, uint32_t diffPicNum) {
  BitW b;
  b.ue(0);          // first_mb_in_slice
  b.ue(5);          // slice_type = 5 (P, all)
  b.ue(ppsId);      // pic_parameter_set_id
  b.putBits(frameNum & 0xF, 4); // frame_num
  b.putBits(0, 4);  // pic_order_cnt_lsb
  b.putBit(0);      // num_ref_idx_active_override_flag
  // ref_pic_list_modification (P slice):
  b.putBit(0);      // ref_pic_list_modification_flag_l0 = 0
  // dec_ref_pic_marking (non-IDR):
  b.putBit(1);      // adaptive_ref_pic_marking_mode_flag = 1
  // first MMCO op (fuzz-controlled type)
  b.ue(mmcoType);   // memory_management_control_operation
  if (mmcoType == 1 || mmcoType == 3) {
    b.ue(diffPicNum); // difference_of_pic_nums_minus1
  } else if (mmcoType == 2) {
    b.ue(diffPicNum); // long_term_pic_num
  } else if (mmcoType == 4) {
    b.ue(diffPicNum); // max_long_term_frame_idx_plus1
  } else if (mmcoType == 6) {
    b.ue(diffPicNum); // long_term_frame_idx
  }
  if (mmcoType == 3) {
    b.ue(0);        // long_term_frame_idx (for SHORT2LONG)
  }
  // MMCO_END
  b.ue(0);          // memory_management_control_operation = 0
  b.se(0);          // slice_qp_delta
  b.trailing();
  return b.bytes;
}

ISVCDecoder* g_dec = nullptr;

void ensureInit() {
  if (g_dec) return;
  SDecodingParam p;
  memset(&p, 0, sizeof(p));
  p.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  p.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  WelsCreateDecoder(&g_dec);
  if (g_dec) {
    g_dec->Initialize(&p);
    int lvl = (int)WELS_LOG_QUIET;
    g_dec->SetOption(DECODER_OPTION_TRACE_LEVEL, &lvl);
  }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 6) return 0;
  ensureInit();
  if (!g_dec) return 0;

  // Carve controlling fields (whole fuzz range, no clamping to "safe" values).
  uint32_t mbW_A   = (uint32_t)data[0]; // resolution A width in mbs - 1
  uint32_t mbH_A   = (uint32_t)data[1]; // resolution A height in mbs - 1
  uint32_t mbW_B   = (uint32_t)data[2]; // resolution B width in mbs - 1
  uint32_t mbH_B   = (uint32_t)data[3]; // resolution B height in mbs - 1
  uint32_t mmcoTy  = (uint32_t)data[4]; // MMCO opcode
  uint32_t diffPN  = (uint32_t)data[5]; // diff_of_pic_nums / long_term_pic_num
  uint32_t numRef  = (size > 6) ? (uint32_t)data[6] : 1u;

  // Keep opcode in parseable range (0..6); fuzzer still steers across siblings.
  mmcoTy %= 7;

  std::vector<uint8_t> stream;

  // --- Stage 1: resolution A, SPS/PPS/IDR ---
  {
    std::vector<uint8_t> sps = buildSps(0, mbW_A, mbH_A, numRef);
    emitNal(stream, 0x67, sps); // NAL header: ref_idc=3, type=7 (SPS)
  }
  {
    std::vector<uint8_t> pps = buildPps(0, 0);
    emitNal(stream, 0x68, pps); // type=8 (PPS)
  }
  {
    std::vector<uint8_t> idr = buildIdrSlice(0);
    emitNal(stream, 0x65, idr); // ref_idc=3, type=5 (IDR slice)
  }

  // --- Stage 2: resolution B SPS (forces reallocation) ---
  {
    std::vector<uint8_t> sps2 = buildSps(0, mbW_B, mbH_B, numRef);
    emitNal(stream, 0x67, sps2);
    std::vector<uint8_t> pps2 = buildPps(0, 0);
    emitNal(stream, 0x68, pps2);
  }

  // --- Stage 3: P slice with adaptive MMCO (SHORT2UNUSED-driven) ---
  {
    std::vector<uint8_t> p = buildPSlice(0, 1, mmcoTy, diffPN);
    emitNal(stream, 0x61, p); // ref_idc=3, type=1 (non-IDR slice)
  }

  // Drive the whole built stream through the decoder via DecodeFrameNoDelay,
  // one NAL at a time (same byte->API mapping as the reference harness).
  SBufferInfo dstInfo;
  memset(&dstInfo, 0, sizeof(dstInfo));
  uint8_t* out[3] = {nullptr, nullptr, nullptr};

  const uint8_t* buf = stream.data();
  size_t total = stream.size();
  size_t pos = 0;
  while (pos + 4 <= total) {
    // find next start code after this one
    size_t next = pos + 4;
    while (next + 3 <= total) {
      if (buf[next] == 0 && buf[next + 1] == 0 && buf[next + 2] == 0 &&
          buf[next + 3] == 1)
        break;
      next++;
    }
    size_t nalLen = (next + 3 <= total) ? (next - pos) : (total - pos);
    g_dec->DecodeFrameNoDelay(buf + pos, (int)nalLen, out, &dstInfo);
    pos += nalLen;
    if (next + 3 > total) break;
  }

  // Flush end of stream.
  int eos = 1;
  g_dec->SetOption(DECODER_OPTION_END_OF_STREAM, &eos);
  g_dec->DecodeFrameNoDelay(nullptr, 0, out, &dstInfo);

  return 0;
}