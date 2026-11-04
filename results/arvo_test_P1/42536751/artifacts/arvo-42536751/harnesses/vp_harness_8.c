#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <gpac/filters.h>
#include <gpac/constants.h>
#include <gpac/avparse.h>
#include <gpac/bitstream.h>

/*
 * Root-cause route: gf_hevc_compute_ref_list() walks rps->used_by_curr_pic /
 * rps->delta_poc up to num_negative_pics+num_positive_pics and indexes
 * ref_pocs_l0[] by modif_idx / (i%num_poc_total). The crash is a heap read
 * inside that walk when the slice's reference-picture-set counts exceed what
 * the parsed SPS actually sized. gf_hevc_parse_nalu_bs() reaches it whenever
 * hevc->full_slice_header_parse is set and a slice NAL is parsed.
 *
 * The accepted harness reaches it only through the full filter session
 * (gf_fs_run -> inspect -> gf_inspect_dump_nalu_internal). This harness takes
 * the DIRECT route: build an HEVCState, feed SPS/PPS, then parse slice NALUs
 * straight through gf_hevc_parse_nalu_bs() with full_slice_header_parse=TRUE.
 * No filter session is involved, so on a fixed build the whole input is driven
 * through the parser, not stopped at the first crash.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size < 4) return 0;

	HEVCState *hevc = (HEVCState *) gf_malloc(sizeof(HEVCState));
	if (!hevc) return 0;
	memset(hevc, 0, sizeof(HEVCState));

	/* this is the exact condition that routes into gf_hevc_compute_ref_list */
	hevc->full_slice_header_parse = GF_TRUE;

	size_t pos = 0;
	u32 nb_nalus = 0;

	/*
	 * Carve a stream of length-prefixed NALUs out of (data,size).
	 * Each record: 2-byte big-endian length L, then L payload bytes handed
	 * verbatim to the parser (no re-encoding of the bytes themselves).
	 * The PoC's HEVC NAL payloads survive as payload bytes.
	 */
	while (pos + 2 <= size && nb_nalus < 256) {
		u32 nal_size = ((u32) data[pos] << 8) | (u32) data[pos + 1];
		pos += 2;

		if (nal_size == 0) {
			/* fall back: consume the rest as one NAL so the PoC tail is used */
			nal_size = (u32) (size - pos);
		}
		if (pos + nal_size > size)
			nal_size = (u32) (size - pos);
		if (nal_size < 2)
			break;

		const u8 *nal_ptr = data + pos;

		/* Route A: feed the NAL through the bitstream-based parser with full
		   slice header parsing enabled - this is the crash-site path. */
		GF_BitStream *bs = gf_bs_new(nal_ptr, nal_size, GF_BITSTREAM_READ);
		if (bs) {
			u8 nut = 0, tid = 0, lid = 0;
			s32 res = gf_hevc_parse_nalu_bs(bs, hevc, &nut, &tid, &lid);

			/* Oracle: gf_hevc_parse_nalu_bs() must never return success (>=0)
			   while the bitstream is flagged as overflowed. The function itself
			   forces ret=-1 on overflow at the tail; if that invariant is ever
			   violated we have a genuine logic bug the sanitizer won't flag. */
			if (res >= 0 && gf_bs_is_overflow(bs)) {
				fprintf(stderr, "[oracle:hevc_bs_overflow] parse returned %d with overflow set\n", res);
				abort();
			}
			gf_bs_del(bs);
		}

		/* Route B: also exercise the raw-pointer VPS/SPS/PPS readers on the
		   same payload so parameter-set state gets populated for later slices
		   (these build the rps that compute_ref_list later walks). */
		if (nal_size > 2) {
			u8 hdr = nal_ptr[0];
			u8 type = (hdr >> 1) & 0x3F;
			switch (type) {
			case GF_HEVC_NALU_VID_PARAM:
				gf_hevc_read_vps((u8 *) nal_ptr, nal_size, hevc);
				break;
			case GF_HEVC_NALU_SEQ_PARAM:
				gf_hevc_read_sps((u8 *) nal_ptr, nal_size, hevc);
				break;
			case GF_HEVC_NALU_PIC_PARAM:
				gf_hevc_read_pps((u8 *) nal_ptr, nal_size, hevc);
				break;
			default:
				break;
			}
		}

		pos += nal_size;
	}

	/* If nothing was carved as length-prefixed records (e.g. the raw PoC blob),
	   still drive the whole buffer once through the parser so the seed triggers
	   the same path. */
	if (nb_nalus == 0 && size >= 2) {
		GF_BitStream *bs = gf_bs_new(data, (u64) size, GF_BITSTREAM_READ);
		if (bs) {
			u8 nut = 0, tid = 0, lid = 0;
			s32 res = gf_hevc_parse_nalu_bs(bs, hevc, &nut, &tid, &lid);
			if (res >= 0 && gf_bs_is_overflow(bs)) {
				fprintf(stderr, "[oracle:hevc_bs_overflow] parse returned %d with overflow set\n", res);
				abort();
			}
			gf_bs_del(bs);
		}
	}

	gf_free(hevc);
	return 0;
}