#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <gpac/filters.h>
#include <gpac/constants.h>
#include <gpac/avparse.h>

/* Walk Annex-B style start codes and feed each NAL to the public HEVC
 * NALU parser. This drives SPS parsing (hevc_parse_short_term_ref_pic_set)
 * and slice parsing (-> gf_hevc_compute_ref_list) via a route the
 * inspect-filter harness never takes. */

static u32 find_next_sc(const u8 *d, u32 start, u32 size, u32 *sc_len)
{
	u32 i;
	for (i = start; i + 3 <= size; i++) {
		if (d[i] == 0 && d[i+1] == 0) {
			if (d[i+2] == 1) { *sc_len = 3; return i; }
			if (i + 4 <= size && d[i+2] == 0 && d[i+3] == 1) { *sc_len = 4; return i; }
		}
	}
	return size;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size < 4) return 0;

	HEVCState *hevc = (HEVCState *) gf_malloc(sizeof(HEVCState));
	if (!hevc) return 0;
	memset(hevc, 0, sizeof(HEVCState));

	/* Enable full slice header parse so gf_hevc_compute_ref_list is reached. */
	hevc->full_slice_header_parse = GF_TRUE;

	u32 pos = 0;
	u32 sc_len = 0;
	u32 first = find_next_sc(data, 0, (u32) size, &sc_len);

	if (first >= size) {
		/* No start code: treat the whole buffer as a single NAL payload,
		 * exercising the bitstream path directly. */
		u8 nut = 0, tid = 0, lid = 0;
		GF_BitStream *bs = gf_bs_new((const u8 *) data, size, GF_BITSTREAM_READ);
		if (bs) {
			gf_hevc_parse_nalu_bs(bs, hevc, &nut, &tid, &lid);
			gf_bs_del(bs);
		}
		gf_free(hevc);
		return 0;
	}

	pos = first + sc_len;

	while (pos < size) {
		u32 nsc_len = 0;
		u32 next = find_next_sc(data, pos, (u32) size, &nsc_len);
		u32 nal_size = next - pos;

		if (nal_size >= 2) {
			u8 nut = 0, tid = 0, lid = 0;

			/* Route A: byte-buffer public entry point. */
			gf_hevc_parse_nalu((u8 *) (data + pos), nal_size, hevc,
			                   &nut, &tid, &lid);

			/* Route B: bitstream public entry point, same bytes,
			 * drives gf_hevc_parse_nalu_bs -> gf_hevc_compute_ref_list. */
			{
				GF_BitStream *bs = gf_bs_new((const u8 *) (data + pos), nal_size, GF_BITSTREAM_READ);
				if (bs) {
					gf_hevc_parse_nalu_bs(bs, hevc, &nut, &tid, &lid);
					gf_bs_del(bs);
				}
			}

			/* Route C: SEI parse path (touched function gf_hevc_vvc_parse_sei
			 * via its public wrapper). Feed a mutable copy since the API
			 * takes a char* buffer. */
			{
				char *copy = (char *) gf_malloc(nal_size);
				if (copy) {
					memcpy(copy, data + pos, nal_size);
					gf_hevc_parse_sei(copy, nal_size, hevc);
					gf_free(copy);
				}
			}
		}

		if (next >= size) break;
		pos = next + nsc_len;
	}

	gf_free(hevc);
	return 0;
}