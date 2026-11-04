#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <gpac/filters.h>
#include <gpac/constants.h>
#include <gpac/avparse.h>

/* Direct route into the touched region:
 *   gf_hevc_parse_nalu  -> hevc_parse_slice_segment -> hevc_parse_short_term_ref_pic_set
 *                       -> gf_hevc_read_sps_bs_internal -> hevc_parse_short_term_ref_pic_set
 *                       -> gf_hevc_compute_ref_list (full_slice_header_parse)
 *   gf_hevc_parse_sei   -> gf_hevc_vvc_parse_sei
 *
 * These are all public entry points declared in <gpac/avparse.h>, and this
 * harness bypasses the filter session entirely, scanning the raw PoC bytes
 * for Annex-B start codes and feeding each NAL unit directly to the parser.
 * No existing accepted harness reaches these functions through this route.
 */

static u32 find_next_start_code(const u8 *buf, u32 start, u32 size, u32 *sc_len)
{
	u32 i;
	for (i = start; i + 3 <= size; i++) {
		if (buf[i] == 0 && buf[i+1] == 0) {
			if (buf[i+2] == 1) { *sc_len = 3; return i; }
			if (i + 4 <= size && buf[i+2] == 0 && buf[i+3] == 1) { *sc_len = 4; return i; }
		}
	}
	return size;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size < 4) return 0;

	/* Allocate our own scratch state objects.  HEVCState is large; allocate
	 * on the heap and zero it so the parser sees a clean start. */
	HEVCState *hevc = (HEVCState *) gf_malloc(sizeof(HEVCState));
	if (!hevc) return 0;
	memset(hevc, 0, sizeof(HEVCState));

	/* Turn on full slice header parsing so that gf_hevc_parse_nalu drives
	 * gf_hevc_compute_ref_list (the originally-crashing frame) along the
	 * direct parse path rather than through the inspect filter. */
	hevc->full_slice_header_parse = GF_TRUE;

	const u8 *buf = (const u8 *) data;
	u32 usize = (u32) size;

	/* First pass: scan Annex-B NAL units and feed each to the HEVC parser.
	 * This exercises SPS parsing (short_term_ref_pic_set) and slice parsing
	 * (compute_ref_list) directly through the public API. */
	u32 sc_len = 0;
	u32 pos = find_next_start_code(buf, 0, usize, &sc_len);

	while (pos < usize) {
		u32 nal_start = pos + sc_len;
		u32 next_sc_len = 0;
		u32 next = find_next_start_code(buf, nal_start, usize, &next_sc_len);
		u32 nal_size = next - nal_start;

		if (nal_size >= 2) {
			u8 nut = 0, tid = 0, lid = 0;
			/* copy the NAL into a private buffer (parser may modify in place
			 * via emulation-byte handling bitstreams) */
			u8 *nal = (u8 *) gf_malloc(nal_size);
			if (nal) {
				memcpy(nal, buf + nal_start, nal_size);

				/* Direct route A: full NAL parse -> slice/SPS/ref-list */
				gf_hevc_parse_nalu(nal, nal_size, hevc, &nut, &tid, &lid);

				/* Direct route B: public SEI entry -> gf_hevc_vvc_parse_sei.
				 * gf_hevc_parse_sei wants a char* buffer; the first byte's
				 * nal_unit_type decides whether it processes anything. Feed
				 * every NAL so mutations can hit SEI_PREFIX. */
				gf_hevc_parse_sei((char *) nal, nal_size, hevc);

				gf_free(nal);
			}
		}

		if (next >= usize) break;
		pos = next;
		sc_len = next_sc_len;
	}

	/* If no start codes were found at all, still attempt a single raw parse
	 * on the whole buffer so small / non-AnnexB inputs reach the parser. */
	if (find_next_start_code(buf, 0, usize, &sc_len) >= usize && usize >= 2) {
		u8 nut = 0, tid = 0, lid = 0;
		u8 *nal = (u8 *) gf_malloc(usize);
		if (nal) {
			memcpy(nal, buf, usize);
			gf_hevc_parse_nalu(nal, usize, hevc, &nut, &tid, &lid);
			gf_hevc_parse_sei((char *) nal, usize, hevc);
			gf_free(nal);
		}
	}

	gf_free(hevc);
	return 0;
}