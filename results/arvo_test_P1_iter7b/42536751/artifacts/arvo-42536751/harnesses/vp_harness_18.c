#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <gpac/filters.h>
#include <gpac/constants.h>
#include <gpac/avparse.h>

/*
 * H7 route: emulate the VideoToolbox decoder backend NAL parsing
 * (vtbdec_parse_nal_units -> gf_hevc_parse_nalu_bs -> gf_hevc_compute_ref_list).
 *
 * vtbdec_parse_nal_units walks an HEVC Annex-B / length-prefixed stream and
 * calls gf_hevc_parse_nalu_bs on each NAL with a shared HEVCState whose
 * full_slice_header_parse flag is set. That re-enters the unbounded RPS /
 * ref-list computation in gf_hevc_compute_ref_list on attacker-controlled
 * num_negative_pics / num_positive_pics / num_ref_idx_l0/l1_active values.
 *
 * We drive the SAME bytes through the real public parser API directly, so no
 * filter session (and no filter-setup/teardown lifetime bugs) is involved.
 * The fuzzer owns the SPS/slice RPS fields via the raw NAL payloads.
 */

static int lib_inited = 0;

/* scan for the next Annex-B start code (00 00 01 or 00 00 00 01) */
static size_t find_start_code(const uint8_t *d, size_t off, size_t size, size_t *sc_len)
{
	size_t i;
	for (i = off; i + 3 <= size; i++) {
		if (d[i] == 0 && d[i+1] == 0 && d[i+2] == 1) {
			*sc_len = 3;
			return i;
		}
		if (i + 4 <= size && d[i] == 0 && d[i+1] == 0 && d[i+2] == 0 && d[i+3] == 1) {
			*sc_len = 4;
			return i;
		}
	}
	return size;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	HEVCState *hevc;
	u8 ntype = 0, tid = 0, lid = 0;

	if (!lib_inited) {
		gf_sys_init(GF_MemTrackerNone, NULL);
		gf_log_set_tool_level(GF_LOG_ALL, GF_LOG_QUIET);
		lib_inited = 1;
	}

	if (size < 4) return 0;

	hevc = (HEVCState *) gf_malloc(sizeof(HEVCState));
	if (!hevc) return 0;
	memset(hevc, 0, sizeof(HEVCState));

	/* Enable full slice header parse so slice NALUs reach
	   gf_hevc_compute_ref_list, exactly like the VT decoder backend. */
	hevc->full_slice_header_parse = GF_TRUE;

	/*
	 * If the stream looks Annex-B (has start codes), walk it the way
	 * vtbdec does: split into NALs and feed each via gf_hevc_parse_nalu_bs.
	 * Otherwise treat the whole buffer as one raw NAL.
	 */
	{
		size_t sc_len = 0;
		size_t first = find_start_code(data, 0, size, &sc_len);

		if (first < size) {
			size_t pos = first;
			int nb = 0;
			while (pos < size && nb < 4096) {
				size_t nal_start = pos + sc_len;
				size_t next_sc_len = 0;
				size_t next = find_start_code(data, nal_start, size, &next_sc_len);
				size_t nal_size = (next > nal_start) ? (next - nal_start) : 0;

				if (nal_size >= 2) {
					GF_BitStream *bs = gf_bs_new(data + nal_start, (u64) nal_size, GF_BITSTREAM_READ);
					if (bs) {
						ntype = tid = lid = 0;
						gf_hevc_parse_nalu_bs(bs, hevc, &ntype, &tid, &lid);
						gf_bs_del(bs);
					}
					/* also exercise the byte-buffer sibling entry */
					ntype = tid = lid = 0;
					gf_hevc_parse_nalu((u8 *)(data + nal_start), (u32) nal_size, hevc, &ntype, &tid, &lid);
				}

				if (next >= size) break;
				pos = next;
				sc_len = next_sc_len;
				nb++;
			}
		} else {
			/* no start code: treat whole buffer as a single NAL */
			GF_BitStream *bs = gf_bs_new(data, (u64) size, GF_BITSTREAM_READ);
			if (bs) {
				gf_hevc_parse_nalu_bs(bs, hevc, &ntype, &tid, &lid);
				gf_bs_del(bs);
			}
			ntype = tid = lid = 0;
			gf_hevc_parse_nalu((u8 *) data, (u32) size, hevc, &ntype, &tid, &lid);
		}
	}

	gf_free(hevc);
	return 0;
}