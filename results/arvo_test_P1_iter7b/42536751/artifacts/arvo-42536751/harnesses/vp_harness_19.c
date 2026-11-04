#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <gpac/filters.h>
#include <gpac/constants.h>
#include <gpac/avparse.h>

/*
 * Route H7-flavoured direct parser harness.
 *
 * Instead of driving the full filter session (which hit an unrelated
 * use-after-free in filter-core teardown), this harness calls the HEVC
 * NAL parser API directly with full_slice_header_parse enabled, the same
 * flag that gf_inspect_dump_nalu_internal / vtbdec_parse_nal_units set
 * before reaching gf_hevc_compute_ref_list.
 *
 * We split the fuzz input into Annex-B NAL units (00 00 01 start codes)
 * carved from (data,size) and feed each unit straight into the parser,
 * reusing a single HEVCState across units so that an SPS NAL establishes
 * the RPS that a later slice NAL indexes -- exactly the state path that
 * reaches the unbounded ref-list computation. The fuzzer owns the SPS
 * RPS counts and slice-header ref-idx counts via the raw bytes.
 */

static int lib_inited = 0;

static u32 find_next_start_code(const u8 *d, u32 from, u32 size, u32 *sc_len)
{
	u32 i;
	for (i = from; i + 3 <= size; i++) {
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
	if (!lib_inited) {
		gf_sys_init(GF_MemTrackerNone, NULL);
		gf_log_set_tool_level(GF_LOG_ALL, GF_LOG_QUIET);
		lib_inited = 1;
	}

	if (size < 4) return 0;

	/* Allocate HEVCState on the heap so sizeof is resolved via avparse.h. */
	HEVCState *hevc = (HEVCState *) gf_malloc(sizeof(HEVCState));
	if (!hevc) return 0;
	memset(hevc, 0, sizeof(HEVCState));

	/* This is the flag that gates gf_hevc_compute_ref_list; the fuzzer
	 * needs it set so the ref-list loops run on the parsed RPS. */
	hevc->full_slice_header_parse = GF_TRUE;

	u8 ntype = 0, tid = 0, lid = 0;

	/* Find first start code. If none, treat whole buffer as one NAL
	 * (matching the PoC which begins with a container header then an
	 * embedded 00 00 01). */
	u32 sc_len = 0;
	u32 pos = find_next_start_code((const u8 *) data, 0, (u32) size, &sc_len);

	if (pos >= (u32) size) {
		/* No start code: hand the raw payload directly to the bitstream
		 * parser (full-parse path), the sibling entry gf_hevc_parse_nalu_bs
		 * uses. */
		GF_BitStream *bs = gf_bs_new((const u8 *) data, size, GF_BITSTREAM_READ);
		if (bs) {
			hevc->full_slice_header_parse = GF_TRUE;
			gf_hevc_parse_nalu_bs(bs, hevc, &ntype, &tid, &lid);
			gf_bs_del(bs);
		}
		gf_free(hevc);
		return 0;
	}

	/* Iterate Annex-B NAL units, feeding each into the parser while
	 * reusing hevc across units (SPS then slice reaches the vuln path). */
	u32 nal_start = pos + sc_len;
	u32 guard = 0;
	while (nal_start < (u32) size && guard < 4096) {
		guard++;
		u32 next_sc_len = 0;
		u32 next = find_next_start_code((const u8 *) data, nal_start, (u32) size, &next_sc_len);
		u32 nal_size = next - nal_start;

		if (nal_size >= 2) {
			/* Alternate between the two sibling parser entry points so
			 * both the bitstream and the data variants of the ref-list
			 * computation are exercised. Both set full_slice_header_parse. */
			if (guard & 1) {
				GF_BitStream *bs = gf_bs_new((const u8 *) (data + nal_start), nal_size, GF_BITSTREAM_READ);
				if (bs) {
					hevc->full_slice_header_parse = GF_TRUE;
					gf_hevc_parse_nalu_bs(bs, hevc, &ntype, &tid, &lid);
					gf_bs_del(bs);
				}
			} else {
				hevc->full_slice_header_parse = GF_TRUE;
				gf_hevc_parse_nalu((u8 *) (data + nal_start), nal_size, hevc, &ntype, &tid, &lid);
			}
		}

		if (next >= (u32) size) break;
		nal_start = next + next_sc_len;
	}

	gf_free(hevc);
	return 0;
}