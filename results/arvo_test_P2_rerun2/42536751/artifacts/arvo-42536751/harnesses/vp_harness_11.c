#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>
#include <gpac/avparse.h>

/*
 * Route rationale:
 *   The known crash reaches gf_hevc_compute_ref_list only through the inspect
 *   filter session path (gf_fs_run -> inspect_process -> ... -> gf_hevc_parse_nalu_bs).
 *   This harness instead opens a DIRECT route into the same touched region by
 *   calling the public HEVC parsing API itself:
 *       - gf_hevc_parse_sei()  -> gf_hevc_vvc_parse_sei()  (the touched SEI func)
 *       - gf_hevc_parse_nalu_bs() -> hevc_parse_slice_segment ->
 *         hevc_parse_short_term_ref_pic_set (touched) and gf_hevc_compute_ref_list.
 *   None of these direct calls are made by the existing filter-session harness,
 *   and gf_hevc_parse_sei / full_slice_header_parse is a fresh entry path into
 *   hevc_parse_short_term_ref_pic_set & gf_hevc_compute_ref_list.
 *
 * The (data,size) bytes are fed to the parsers verbatim (no re-encoding), so the
 * recorded PoC still maps naturally as an HEVC bitstream payload.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	u8 nut = 0, tid = 0, lid = 0;

	if (size < 2) return 0;

	/* Allocate the parser state on the heap so any over-read in the touched
	   region is reported against a bounded allocation. */
	HEVCState *hevc = (HEVCState *) gf_malloc(sizeof(HEVCState));
	if (!hevc) return 0;
	memset(hevc, 0, sizeof(HEVCState));

	/* Route A: drive the raw bitstream NALU parser with full slice header parse
	   enabled, which forces gf_hevc_compute_ref_list to run on the parsed RPS
	   (the crash frame), going through hevc_parse_short_term_ref_pic_set. */
	{
		GF_BitStream *bs = gf_bs_new((const u8 *)data, (u64)size, GF_BITSTREAM_READ);
		if (bs) {
			hevc->full_slice_header_parse = GF_TRUE;
			gf_hevc_parse_nalu_bs(bs, hevc, &nut, &tid, &lid);
			gf_bs_del(bs);
		}
	}

	/* Route B: feed the same bytes to the raw byte-buffer NALU parser. */
	{
		u8 *buf = (u8 *) gf_malloc(size);
		if (buf) {
			memcpy(buf, data, size);
			hevc->full_slice_header_parse = GF_TRUE;
			gf_hevc_parse_nalu(buf, (u32)size, hevc, &nut, &tid, &lid);
			gf_free(buf);
		}
	}

	/* Route C: drive the touched SEI parser directly. gf_hevc_parse_sei wraps
	   gf_hevc_vvc_parse_sei (the function the fix sits inside). Requires a
	   writable buffer since it is declared taking char*. */
	{
		char *sei_buf = (char *) gf_malloc(size + 1);
		if (sei_buf) {
			memcpy(sei_buf, data, size);
			sei_buf[size] = 0;
			gf_hevc_parse_sei(sei_buf, (u32)size, hevc);
			gf_free(sei_buf);
		}
	}

	gf_free(hevc);
	return 0;
}