#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>
#include <gpac/avparse.h>
#include <gpac/bitstream.h>

/*
 * Route: drive the carved bytes directly through the public HEVC NAL parsing
 * API (gf_hevc_parse_nalu_bs / gf_hevc_parse_nalu / gf_hevc_parse_sei), which
 * reaches hevc_parse_short_term_ref_pic_set (SPS parse) and
 * gf_hevc_compute_ref_list (slice parse) without going through the filter
 * session. This opens a non-filter route into the touched region, and exercises
 * the under-fuzzed hevc_parse_short_term_ref_pic_set path.
 *
 * We split the input into Annex-B style NAL units on the 00 00 01 start code,
 * so the fuzzer can shape SPS + slice sequences that populate the RPS state the
 * fix touches. Then we also feed the whole blob to the generic filter session
 * (the reference-harness anchor) so the recorded PoC remains a valid seed.
 */

static void run_hevc_direct(const uint8_t *data, size_t size)
{
	HEVCState *hevc;
	size_t i, start;

	if (size < 4) return;

	hevc = (HEVCState *) gf_malloc(sizeof(HEVCState));
	if (!hevc) return;
	memset(hevc, 0, sizeof(HEVCState));

	/* ask for the full slice header parse so gf_hevc_compute_ref_list runs */
	hevc->full_slice_header_parse = GF_TRUE;

	/* scan for Annex-B start codes 00 00 01 */
	start = (size_t)-1;
	for (i = 0; i + 2 < size; i++) {
		if (data[i] == 0 && data[i+1] == 0 && data[i+2] == 1) {
			size_t nal_start = i + 3;
			/* find next start code */
			size_t j;
			size_t nal_end = size;
			for (j = nal_start; j + 2 < size; j++) {
				if (data[j] == 0 && data[j+1] == 0 && data[j+2] == 1) {
					nal_end = j;
					break;
				}
			}
			if (nal_end > nal_start) {
				u32 nal_size = (u32)(nal_end - nal_start);
				const uint8_t *nal = data + nal_start;
				u8 nut = 0, tid = 0, lid = 0;

				/* route 1: bitstream-based parse (the crash-frame caller) */
				GF_BitStream *bs = gf_bs_new((const u8 *)nal, nal_size, GF_BITSTREAM_READ);
				if (bs) {
					gf_hevc_parse_nalu_bs(bs, hevc, &nut, &tid, &lid);
					gf_bs_del(bs);
				}

				/* route 2: buffer-based parse (sibling entry point) */
				gf_hevc_parse_nalu((u8 *)nal, nal_size, hevc, &nut, &tid, &lid);

				/* route 3: SEI parse into the same state */
				gf_hevc_parse_sei((char *)nal, nal_size, hevc);
			}
			i = nal_end > nal_start ? nal_end - 1 : nal_start;
		}
	}

	/* if no start codes found, try the whole buffer as one NAL */
	if (start == (size_t)-1) {
		u8 nut = 0, tid = 0, lid = 0;
		GF_BitStream *bs = gf_bs_new((const u8 *)data, (u64)size, GF_BITSTREAM_READ);
		if (bs) {
			gf_hevc_parse_nalu_bs(bs, hevc, &nut, &tid, &lid);
			gf_bs_del(bs);
		}
		gf_hevc_parse_nalu((u8 *)data, (u32)size, hevc, &nut, &tid, &lid);
		gf_hevc_parse_sei((char *)data, (u32)size, hevc);
	}

	gf_free(hevc);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char filename[256];
	GF_Err e;

	/* New route: parse the carved bytes as HEVC NAL units directly,
	   exercising hevc_parse_short_term_ref_pic_set and gf_hevc_compute_ref_list
	   outside the filter session. */
	run_hevc_direct(data, size);

	/* Anchor: keep the reference harness bytes-to-API mapping so the recorded
	   PoC remains a valid seed into the filter-session route. */
	sprintf(filename, "/tmp/libfuzzer.%d", getpid());
	FILE *fp = fopen(filename, "wb");
	if (!fp) return 0;
	fwrite(data, 1, size, fp);
	fclose(fp);

	gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);
	GF_FilterSession *fs = gf_fs_new_defaults(0);
	if (fs) {
		gf_fs_load_source(fs, filename, NULL, NULL, &e);
		gf_fs_load_filter(fs, "inspect:deep:analyze=bs", &e);
		gf_fs_run(fs);
		gf_fs_del(fs);
	}

	unlink(filename);
	return 0;
}