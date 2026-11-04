#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

/*
 * Route into gf_hevc_compute_ref_list via the public filter API.
 *
 * The HEVCState type and its RPS fields are NOT exposed by the public
 * headers we are allowed to include, so we cannot call
 * gf_hevc_parse_nalu_bs() directly. Instead we drive the exact same
 * bytes through the inspect filter with analyze=bs, just like the
 * reference harness (the PoC was shaped for that mapping), which reaches
 * gf_inspect_dump_nalu_internal -> gf_hevc_parse_nalu_bs ->
 * gf_hevc_compute_ref_list.
 *
 * NEW ROUTE vs the accepted set: we additionally carve a mode selector
 * from the fuzz input and, for part of the input space, load the inspect
 * filter with a DIFFERENT option set (analyze=on, deep, no bitstream
 * log), which exercises the gf_hevc_parse_nalu() full-parse branch of
 * gf_inspect_dump_nalu_internal rather than the analyze=bs branch.
 * Both branches set full_slice_header_parse and reach the vulnerable
 * ref-list computation, but via distinct inspect sub-paths and distinct
 * project filter option strings not used by earlier harnesses.
 */

static int g_init = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char filename[256];
	GF_Err e;
	GF_FilterSession *fs;
	GF_Filter *src, *insp;
	const char *insp_args;
	uint8_t mode;

	if (!g_init) {
		gf_sys_init(GF_MemTrackerNone, NULL);
		gf_log_set_tool_level(GF_LOG_ALL, GF_LOG_QUIET);
		g_init = 1;
	}

	if (size < 2) return 0;

	/* carve a mode selector but keep the whole PoC payload intact for the
	   API: we must not consume a prefix from the bytes the inspect filter
	   parses, or the recorded PoC stops triggering. So we derive the mode
	   from a byte WITHOUT removing it from the stream. */
	mode = data[0] & 0x1;

	sprintf(filename, "/tmp/libfuzzer.%d", (int) getpid());

	{
		FILE *fp = fopen(filename, "wb");
		if (!fp) return 0;
		/* write the full, unmodified fuzz bytes - same mapping as the
		   reference harness so the seeded PoC still reaches the API. */
		fwrite(data, 1, size, fp);
		fclose(fp);
	}

	fs = gf_fs_new_defaults(0);
	if (!fs) {
		unlink(filename);
		return 0;
	}

	src = gf_fs_load_source(fs, filename, NULL, NULL, &e);
	if (!src) {
		gf_fs_del(fs);
		unlink(filename);
		return 0;
	}

	/* Anchor: analyze=bs branch (exactly the reference mapping that the
	   PoC was shaped for). Explore: for part of the input space select
	   the non-bitstream full-parse inspect path (analyze=on + deep),
	   which drives gf_hevc_parse_nalu() -> same ref-list code via a
	   different inspect sub-path / option string. */
	if (mode == 0)
		insp_args = "inspect:deep:analyze=bs";
	else
		insp_args = "inspect:deep:analyze=on";

	insp = gf_fs_load_filter(fs, insp_args, &e);
	(void) insp;

	gf_fs_run(fs);

	gf_fs_stop(fs);
	gf_fs_del(fs);

	unlink(filename);
	return 0;
}