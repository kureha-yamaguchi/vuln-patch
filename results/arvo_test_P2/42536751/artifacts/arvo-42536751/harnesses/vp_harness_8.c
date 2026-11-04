#include <stdio.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/*
 * Sibling-route harness.
 *
 * The reference harness drives the recorded PoC through
 *   inspect:deep:analyze=bs
 * which reaches gf_inspect_dump_nalu_internal's full_bs_dump branch and calls
 * gf_hevc_parse_nalu_bs() -> gf_hevc_compute_ref_list().
 *
 * This harness keeps the exact same bytes-to-API mapping (write the fuzz input
 * verbatim to a temp file and let gf_fs_load_source demux it), but drives the
 * data through a DIFFERENT inspect configuration:
 *
 *   inspect:deep:analyze=on:allp   (full parse, NOT bitstream analyze)
 *
 * In gf_inspect_dump_nalu_internal this takes the "full_parse" path
 * (full_bs_dump==0), so it calls gf_hevc_parse_nalu() (the buffer entry point)
 * rather than gf_hevc_parse_nalu_bs(). With full_slice_header_parse set via the
 * full parse mode, slice headers are parsed and gf_hevc_compute_ref_list() is
 * still reached -- but through a different entry function and option path than
 * any accepted harness.
 *
 * It also exercises gf_fs_stop() (not previously part of this route's active
 * use before gf_fs_del) to force session teardown along a different code path.
 */

static void run_with_inspect_args(const char *filename, const char *insp_args)
{
	GF_Err e;
	GF_FilterSession *fs = gf_fs_new_defaults(0);
	if (!fs) return;

	GF_Filter *src = gf_fs_load_source(fs, filename, NULL, NULL, &e);
	(void) src;
	GF_Filter *insp = gf_fs_load_filter(fs, insp_args, &e);
	(void) insp;

	gf_fs_run(fs);
	/* new route: explicit stop before delete, drives gf_fs_stop -> thread_proc */
	gf_fs_stop(fs);
	gf_fs_del(fs);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char filename[256];
	sprintf(filename, "/tmp/libfuzzer.%d", (int) getpid());

	FILE *fp = fopen(filename, "wb");
	if (!fp) return 0;
	if (size) fwrite(data, 1, size, fp);
	fclose(fp);

	gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);

	/*
	 * Primary (anchored) route variant: full parse mode, no bitstream analyze.
	 * Reaches gf_inspect_dump_nalu_internal -> gf_hevc_parse_nalu ->
	 * gf_hevc_compute_ref_list via a different entry function than the
	 * reference harness's analyze=bs path.
	 */
	run_with_inspect_args(filename, "inspect:deep:analyze=on:allp");

	unlink(filename);
	return 0;
}