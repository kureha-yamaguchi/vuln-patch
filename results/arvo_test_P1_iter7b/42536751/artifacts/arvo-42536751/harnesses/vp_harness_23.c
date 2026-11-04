#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>
#include <gpac/avparse.h>

static int g_init = 0;

/* Walk an Annex-B style buffer, feeding each NALU payload to the public
 * gf_hevc_parse_nalu_bs() API with full_slice_header_parse enabled, which is
 * precisely the path gf_inspect_dump_nalu_internal takes before it reaches
 * gf_hevc_compute_ref_list. This is a NEW ROUTE: it calls the public
 * bitstream HEVC parser directly rather than only through the filter session. */
static void run_hevc_annexb(const uint8_t *buf, size_t len)
{
	HEVCState *hevc;
	size_t i = 0;

	if (len < 4) return;

	hevc = (HEVCState *) gf_malloc(sizeof(HEVCState));
	if (!hevc) return;
	memset(hevc, 0, sizeof(HEVCState));

	/* scan for start codes 00 00 01 / 00 00 00 01 and parse each NALU */
	while (i + 3 < len) {
		size_t sc = 0, start, end;
		/* find start code */
		if (buf[i] == 0 && buf[i+1] == 0 && buf[i+2] == 1) {
			sc = 3;
		} else if (i + 4 < len && buf[i] == 0 && buf[i+1] == 0 && buf[i+2] == 0 && buf[i+3] == 1) {
			sc = 4;
		} else {
			i++;
			continue;
		}
		start = i + sc;
		/* find next start code */
		end = start;
		while (end + 2 < len) {
			if (buf[end] == 0 && buf[end+1] == 0 && buf[end+2] == 1)
				break;
			end++;
		}
		if (end + 2 >= len)
			end = len;

		if (end > start) {
			u32 nal_size = (u32)(end - start);
			if (nal_size >= 2) {
				GF_BitStream *bs = gf_bs_new(buf + start, nal_size, GF_BITSTREAM_READ);
				if (bs) {
					u8 nut = 0, tid = 0, lid = 0;
					/* enable the ref-list computation path - the exact flag
					 * gf_inspect_dump_nalu_internal sets before parsing */
					hevc->full_slice_header_parse = GF_TRUE;
					gf_hevc_parse_nalu_bs(bs, hevc, &nut, &tid, &lid);
					gf_bs_del(bs);
				}
			}
		}
		i = end;
	}

	gf_free(hevc);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char filename[256];
	GF_Err e;
	GF_FilterSession *fs;

	if (!g_init) {
		gf_sys_init(GF_MemTrackerNone, NULL);
		gf_log_set_tool_level(GF_LOG_ALL, GF_LOG_QUIET);
		g_init = 1;
	}

	if (size == 0) return 0;

	/* ----- NEW ROUTE: direct public HEVC NALU-bitstream parser ------------
	 * Drive the same bytes through gf_hevc_parse_nalu_bs() directly, treating
	 * the fuzz input as an Annex-B elementary stream. This exercises the
	 * vulnerable gf_hevc_compute_ref_list loops via a path no accepted
	 * harness currently calls directly, and runs BEFORE the anchored
	 * filter-session route so the fixed build still explores it. */
	run_hevc_annexb(data, size);

	/* ----- ANCHOR: same bytes-to-API mapping as the reference harness -----
	 * feed (data,size) as the raw track bytes to the inspect analyze-bs path,
	 * which reaches gf_inspect_dump_nalu_internal -> gf_hevc_parse_nalu_bs. */
	sprintf(filename, "/tmp/libfuzzer.%d", (int) getpid());
	{
		FILE *fp = fopen(filename, "wb");
		if (fp) {
			fwrite(data, 1, size, fp);
			fclose(fp);

			fs = gf_fs_new_defaults(0);
			if (fs) {
				gf_fs_load_source(fs, filename, NULL, NULL, &e);
				gf_fs_load_filter(fs, "inspect:deep:analyze=bs", &e);
				gf_fs_run(fs);
				gf_fs_del(fs);
			}
			unlink(filename);
		}
	}

	return 0;
}