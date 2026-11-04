#include <stdio.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>
#include <gpac/avparse.h>

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/*
 * Root cause under study: gf_hevc_compute_ref_list() in av_parsers.c reads
 * rps->used_by_curr_pic[i] / rps->delta_poc[i] and indexes ref_pocs_l0[idx]
 * with loop bounds (num_negative_pics + num_positive_pics, num_ref_idx_lX_active)
 * taken from attacker-controlled slice/SPS data, with no bound check against the
 * fixed-size stack arrays. The reference harness reaches this only through the
 * inspect filter (file -> source -> inspect:analyze=bs -> gf_hevc_parse_nalu_bs).
 *
 * This harness opens a DIFFERENT route to the same region: it drives the raw
 * fuzz bytes directly through the public HEVC parsing API
 * (gf_hevc_read_vps/sps/pps + gf_hevc_parse_nalu_bs with full_slice_header_parse)
 * by walking Annex-B start codes itself, so gf_hevc_compute_ref_list is reached
 * without the filter session. It also keeps the original file-session route as
 * an anchor so the recorded PoC remains a valid seed.
 */

static u32 find_next_start(const u8 *buf, u32 size, u32 start, u32 *sc_len)
{
	u32 i;
	for (i = start; i + 3 < size; i++) {
		if (buf[i] == 0 && buf[i+1] == 0 && buf[i+2] == 1) {
			*sc_len = 3;
			return i;
		}
		if (i + 4 < size && buf[i] == 0 && buf[i+1] == 0 && buf[i+2] == 0 && buf[i+3] == 1) {
			*sc_len = 4;
			return i;
		}
	}
	return size;
}

static void run_direct_hevc(const u8 *data, size_t size)
{
	if (size < 6) return;

	HEVCState *hevc = (HEVCState *) gf_malloc(sizeof(HEVCState));
	if (!hevc) return;
	memset(hevc, 0, sizeof(HEVCState));

	u32 pos = 0;
	u32 sc_len = 0;
	/* locate first start code */
	u32 first = find_next_start(data, (u32) size, 0, &sc_len);
	if (first >= size) {
		gf_free(hevc);
		return;
	}
	pos = first + sc_len;

	while (pos < size) {
		u32 next_sc_len = 0;
		u32 next = find_next_start(data, (u32) size, pos, &next_sc_len);
		u32 nal_size = next - pos;
		const u8 *nal_ptr = data + pos;

		if (nal_size >= 2) {
			/* nal_unit_type for HEVC: bits 1..6 of first byte */
			u8 nut = (nal_ptr[0] >> 1) & 0x3F;

			switch (nut) {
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

			/* Drive the slice path with full slice header parse enabled so
			 * gf_hevc_compute_ref_list is exercised directly. */
			GF_BitStream *bs = gf_bs_new(nal_ptr, nal_size, GF_BITSTREAM_READ);
			if (bs) {
				u8 pnut = 0, tid = 0, lid = 0;
				hevc->full_slice_header_parse = GF_TRUE;
				gf_hevc_parse_nalu_bs(bs, hevc, &pnut, &tid, &lid);
				gf_bs_del(bs);
			}
		}

		if (next >= size) break;
		pos = next + next_sc_len;
	}

	gf_free(hevc);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	/* NEW ROUTE: parse the raw bytes directly through the public HEVC API,
	 * reaching gf_hevc_compute_ref_list without the inspect filter session. */
	run_direct_hevc(data, size);

	/* ANCHOR: keep the original file-session route so the recorded PoC still
	 * flows through inspect:analyze=bs -> gf_hevc_parse_nalu_bs. */
	char filename[256];
	GF_Err e;
	sprintf(filename, "/tmp/libfuzzer.%d", getpid());

	FILE *fp = fopen(filename, "wb");
	if (!fp) return 0;
	fwrite(data, size, 1, fp);
	fclose(fp);

	gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);
	GF_FilterSession *fs = gf_fs_new_defaults(0);
	if (fs) {
		GF_Filter *src = gf_fs_load_source(fs, filename, NULL, NULL, &e);
		GF_Filter *insp = gf_fs_load_filter(fs, "inspect:deep:analyze=bs", &e);
		(void) src;
		(void) insp;
		gf_fs_run(fs);
		/* sibling public entry point not used by other harnesses on this route */
		gf_fs_stop(fs);
		gf_fs_del(fs);
	}

	unlink(filename);
	return 0;
}