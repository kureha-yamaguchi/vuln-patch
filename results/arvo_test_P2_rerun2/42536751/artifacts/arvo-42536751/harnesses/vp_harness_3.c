#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>
#include <gpac/avparse.h>

/* Walk Annex-B style start codes to find NAL unit boundaries. */
static u32 find_next_start(const u8 *buf, u32 size, u32 pos, u32 *sc_len)
{
	u32 i;
	for (i = pos; i + 3 < size; i++) {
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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char filename[256];
	GF_Err e;

	if (size < 8) return 0;

	/* ---- Route A: drive the same PoC bytes directly into the HEVC NAL parser,
	   which internally calls hevc_parse_short_term_ref_pic_set (touched),
	   gf_hevc_parse_nalu_bs and gf_hevc_compute_ref_list (crash frames),
	   and gf_hevc_vvc_parse_sei via gf_hevc_parse_sei. This is a route no
	   accepted harness takes (it uses the filter-session path only). ---- */
	{
		HEVCState *hevc = (HEVCState *) gf_malloc(sizeof(HEVCState));
		if (hevc) {
			memset(hevc, 0, sizeof(HEVCState));

			u32 pos = 0;
			u32 sc_len = 0;
			/* locate first start code */
			u32 start = find_next_start((const u8 *)data, (u32)size, 0, &sc_len);

			while (start < (u32)size) {
				u32 nal_start = start + sc_len;
				u32 sc_len2 = 0;
				u32 next = find_next_start((const u8 *)data, (u32)size, nal_start, &sc_len2);
				u32 nal_size = next - nal_start;

				if (nal_size >= 2 && nal_size < (u32)size) {
					u8 nut = 0, tid = 0, lid = 0;

					/* full slice header parse path: this is what drives
					   gf_hevc_compute_ref_list in the inspect flow */
					hevc->full_slice_header_parse = GF_TRUE;

					/* direct buffer parse */
					gf_hevc_parse_nalu((u8 *)(data + nal_start), nal_size, hevc,
						&nut, &tid, &lid);

					/* bitstream-based parse (crash frame gf_hevc_parse_nalu_bs) */
					{
						GF_BitStream *bs = gf_bs_new((const u8 *)(data + nal_start),
							nal_size, GF_BITSTREAM_READ);
						if (bs) {
							hevc->full_slice_header_parse = GF_TRUE;
							gf_hevc_parse_nalu_bs(bs, hevc, &nut, &tid, &lid);
							gf_bs_del(bs);
						}
					}

					/* SEI parse path -> gf_hevc_vvc_parse_sei (touched) */
					{
						char *copy = (char *) gf_malloc(nal_size + 1);
						if (copy) {
							memcpy(copy, data + nal_start, nal_size);
							copy[nal_size] = 0;
							gf_hevc_parse_sei(copy, nal_size, hevc);
							gf_free(copy);
						}
					}
				}

				if (next >= (u32)size) break;
				start = next;
				sc_len = sc_len2;
			}

			gf_free(hevc);
		}
	}

	/* ---- Route B (anchor): replay the exact PoC bytes through the project's
	   own filter-session inspect path, same bytes-to-API mapping as the
	   reference harness, so the recorded PoC remains a valid seed. ---- */
	sprintf(filename, "/tmp/libfuzzer.%d", getpid());
	{
		FILE *fp = fopen(filename, "wb");
		if (!fp) return 0;
		fwrite(data, size, 1, fp);
		fclose(fp);
	}

	gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);

	GF_FilterSession *fs = gf_fs_new_defaults(0);
	if (fs) {
		GF_Filter *src = gf_fs_load_source(fs, filename, NULL, NULL, &e);
		GF_Filter *insp = gf_fs_load_filter(fs, "inspect:deep:analyze=bs", &e);
		(void) src;
		(void) insp;
		gf_fs_run(fs);
		gf_fs_del(fs);
	}

	unlink(filename);
	return 0;
}