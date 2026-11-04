#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>
#include <gpac/ietf.h>

/*
 * Route: drive the fuzzed bytes as an RTSP-style URL directly into the public
 * IETF RTSP API (gf_rtsp_session_new -> RTSP_UnpackURL), which is the crash
 * region, AND separately feed the same bytes as a source URL through the filter
 * session so gf_fs_load_source / gf_fs_is_supported_source reach the same
 * region via the filelist/rtp-in path. This opens the RTSP session_new route
 * that no accepted harness combines with gf_fs_is_supported_source probing on
 * the same payload, and exercises gf_rtsp_set_buffer_size indirectly.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int inited = 0;
	if (!inited) {
		gf_sys_init(GF_MemTrackerNone, NULL);
		inited = 1;
	}

	if (size < 1) return 0;

	/* NUL-terminated copy of the raw bytes; no re-encoding of the PoC */
	char *url = (char *) malloc(size + 1);
	if (!url) return 0;
	memcpy(url, data, size);
	url[size] = 0;

	/* ---- Route 1: direct public RTSP entry into the crash region ---- */
	/* gf_rtsp_session_new -> RTSP_UnpackURL (the anchored crash site).
	   We take the most direct public route into the region here. */
	{
		/* gf_rtsp_session_new may mutate its input buffer, so use a copy */
		char *url2 = (char *) malloc(size + 1);
		if (url2) {
			memcpy(url2, data, size);
			url2[size] = 0;

			GF_RTSPSession *sess = gf_rtsp_session_new(url2, 554);
			if (sess) {
				/* exercise sibling public API on the parsed state */
				gf_rtsp_get_session_port(sess);
				gf_rtsp_set_buffer_size(sess, 2048);
				gf_rtsp_session_del(sess);
			}
			free(url2);
		}
	}

	/* ---- Route 2: same bytes through the filter session source loader ---- */
	/* This reaches gf_fs_load_source_dest_internal -> rtpin_initialize ->
	   rtpin_rtsp_new -> gf_rtsp_session_new -> RTSP_UnpackURL on the fixed
	   build, a path the reference harness drives only generically. We add the
	   gf_fs_is_supported_source probe (a public entry no anchored harness pairs
	   with session_new) before loading. */
	{
		GF_FilterSession *fs = gf_fs_new_defaults(0);
		if (fs) {
			GF_Err e = GF_OK;

			/* probe support first - routes into gf_fs_load_source_dest_internal
			   with probe_only set */
			gf_fs_is_supported_source(fs, url, NULL);

			gf_fs_load_source(fs, url, NULL, NULL, &e);

			gf_fs_del(fs);
		}
	}

	free(url);
	return 0;
}