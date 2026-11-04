#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

static int g_init = 0;

/* Build an rtsp URL with a caller-controlled (possibly over-long) scheme,
   exactly the field RTSP_UnpackURL copies into char schema[10] unbounded. */
static char *build_rtsp_url(const uint8_t *data, size_t size)
{
	/* carve: first bytes become the scheme text before the first ':' */
	size_t scheme_len = size;
	/* keep it bounded to something sane but WELL beyond sizeof(schema)==10,
	   and let the fuzzer drive the actual length via `size` */
	if (scheme_len > 900) scheme_len = 900;

	/* total: scheme + "://aaaa/svc" tail */
	char *url = (char *) malloc(scheme_len + 64);
	if (!url) return NULL;

	size_t pos = 0;
	for (size_t i = 0; i < scheme_len; i++) {
		char c = (char) data[i];
		/* avoid ':' '/' '?' and NUL inside the scheme so the first ':'
		   appears only where we place it below (so the scheme copy loop
		   in RTSP_UnpackURL runs over the whole fuzz-controlled run) */
		if (c == 0 || c == ':' || c == '/' || c == '?' || c == '@' || c == '#' || c == ' ')
			c = 'a';
		url[pos++] = c;
	}
	/* classic RTSP tail so stricmp(schema,...) branches are reachable and
	   the URL is otherwise well-formed */
	memcpy(url + pos, "://host/svc", 11);
	pos += 11;
	url[pos] = 0;
	return url;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size < 1) return 0;

	if (!g_init) {
		gf_sys_init(GF_MEMORY_NONE, NULL);
		g_init = 1;
	}

	char *url = build_rtsp_url(data, size);
	if (!url) return 0;

	GF_Err e;
	GF_FilterSession *fs = gf_fs_new_defaults(0);
	if (!fs) { free(url); return 0; }

	/* NEW ROUTE 1: out_rtsp server/output filter as container.
	   rtspout_load_media_service calls gf_filter_connect_source(filter,...)
	   with a client-supplied src_url; we stand in for that by loading the
	   rtspout filter and then driving gf_filter_connect_source on it with
	   the over-long-scheme URL. This exercises the H7 server-side container
	   object feeding the same unbounded schema[] copy. */
	GF_Filter *rtspout = gf_fs_load_filter(fs, "rtspout", &e);
	if (rtspout) {
		GF_Err ce = GF_OK;
		/* inherit_args GF_FALSE mirrors rtspout_load_media_service's call */
		gf_filter_connect_source(rtspout, url, NULL, GF_FALSE, &ce);
	}

	/* NEW ROUTE 2: gf_fs_is_supported_source (not yet exercised) funnels the
	   same URL into gf_fs_load_source_dest_internal -> RTSP source filter path,
	   a distinct public front door into the region. Driven before any blocking
	   run so that on a fixed build the whole harness proceeds. */
	gf_fs_is_supported_source(fs, url, NULL);

	/* NEW ROUTE 3: also try the generic source load so that, if the rtspout
	   filter isn't registered in this build config, we still reach the
	   in_rtp / rtsp source path with the same bytes. */
	gf_fs_load_source(fs, url, NULL, NULL, &e);

	/* drive the session so the connect task actually runs and reaches
	   RTSP_UnpackURL through the filter graph */
	gf_fs_run(fs);

	gf_fs_del(fs);
	free(url);
	return 0;
}