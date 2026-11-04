#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <config.h>

#include <glib.h>

#include <epan/epan.h>
#include <epan/packet.h>
#include <epan/tvbuff.h>
#include <epan/proto.h>
#include <epan/prefs.h>
#include <epan/epan_dissect.h>
#include <epan/timestamp.h>

#include <wsutil/filesystem.h>
#include <wsutil/privileges.h>
#include <wsutil/report_message.h>
#include <wsutil/wslog.h>

#include <wiretap/wtap.h>

/* ---- minimal report routine stubs (never called in practice) ---- */
static void
fuzz_vcommandline_error(const char *fmt, va_list ap)
{
	(void)fmt; (void)ap;
}

static const nstime_t *
fuzz_get_frame_ts(struct packet_provider_data *prov _U_, guint32 frame_num _U_)
{
	static nstime_t empty;
	return &empty;
}

static epan_t *
fuzz_epan_new(void)
{
	static const struct packet_provider_funcs funcs = {
		fuzz_get_frame_ts,
		NULL,
		NULL,
		NULL
	};
	return epan_new(NULL, &funcs);
}

static gboolean           g_inited = FALSE;
static dissector_table_t  g_media_table = NULL;

static void
real_init(void)
{
	char *configuration_init_error;
	e_prefs *prefs_p;

	/* Required BEFORE configuration_init(): otherwise
	 * started_with_special_privs() fatal-asserts. */
	init_process_policies();
	relinquish_special_privs_perm();

	/* Logging: send everything to stderr, no fatal domain. */
	ws_log_init("fuzzshark", NULL);

	configuration_init_error = configuration_init("fuzzshark", NULL);
	g_free(configuration_init_error);

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	if (!epan_init(NULL, NULL, FALSE)) {
		/* Can't do much else; leave uninitialised. */
		return;
	}

	prefs_p = epan_load_settings();
	(void)prefs_p;
	prefs_apply_all();

	g_media_table = find_dissector_table("media_type");
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!g_inited) {
		real_init();
		g_inited = TRUE;
	}

	if (g_media_table == NULL)
		return 0;
	if (size < 1)
		return 0;

	/*
	 * Carve a media-type string from the first bytes (up to a NUL or a
	 * small cap), and use the rest as the body that becomes the tvb.
	 * This lets the fuzzer pick which media dissector (json, text,
	 * urlencoded, ...) handles the UTF-8 decode so tvb_get_utf_8_string
	 * is exercised on a packet-controlled length / trailing lead byte.
	 *
	 * We DO NOT clamp the trailing bytes: a body ending in 0xc2..0xf4
	 * with no continuation byte is exactly the sibling we want.
	 */
	size_t nl = 0;
	while (nl < size && nl < 48 && data[nl] != '\n')
		nl++;

	char *mtype = (char *)malloc(nl + 1);
	if (mtype == NULL)
		return 0;
	memcpy(mtype, data, nl);
	mtype[nl] = '\0';
	/* strip any embedded NULs by truncating at first NUL */
	mtype[strcspn(mtype, "\0")] = '\0';

	size_t body_off = (nl < size) ? nl + 1 : size;
	const uint8_t *body = data + body_off;
	int body_len = (int)(size - body_off);
	if (body_len < 0)
		body_len = 0;

	/* Build the epan dissection scaffold. */
	epan_t *session = fuzz_epan_new();
	if (session == NULL) {
		free(mtype);
		return 0;
	}

	epan_dissect_t *edt = epan_dissect_new(session, TRUE, TRUE);
	if (edt == NULL) {
		epan_free(session);
		free(mtype);
		return 0;
	}

	/* Create a tvb over the body bytes. */
	tvbuff_t *tvb = tvb_new_real_data(body, (guint)body_len, (gint)body_len);
	if (tvb == NULL) {
		epan_dissect_free(edt);
		epan_free(session);
		free(mtype);
		return 0;
	}

	/* Minimal frame_data so pinfo is sane. */
	frame_data fd;
	memset(&fd, 0, sizeof(fd));
	fd.num = 1;

	edt->pi.epan = session;
	edt->pi.fd = &fd;
	edt->pi.num = 1;
	edt->pi.layers = wmem_list_new(edt->pi.pool);
	edt->tvb = tvb;

	add_new_data_source(&edt->pi, tvb, "Fuzz Data");

	/*
	 * Route directly into the media_type string table. pinfo->match_string
	 * is set by dissector_try_string, which is what media dissectors read.
	 * This reaches dissect_* -> tvb_get_utf_8_string (and for urlencoded,
	 * dissect_form_urlencoded -> get_utf_8_string) along the same helper
	 * family as the original crash, but through the media_type entry.
	 */
	dissector_try_string(g_media_table, mtype, tvb, &edt->pi, edt->tree, NULL);

	/* Teardown: edt owns the tvb (added as data source) via its pool. */
	epan_dissect_free(edt);
	epan_free(session);
	free(mtype);

	return 0;
}