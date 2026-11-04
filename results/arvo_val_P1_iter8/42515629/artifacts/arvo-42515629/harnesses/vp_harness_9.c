#include <config.h>

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <limits.h>

#include <glib.h>

#include <epan/epan.h>

#include <ui/cmdarg_err.h>
#include <ui/failure_message.h>
#include <wsutil/filesystem.h>
#include <wsutil/privileges.h>
#include <wsutil/report_message.h>
#include <wsutil/wslog.h>
#include <ui/version_info.h>

#include <wiretap/wtap.h>

#include <epan/color_filters.h>
#include <epan/timestamp.h>
#include <epan/prefs.h>
#include <epan/column.h>
#include <epan/column-info.h>
#include <epan/print.h>
#include <epan/epan_dissect.h>
#include <epan/disabled_protos.h>
#include <epan/packet.h>
#include <epan/tvbuff.h>
#include <epan/frame_data.h>

#include <wsutil/plugins.h>

#include "FuzzerInterface.h"

#include <stdint.h>
#include <stddef.h>

static int g_initialized = 0;
static epan_t *g_epan = NULL;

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

static void
real_init(void)
{
	init_process_policies();

	/* wiretap must be initialized before epan_init, as stock fuzzshark does */
	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		/* If epan init fails, we cannot proceed. */
		fprintf(stderr, "epan_init failed\n");
		_exit(0);
	}

	epan_load_settings();

	prefs_apply_all();

	g_epan = fuzz_epan_new();
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!g_initialized) {
		real_init();
		g_initialized = 1;
	}

	if (g_epan == NULL)
		return 0;

	if (size < 2)
		return 0;

	/*
	 * ANCHOR + EXPLORE (H2: tvb_get_utf_8_string via a media-type string dispatch).
	 *
	 * Carve a small "key length" from the first byte, use the next
	 * carved bytes as a media-type string key for the "media_type"
	 * dissector table, and hand the rest of the input to the selected
	 * dissector as the payload tvb. http-urlencoded, json and other
	 * text dissectors registered on this table call get_utf_8_string /
	 * tvb_get_utf_8_string with lengths derived from the tvb, which is
	 * the sibling site we want to drive.
	 *
	 * The fuzzer owns:
	 *   - the key bytes (which media subtype / which decoder),
	 *   - the entire payload body (the string bytes and their trailing
	 *     UTF-8 lead bytes near the end of the buffer).
	 */

	guint keylen = data[0];
	const uint8_t *p = data + 1;
	size_t remain = size - 1;

	if (keylen > remain)
		keylen = (guint)remain;
	if (keylen > 64)
		keylen = 64;

	char keybuf[65];
	memcpy(keybuf, p, keylen);
	keybuf[keylen] = '\0';

	/* Sanitize: the dissector-table key must be a plain C string.
	 * Replace embedded NULs and non-token bytes with '/' or lowercase
	 * letters so the key is still fuzzer-controlled but routable. */
	for (guint i = 0; i < keylen; i++) {
		unsigned char c = (unsigned char)keybuf[i];
		if (c == '\0')
			keybuf[i] = '/';
	}

	const uint8_t *payload = p + keylen;
	size_t payload_len = remain - keylen;

	/* Need a dissection context. Build it fully via epan_dissect, with a
	 * properly-initialized frame_data and wtap_rec so the epan lifecycle
	 * contract is respected. */

	dissector_table_t media_table = find_dissector_table("media_type");
	if (media_table == NULL)
		return 0;

	/* Build a minimal valid wtap_rec for a packet record. */
	wtap_rec rec;
	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.rec_header.packet_header.caplen = (guint32)payload_len;
	rec.rec_header.packet_header.len = (guint32)payload_len;
	rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_NONE;

	frame_data fd;
	memset(&fd, 0, sizeof(fd));
	frame_data_init(&fd, 1, &rec, 0, 0);

	epan_dissect_t *edt = epan_dissect_new(g_epan, TRUE, TRUE);
	if (edt == NULL)
		return 0;

	/* Prime the dissection object the same way the real flow does. */
	epan_dissect_prime_with_dfilter(edt, NULL);

	/* Create the payload tvb owned by edt's packet scope.
	 * tvb_new_real_data + set_free_cb keeps the backing buffer valid for
	 * the duration of dissection; edt owns teardown via reset. */
	tvbuff_t *tvb = NULL;
	guint8 *buf = NULL;
	if (payload_len > 0) {
		buf = (guint8 *)g_malloc(payload_len);
		memcpy(buf, payload, payload_len);
	} else {
		buf = (guint8 *)g_malloc(1);
		buf[0] = 0;
	}

	tvb = tvb_new_real_data(buf, (guint)payload_len, (guint)payload_len);
	if (tvb == NULL) {
		g_free(buf);
		epan_dissect_free(edt);
		return 0;
	}
	tvb_set_free_cb(tvb, g_free);

	/* Set up pinfo minimally through the epan_dissect object. */
	edt->pi.epan = g_epan;
	edt->pi.fd = &fd;
	edt->pi.rec = &rec;
	edt->pi.num = fd.num;
	edt->pi.pseudo_header = &rec.rec_header.packet_header.pseudo_header;
	edt->pi.current_proto = "fuzz";
	edt->pi.layers = wmem_list_new(edt->pi.pool);
	edt->tvb = tvb;

	add_new_data_source(&edt->pi, tvb, "fuzz payload");

	/* Drive the sibling route: dispatch into the media-type table with
	 * the fuzzer-controlled key. This reaches dissect_form_urlencoded,
	 * dissect_json, and other text dissectors, which call
	 * tvb_get_utf_8_string / get_utf_8_string with tvb-derived lengths. */
	dissector_try_string(media_table, keybuf, tvb, &edt->pi, edt->tree, NULL);

	/* edt owns the tvb (registered as data source) and the packet scope;
	 * epan_dissect_free performs the proper teardown. Do NOT free tvb or
	 * buf ourselves. */
	epan_dissect_free(edt);

	return 0;
}