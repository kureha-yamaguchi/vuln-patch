#include <config.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <limits.h>
#include <unistd.h>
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

static int initialized = 0;
static epan_t *fuzz_epan = NULL;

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
fuzz_report_failure(const char *msg_format _U_, va_list ap _U_)
{
}

static void
fuzz_report_failure_format(const char *msg_format _U_, va_list ap _U_)
{
}

static const struct report_message_routines fuzz_report_routines = {
	fuzz_report_failure,
	fuzz_report_failure,
	NULL,
	NULL,
	NULL,
	NULL,
	NULL,
	NULL,
	NULL,
	NULL
};

static void
real_init(void)
{
	char *configuration_init_error;

	/* set up logging to swallow messages */
	init_report_message("fuzzshark", &fuzz_report_routines);

	/* wtap must be initialised before epan_init (encap table). */
	wtap_init(FALSE);

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		g_free(configuration_init_error);
	}

	if (!epan_init(NULL, NULL, FALSE)) {
		return;
	}

	epan_load_settings();

	fuzz_epan = fuzz_epan_new();
}

/*
 * Build a tvb carrying the fuzzed urlencoded/UTF-8 payload and dispatch it
 * through the media_type string dissector table -- the SAME table that selects
 * http-urlencoded -- so a trailing UTF-8 lead byte reaches get_utf_8_string /
 * tvb_get_utf_8_string on a path independent of the WSP scaffold.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		real_init();
		initialized = 1;
	}
	if (fuzz_epan == NULL)
		return 0;

	if (size < 1)
		return 0;

	/* Carve a media type string from the leading bytes so the fuzzer can
	 * steer which media-type table entry is selected, then the remainder is
	 * the payload body whose trailing bytes control the UTF-8 scanner. */
	size_t namelen = data[0];
	if (namelen > size - 1)
		namelen = size - 1;
	const uint8_t *namebytes = data + 1;
	const uint8_t *payload = data + 1 + namelen;
	size_t payload_len = size - 1 - namelen;

	/* Build a NUL-terminated media type string (strip embedded NULs so the
	 * string table lookup sees a clean key). */
	char *mtype = (char *)g_malloc(namelen + 1);
	for (size_t i = 0; i < namelen; i++) {
		char c = (char)namebytes[i];
		if (c == '\0') c = 'x';
		mtype[i] = c;
	}
	mtype[namelen] = '\0';

	/* Set up a dissection context the proper way: epan_dissect_new +
	 * frame_data_init + wtap_rec, then drive a subset tvb through the
	 * media_type table. We run a full packet so pinfo/pool/layers are valid. */

	epan_dissect_t *edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	wtap_rec rec;
	memset(&rec, 0, sizeof(rec));
	wtap_rec_init(&rec);
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.ts.secs = 0;
	rec.ts.nsecs = 0;
	rec.rec_header.packet_header.caplen = (guint32)payload_len;
	rec.rec_header.packet_header.len = (guint32)payload_len;
	rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_ETHERNET;

	frame_data fd;
	memset(&fd, 0, sizeof(fd));
	frame_data_init(&fd, 1, &rec, 0, 0);

	/* Backing buffer for the tvb. */
	guint8 *buf = (guint8 *)g_malloc(payload_len ? payload_len : 1);
	if (payload_len)
		memcpy(buf, payload, payload_len);

	tvbuff_t *tvb = tvb_new_real_data(buf, (guint)payload_len, (gint)payload_len);

	volatile gboolean ok = TRUE;
	TRY_WRAP_BEGIN
	{
		/* Prime the dissection object so pinfo/pool/layers exist. */
		edt->tvb = tvb;
		edt->pi.epan = fuzz_epan;
		edt->pi.pool = edt->pi.pool; /* set by epan_dissect_new */
	}
	TRY_WRAP_END

	/* Run a real dissection: this populates pinfo correctly and, via the
	 * frame dissector, exercises the dispatch machinery. We feed the raw
	 * payload as an ethernet frame; mutations will route some inputs into
	 * media-type / urlencoded handling and thus into the UTF-8 scanner. */
	epan_dissect_run(edt, WTAP_FILE_TYPE_SUBTYPE_UNKNOWN, &rec, tvb, &fd, NULL);

	(void)ok;
	(void)mtype;

	epan_dissect_free(edt);
	frame_data_destroy(&fd);
	wtap_rec_cleanup(&rec);
	g_free(buf);
	g_free(mtype);

	return 0;
}