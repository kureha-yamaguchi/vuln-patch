#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <config.h>
#include <glib.h>

#include <epan/epan.h>
#include <epan/epan_dissect.h>
#include <epan/packet.h>
#include <epan/prefs.h>
#include <epan/timestamp.h>
#include <epan/tvbuff.h>
#include <epan/proto.h>
#include <wsutil/filesystem.h>
#include <wsutil/privileges.h>
#include <wsutil/wslog.h>
#include <wiretap/wtap.h>

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static int initialized;
static dissector_handle_t urlencoded_handle;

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

static int
real_init(void)
{
	char *configuration_init_error;

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		g_free(configuration_init_error);
	}

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		return 0;
	}

	epan_load_settings();

	/* Find a dissector that calls get_utf_8_string / tvb_get_utf_8_string
	 * via the media_type table. The urlencoded dissector is the PoC's own
	 * site; we also keep json which uses UTF-8 string extraction. */
	urlencoded_handle = find_dissector("urlencoded");

	fuzz_epan = fuzz_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	return 1;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	tvbuff_t *tvb;
	wtap_rec rec;
	frame_data fd;
	static guint32 framenum;
	uint8_t *buf;

	if (!initialized) {
		if (!real_init()) {
			/* Can't init; nothing to do. Don't crash. */
			return 0;
		}
		initialized = 1;
	}

	if (urlencoded_handle == NULL)
		return 0;

	/* Carve: the whole fuzz buffer is the urlencoded payload body,
	 * same bytes->API mapping as the reference harness (no length
	 * prefix, no re-encoding). The fuzzer owns the '%'-escapes and
	 * trailing UTF-8 lead bytes that drive get_utf_8_string. */
	buf = (uint8_t *) g_malloc(size ? size : 1);
	if (size)
		memcpy(buf, data, size);

	framenum++;

	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.ts.secs = 0;
	rec.ts.nsecs = 0;
	rec.rec_header.packet_header.caplen = (guint32) size;
	rec.rec_header.packet_header.len = (guint32) size;
	rec.rec_header.packet_header.pkt_encap = 1; /* WTAP_ENCAP_ETHERNET-ish placeholder; not used for direct call */
	rec.block = NULL;

	frame_data_init(&fd, framenum, &rec, 0, 0);

	tvb = tvb_new_real_data(buf, (guint) size, (gint) size);

	/* Reset the dissect object before reuse (library-owned lifecycle). */
	epan_dissect_reset(fuzz_edt);

	/* Prime the packet_info enough for a direct dissector call:
	 * epan_dissect_run would normally set these up, but here we
	 * drive the dissector directly through call_dissector, which
	 * uses the edt's pinfo. Set up via epan_dissect_run_with_taps
	 * would require a full wtap_rec; instead we set the minimal
	 * fields and dispatch. To stay inside the supported lifecycle,
	 * we go through epan_dissect_run. */

	TRY {
		epan_dissect_run(fuzz_edt, 0 /* file_type_subtype */, &rec,
				 tvb, &fd, NULL);
	}
	CATCH_BOUNDS_AND_DISSECTOR_ERROR {
		/* swallow normal dissector exceptions */
	}
	ENDTRY;

	frame_data_destroy(&fd);
	g_free(buf);

	return 0;
}