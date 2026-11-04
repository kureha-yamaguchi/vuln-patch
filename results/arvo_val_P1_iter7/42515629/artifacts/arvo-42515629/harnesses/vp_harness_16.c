#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <config.h>

#include <glib.h>

#include <epan/epan.h>
#include <epan/packet.h>
#include <epan/epan_dissect.h>
#include <epan/prefs.h>
#include <epan/timestamp.h>
#include <epan/frame_data.h>
#include <epan/tvbuff.h>

#include <wsutil/privileges.h>
#include <wsutil/filesystem.h>
#include <wsutil/wslog.h>
#include <wsutil/report_message.h>
#include <ui/failure_message.h>

#include <wiretap/wtap.h>

static epan_t *fuzz_epan;
static dissector_handle_t wsp_handle;
static int initialized = 0;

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

	static const struct report_message_routines fuzzshark_report_routines = {
		failure_message,
		failure_message,
		open_failure_message,
		read_failure_message,
		write_failure_message,
		cfile_open_failure_message,
		cfile_dump_open_failure_message,
		cfile_read_failure_message,
		cfile_write_failure_message,
		cfile_close_failure_message
	};

	/* Order matters: privileges first, then filesystem config. */
	init_process_policies();

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		g_free(configuration_init_error);
	}

	init_report_message("fuzzshark", &fuzzshark_report_routines);

	/* wiretap must be initialised before epan registers protocols that
	 * query the wtap encapsulation tables. */
	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		return 0;
	}

	epan_load_settings();

	/* Apply default prefs. */
	prefs_apply_all();

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	/* Find the WSP UDP dissector; it routes to the media_type / urlencoded
	 * table that reaches get_utf_8_string, matching the PoC path. */
	wsp_handle = find_dissector("wsp_fromudp");
	if (wsp_handle == NULL) {
		wsp_handle = find_dissector("wsp-udp");
	}
	if (wsp_handle == NULL) {
		wsp_handle = find_dissector("wsp");
	}

	return 1;
}

static void
run_through_handle(dissector_handle_t handle, const uint8_t *buf, size_t len)
{
	wtap_rec rec;
	frame_data fdata;
	epan_dissect_t *edt;
	tvbuff_t *tvb;

	if (handle == NULL)
		return;

	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.ts.secs = 0;
	rec.ts.nsecs = 0;
	rec.rec_header.packet_header.caplen = (guint32)len;
	rec.rec_header.packet_header.len = (guint32)len;
	rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_USER0;

	memset(&fdata, 0, sizeof(fdata));
	fdata.num = 1;
	fdata.pkt_len = (guint32)len;
	fdata.cap_len = (guint32)len;
	fdata.cum_bytes = (guint32)len;
	fdata.file_off = 0;
	fdata.subnum = 0;
	fdata.has_ts = 1;
	fdata.abs_ts.secs = 0;
	fdata.abs_ts.nsecs = 0;

	edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	tvb = tvb_new_real_data(buf, (guint)len, (gint)len);

	/* Call the WSP dissector directly on this tvb, inside the edt's
	 * pinfo/tree, so the full dispatch (WSP -> media_type -> urlencoded
	 * -> get_utf_8_string) runs.  The edt owns tree/pinfo lifecycle;
	 * the tvb is parented to pinfo->pool once added as data source. */
	add_new_data_source(&edt->pi, tvb, "WSP");
	edt->pi.rec = &rec;
	edt->pi.fd = &fdata;
	edt->pi.num = fdata.num;
	edt->pi.pseudo_header = &rec.rec_header.packet_header.pseudo_header;

	call_dissector_only(handle, tvb, &edt->pi, edt->tree, NULL);

	epan_dissect_free(edt);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		if (!real_init()) {
			/* Can't proceed without epan; do not abort the fuzzer. */
			return 0;
		}
		fuzz_epan = fuzz_epan_new();
		if (fuzz_epan == NULL)
			return 0;
		initialized = 1;
	}

	if (size == 0)
		return 0;

	/* Anchor: feed the PoC bytes verbatim as the WSP UDP payload, exactly
	 * as the reference target would hand (data,size) to the dissector.
	 * This drives WSP -> media_type (urlencoded) -> get_utf_8_string on
	 * the key/value heap buffer, the PoC route. */
	run_through_handle(wsp_handle, data, size);

	return 0;
}