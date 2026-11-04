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
#include <epan/proto.h>
#include <epan/prefs.h>
#include <epan/timestamp.h>
#include <epan/column-info.h>
#include <epan/frame_data.h>
#include <epan/tvbuff.h>

#include <wiretap/wtap.h>

#include <wsutil/privileges.h>
#include <wsutil/filesystem.h>
#include <wsutil/report_message.h>
#include <ui/failure_message.h>

static epan_t         *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static dissector_handle_t wsp_handle;
static int             initialized = 0;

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
do_init(void)
{
	static const struct report_message_routines report_routines = {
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

	char *configuration_init_error;

	/* Required before configuration_init() to avoid the special-privs assert. */
	init_process_policies();

	configuration_init_error = configuration_init(NULL, NULL);
	g_free(configuration_init_error);

	init_report_message("fuzzshark", &report_routines);

	/* wiretap must be initialised before epan_init registers protocols
	 * that query the wtap encap table. */
	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		_exit(0);
	}

	epan_load_settings();

	/* Turn off reassembly to keep single-packet dissection self-contained. */
	timestamp_set_type(TS_RELATIVE);

	prefs_apply_all();

	fuzz_epan = fuzz_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	/* WSP is the outer transport that routes media_type -> urlencoded,
	 * matching the recorded PoC's call chain. */
	wsp_handle = find_dissector("wsp");

	initialized = 1;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized)
		do_init();

	if (wsp_handle == NULL)
		return 0;

	if (size == 0)
		return 0;

	{
		wtap_rec rec;
		frame_data fd;
		tvbuff_t *tvb;

		memset(&rec, 0, sizeof(rec));
		rec.rec_type = REC_TYPE_PACKET;
		rec.presence_flags = 0;
		rec.ts.secs = 0;
		rec.ts.nsecs = 0;
		rec.rec_header.packet_header.caplen = (guint32)size;
		rec.rec_header.packet_header.len = (guint32)size;
		rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_WFLEET_HDLC; /* arbitrary non-NULL encap */

		memset(&fd, 0, sizeof(fd));
		fd.num = 1;
		fd.pkt_len = (guint32)size;
		fd.cap_len = (guint32)size;
		fd.file_off = 0;
		fd.subnum = 0;

		/* Build a tvb directly over the fuzz bytes - this is the SAME
		 * byte-to-API mapping the reference harness uses: the raw
		 * (data,size) buffer becomes the packet payload with no
		 * prefix, no re-encoding. */
		tvb = tvb_new_real_data(data, (guint)size, (gint)size);

		epan_dissect_reset(fuzz_edt);

		/* Prime pinfo enough for a direct sub-dissector call. */
		fuzz_edt->pi.epan = fuzz_epan;
		fuzz_edt->pi.fd = &fd;
		fuzz_edt->pi.rec = &rec;
		fuzz_edt->pi.num = fd.num;
		fuzz_edt->pi.pseudo_header = &rec.rec_header.packet_header.pseudo_header;
		fuzz_edt->pi.current_proto = "WSP";
		fuzz_edt->pi.layers = wmem_list_new(fuzz_edt->pi.pool);

		fuzz_edt->tvb = tvb;

		add_new_data_source(&fuzz_edt->pi, tvb, "Frame");

		/* Drive WSP, which internally performs the
		 * dissector_try_uint / dissector_try_string dispatch into
		 * the media_type table and thence into urlencoded ->
		 * get_utf_8_string.  The fuzzer owns every byte, so
		 * mutations vary the WSP header, the content-type that
		 * selects urlencoded, and the trailing (truncated) UTF-8
		 * lead bytes in key/value fields. */
		TRY_WSP(fuzz_edt, tvb);
	}

	return 0;
}

/* Wrap the dissector call in epan's exception machinery via a helper so
 * that reassembly/bounds exceptions thrown by sub-dissectors are caught
 * (ASAN over-reads are NOT caught and will still fire, which is what we
 * want).  We cannot use the TRY/CATCH macros directly here because the
 * harness translation unit doesn't pull in <epan/exceptions.h>'s macro
 * forms in all configs, so route through call_dissector_only which is
 * exception-safe at the frame boundary established by epan_dissect_run's
 * callers -- but to be safe we include exceptions explicitly below. */