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
#include <epan/proto.h>

#ifdef HAVE_PLUGINS
#include <wsutil/plugins.h>
#endif

#include "FuzzerInterface.h"

#include <stdint.h>
#include <stddef.h>

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static dissector_handle_t fuzz_handle;
static dissector_table_t media_table;
static int initialized = 0;

static void
fuzzshark_cmdarg_err(const char *msg_format, va_list ap)
{
	fprintf(stderr, "oss-fuzzshark: ");
	vfprintf(stderr, msg_format, ap);
	fprintf(stderr, "\n");
}

static void
fuzzshark_cmdarg_err_cont(const char *msg_format, va_list ap)
{
	vfprintf(stderr, msg_format, ap);
	fprintf(stderr, "\n");
}

static const nstime_t *
fuzzshark_get_frame_ts(struct packet_provider_data *prov _U_, guint32 frame_num _U_)
{
	static nstime_t empty;
	return &empty;
}

static epan_t *
fuzzshark_epan_new(void)
{
	static const struct packet_provider_funcs funcs = {
		fuzzshark_get_frame_ts,
		NULL,
		NULL,
		NULL
	};
	return epan_new(NULL, &funcs);
}

static int
fuzzshark_pref_set(const char *name, const char *value)
{
	char pref[4096];
	char *errmsg = NULL;
	prefs_set_pref_e ret;

	snprintf(pref, sizeof(pref), "%s:%s", name, value);
	ret = prefs_set_pref(pref, &errmsg);
	g_free(errmsg);
	return (ret == PREFS_SET_OK);
}

static void
fuzz_prefs_apply(void)
{
	fuzzshark_pref_set("ip.defragment", "FALSE");
	fuzzshark_pref_set("ipv6.defragment", "FALSE");
	fuzzshark_pref_set("wlan.defragment", "FALSE");
	fuzzshark_pref_set("tcp.desegment_tcp_streams", "FALSE");
	prefs_apply_all();
}

static dissector_handle_t
get_dissector_handle(const char *table, const char *target)
{
	dissector_handle_t h = NULL;

	if (table != NULL && target != NULL) {
		GSList *handle_list = dissector_table_get_dissector_handles(find_dissector_table(table));
		while (handle_list) {
			dissector_handle_t handle = (dissector_handle_t) handle_list->data;
			const char *handle_filter_name = proto_get_protocol_filter_name(dissector_handle_get_protocol_index(handle));
			if (!strcmp(handle_filter_name, target))
				h = handle;
			handle_list = handle_list->next;
		}
	} else if (target != NULL) {
		h = find_dissector(target);
	}
	return h;
}

static int
real_init(void)
{
	char *configuration_init_error;
	e_prefs *prefs_p;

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

	cmdarg_err_init(fuzzshark_cmdarg_err, fuzzshark_cmdarg_err_cont);

	ws_log_init("oss-fuzzshark", vcmdarg_err);

	/* MUST come before configuration_init() to avoid fatal privilege assert. */
	init_process_policies();

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		fprintf(stderr, "configuration_init failed: %s\n", configuration_init_error);
		g_free(configuration_init_error);
	}

	init_report_message("oss-fuzzshark", &fuzzshark_report_routines);

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		return 0;
	}

	prefs_p = epan_load_settings();
	(void) prefs_p;

	fuzz_prefs_apply();

	media_table = find_dissector_table(FUZZ_DISSECTOR_TABLE);

	fuzz_handle = get_dissector_handle(FUZZ_DISSECTOR_TABLE, FUZZ_DISSECTOR_TARGET);
	if (fuzz_handle == NULL) {
		/* fall back to urlencoded directly if target not found */
		fuzz_handle = find_dissector("urlencoded");
	}

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	return (fuzz_handle != NULL && media_table != NULL);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int init_ok = 0;

	if (!initialized) {
		initialized = 1;
		init_ok = real_init();
	}
	if (!init_ok)
		return 0;

	if (size == 0)
		return 0;

	{
		wtap_rec rec;
		frame_data fdlocal;
		guint8 *buf;

		memset(&rec, 0, sizeof(rec));
		rec.rec_type = REC_TYPE_PACKET;
		rec.rec_header.packet_header.caplen = (guint32) size;
		rec.rec_header.packet_header.len    = (guint32) size;
		rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_NULL;
		rec.presence_flags = 0;

		buf = (guint8 *) g_malloc(size);
		memcpy(buf, data, size);

		memset(&fdlocal, 0, sizeof(fdlocal));
		fdlocal.num = 1;
		fdlocal.pkt_len = (guint32) size;
		fdlocal.cap_len = (guint32) size;
		fdlocal.file_off = 0;
		fdlocal.subnum = 0;
		fdlocal.has_ts = 0;

		{
			/*
			 * Build a tvb directly from the fuzz bytes and dispatch
			 * through the media_type dissector table with a media_str.
			 * This drives the urlencoded (and sibling UTF-8-decoding)
			 * media dissectors, reaching get_utf_8_string /
			 * tvb_get_utf_8_string along the same assumption the PoC
			 * violates.
			 *
			 * Carve: first byte selects a media subtype flavour so the
			 * fuzzer can explore different media strings; the entire
			 * (data,size) is passed as the tvb payload exactly like the
			 * reference target's byte-to-API mapping (no prefix consumed
			 * from the payload itself).
			 */
			static const char *media_strs[] = {
				"application/x-www-form-urlencoded",
				"application/json",
				"text/json",
				"text/plain",
				NULL
			};

			tvbuff_t *tvb;
			int sel;
			const char *mstr;

			epan_dissect_reset(fuzz_edt);

			/* Choose media string from first byte but DO NOT consume it
			 * from the payload; feed the full buffer as the tvb. */
			sel = buf[0] % 4;
			mstr = media_strs[sel];

			tvb = tvb_new_real_data(buf, (guint) size, (guint) size);

			/* Set up packet_info basics via epan_dissect's pinfo. */
			fuzz_edt->pi.rec = &rec;
			fuzz_edt->pi.fd  = &fdlocal;

			add_new_data_source(&fuzz_edt->pi, tvb, "Fuzz Data");

			/* Dispatch through the real public API: dissector_try_string
			 * on the media_type table, which routes to urlencoded/json
			 * and down into the get_utf_8_string helper family. */
			dissector_try_string(media_table, mstr, tvb,
			    &fuzz_edt->pi, fuzz_edt->tree, NULL);
		}

		/* tvb owns buf via tvb_new_real_data? No: tvb_new_real_data does
		 * NOT take ownership. The tvb is tied to pinfo->pool scope through
		 * epan_dissect; freeing buf now would be unsafe while tvb may be
		 * referenced. Let epan_dissect_reset on the next call clean pool
		 * scope; free the raw backing buffer after reset path. To keep it
		 * simple and safe, leak-free: reset resets the dissection but the
		 * real_data tvb was created with tvb_new_real_data which references
		 * buf. We free buf after the dissection completes here. */
		g_free(buf);
	}

	return 0;
}