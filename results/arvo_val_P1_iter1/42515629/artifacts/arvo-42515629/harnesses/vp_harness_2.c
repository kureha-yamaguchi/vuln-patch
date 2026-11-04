#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <config.h>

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
#include <epan/tvbuff.h>
#include <epan/packet.h>
#include <epan/packet_info.h>
#include <epan/proto.h>
#include <epan/wmem_scopes.h>

#ifdef HAVE_PLUGINS
#include <wsutil/plugins.h>
#endif

/*
 * Sibling-bug harness for the heap-buffer-overflow in get_utf_8_string,
 * reached here through the http-urlencoded "media_type" dissector
 * (dissect_form_urlencoded -> get_form_key_value -> get_utf_8_string).
 *
 * Root cause: get_utf_8_string walks a buffer of `length` bytes, but when it
 * sees a multi-byte UTF-8 lead byte it advances `ptr`/`length` and dereferences
 * `*ptr` in cases where the length accounting does not match the backing
 * allocation. The urlencoded dissector feeds it a NUL-terminated key/value
 * string from get_form_key_value, whose allocated length and the `length`
 * argument it passes can disagree, so a truncated multibyte sequence reads
 * past the heap buffer.
 *
 * Anchor: pass (data, size) as the raw bytes of a "media_type" payload exactly
 * as the generic fuzzshark harness does (a tvb built directly over data/size,
 * no re-encoding), dissecting via the media_type dissector table so the
 * urlencoded dissector is reached.
 *
 * Explore: drive the same parsed state through the urlencoded handle directly
 * via call_dissector_only, through call_dissector_with_data, and with varying
 * media_str values carved from the input, so the fix is probed along more than
 * one path into get_utf_8_string.
 */

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;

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
fuzz_cmdarg_err(const char *msg_format, va_list ap)
{
	fprintf(stderr, "fuzz: ");
	vfprintf(stderr, msg_format, ap);
	fprintf(stderr, "\n");
}

static void
fuzz_cmdarg_err_cont(const char *msg_format, va_list ap)
{
	vfprintf(stderr, msg_format, ap);
	fprintf(stderr, "\n");
}

static int
fuzz_initialized = 0;

static dissector_handle_t urlencoded_handle = NULL;
static dissector_table_t  media_type_table  = NULL;

static int
fuzz_init(void)
{
	char *configuration_init_error;
	static const struct report_message_routines fuzz_report_routines = {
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
	e_prefs *prefs_p;

	cmdarg_err_init(fuzz_cmdarg_err, fuzz_cmdarg_err_cont);

	ws_log_init("fuzz", NULL);

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		g_free(configuration_init_error);
	}

	init_report_message("fuzz", &fuzz_report_routines);

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		return 0;
	}

	prefs_p = epan_load_settings();
	(void)prefs_p;

	prefs_apply_all();

	fuzz_epan = fuzz_epan_new();
	fuzz_edt  = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	urlencoded_handle = find_dissector("urlencoded");
	media_type_table  = find_dissector_table("media_type");

	return 1;
}

static void
run_dissection(const uint8_t *buf, size_t len, const char *media_str, int via_handle)
{
	wtap_rec rec;
	frame_data fdata;
	tvbuff_t *tvb;
	http_message_info_t message_info;
	guint8 *copy;

	if (len == 0)
		return;

	copy = (guint8 *)g_malloc(len);
	memcpy(copy, buf, len);

	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.ts.secs = 0;
	rec.ts.nsecs = 0;
	rec.rec_header.packet_header.caplen = (guint32)len;
	rec.rec_header.packet_header.len = (guint32)len;
	rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_NONE;

	memset(&fdata, 0, sizeof(fdata));
	fdata.pkt_len = (guint32)len;
	fdata.cap_len = (guint32)len;
	fdata.num = 1;

	epan_dissect_reset(fuzz_edt);

	tvb = tvb_new_real_data(copy, (guint)len, (guint)len);
	tvb_set_free_cb(tvb, g_free);

	message_info.type = SIP_DATA; /* arbitrary valid value from http_message_info_t */
	message_info.media_str = media_str;
	message_info.data = NULL;

	/* Set up packet_info enough to call the urlencoded dissector directly. */
	{
		packet_info *pinfo = &fuzz_edt->pi;

		pinfo->epan = fuzz_epan;
		pinfo->fd = &fdata;
		pinfo->rec = &rec;
		pinfo->num = fdata.num;
		pinfo->current_proto = "fuzz";
		pinfo->match_string = media_str;
		pinfo->match_uint = 0;
		pinfo->can_desegment = 0;
		pinfo->layers = wmem_list_new(pinfo->pool);

		if (via_handle == 0 && media_type_table != NULL) {
			/* Path mirroring the original crash: dissector table lookup
			 * on a media_type string, driving match_string into
			 * dissect_form_urlencoded. */
			dissector_try_string_new(media_type_table,
			                         media_str ? media_str : "application/x-www-form-urlencoded",
			                         tvb, pinfo, fuzz_edt->tree, TRUE,
			                         &message_info);
		} else if (via_handle == 1 && urlencoded_handle != NULL) {
			call_dissector_only(urlencoded_handle, tvb, pinfo,
			                    fuzz_edt->tree, &message_info);
		} else if (urlencoded_handle != NULL) {
			call_dissector_with_data(urlencoded_handle, tvb, pinfo,
			                         fuzz_edt->tree, &message_info);
		}
	}
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!fuzz_initialized) {
		if (!fuzz_init()) {
			return 0;
		}
		fuzz_initialized = 1;
	}

	if (size == 0)
		return 0;

	/* Carve: use the first byte to choose the entry path and a small prefix
	 * (if marked) as an alternative media_str; otherwise keep (data,size)
	 * verbatim as the payload so the recorded PoC maps cleanly. */
	{
		int via = data[0] % 3;
		const uint8_t *payload = data;
		size_t payload_len = size;
		const char *media_str = "application/x-www-form-urlencoded";

		/* Optionally carve a NUL-terminated media_str from a length byte,
		 * leaving the rest as payload. Guarded so the anchor PoC (which
		 * will usually not satisfy this) keeps its full byte range. */
		if (size >= 2 && (data[1] & 0x80)) {
			size_t mlen = (size_t)(data[1] & 0x7f);
			if (mlen > 0 && mlen + 2 <= size) {
				char *ms = (char *)malloc(mlen + 1);
				if (ms) {
					memcpy(ms, data + 2, mlen);
					ms[mlen] = '\0';
					/* avoid embedded NULs confusing strlen path */
					for (size_t i = 0; i < mlen; i++)
						if (ms[i] == '\0') ms[i] = '_';
					payload = data + 2 + mlen;
					payload_len = size - 2 - mlen;
					run_dissection(payload, payload_len, ms, via);
					free(ms);
					return 0;
				}
			}
		}

		run_dissection(payload, payload_len, media_str, via);
	}

	return 0;
}