#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <glib.h>

#include <epan/epan.h>
#include <epan/packet.h>
#include <epan/epan_dissect.h>
#include <epan/timestamp.h>
#include <epan/prefs.h>
#include <epan/proto.h>
#include <epan/tvbuff.h>
#include <epan/column-info.h>

#include <wsutil/filesystem.h>
#include <wsutil/privileges.h>
#include <wsutil/wslog.h>

#include <wiretap/wtap.h>

/* ---- epan lifecycle state (same style as stock fuzzshark) ---- */
static epan_t         *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static gboolean        g_inited = FALSE;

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
real_init(void)
{
	char *configuration_init_error;

	/* Establish the configuration paths the library needs. */
	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		g_free(configuration_init_error);
	}

	/* wiretap must be initialised before epan registers protocols
	 * (proto_register_frame touches the wtap encap table). */
	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		return 0;
	}

	epan_load_settings();

	/* apply default prefs so dissector tables are populated */
	prefs_apply_all();

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt  = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	return 1;
}

/*
 * H2: drive bytes into a dissector that calls tvb_get_utf_8_string via
 * ENC_UTF_8 string extraction. We route the fuzz bytes, verbatim, through
 * the media-type dissector "http-urlencoded" (the same table entry the PoC
 * selects) AND, for exploration, through other UTF-8-string-bearing
 * dissectors reachable by name. The fuzzer owns the string body and any
 * length field inside the payload.
 *
 * We build the tvb directly from (data, size) with no re-encoding, so the
 * recorded PoC maps 1:1 to the key/value payload, and reach
 * dissect_form_urlencoded -> get_utf_8_string, while mutations drive the
 * ENC_UTF_8 siblings.
 */
static void
run_handle(dissector_handle_t handle, const uint8_t *data, size_t size)
{
	tvbuff_t     *tvb;
	frame_data    fd;
	wtap_rec      rec;

	if (handle == NULL)
		return;

	memset(&fd, 0, sizeof(fd));
	memset(&rec, 0, sizeof(rec));

	/* Minimal, valid wtap_rec for a packet record. */
	wtap_rec_init(&rec);
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.rec_header.packet_header.caplen = (guint32)size;
	rec.rec_header.packet_header.len    = (guint32)size;
	rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_ETHERNET;

	/* Minimal frame_data. */
	fd.pkt_len   = (guint32)size;
	fd.cap_len   = (guint32)size;
	fd.num       = 1;
	fd.file_off  = 0;
	fd.subnum    = 0;

	/* tvb backed by the fuzz bytes; library does not own 'data'. */
	tvb = tvb_new_real_data(data, (guint)size, (gint)size);
	if (tvb == NULL) {
		wtap_rec_cleanup(&rec);
		return;
	}

	/* Prepare the shared dissect object for this packet, then dissect
	 * the single handle with the fuzzed tvb as its data source. */
	epan_dissect_reset(fuzz_edt);

	{
		packet_info *pinfo = &fuzz_edt->pi;

		/* Set up a minimal packet_info/data-source so the called
		 * dissector sees a consistent state. */
		fuzz_edt->pi.epan          = fuzz_epan;
		fuzz_edt->pi.current_proto = "<fuzz>";
		fuzz_edt->pi.cinfo         = NULL;
		fuzz_edt->pi.fd            = &fd;
		fuzz_edt->pi.rec           = &rec;
		fuzz_edt->pi.num           = fd.num;
		fuzz_edt->pi.pseudo_header = &rec.rec_header.packet_header.pseudo_header;
		fuzz_edt->pi.layers        = wmem_list_new(fuzz_edt->pi.pool);
		fuzz_edt->tvb              = tvb;

		add_new_data_source(pinfo, tvb, "Fuzz Data");

		/* call_dissector_with_data drives call_dissector_work ->
		 * call_dissector_through_handle -> the dissector, exactly the
		 * crash-frame chain. */
		call_dissector_with_data(handle, tvb, pinfo, fuzz_edt->tree, NULL);
	}

	wtap_rec_cleanup(&rec);
	/* tvb and data sources are owned by the edt's packet scope; do not
	 * free them here. epan_dissect_reset on next run releases them. */
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static dissector_handle_t h_urlencoded;
	static dissector_handle_t h_json;

	if (!g_inited) {
		if (!real_init())
			return 0;
		g_inited = TRUE;

		/* http-urlencoded: the PoC's own value/key UTF-8 path. */
		h_urlencoded = find_dissector("http-urlencoded");
		/* json: another ENC_UTF_8 string-bearing dissector (sibling
		 * route into tvb_get_utf_8_string / get_utf_8_string). */
		h_json = find_dissector("json");
	}

	if (size == 0 || size > 65535)
		return 0;

	/* First byte selects which sibling route to take so the fuzzer can
	 * explore both the urlencoded value branch and the ENC_UTF_8
	 * extraction branch; the rest of the buffer is the verbatim payload
	 * (no re-encoding), preserving the PoC's bytes->API mapping. */
	uint8_t sel = data[0];
	const uint8_t *payload = data + 1;
	size_t         plen    = size - 1;

	if (plen == 0) {
		payload = data;
		plen    = size;
	}

	switch (sel & 0x01) {
	case 0:
		/* anchor: the recorded crash site's dissector */
		run_handle(h_urlencoded, payload, plen);
		break;
	case 1:
		/* explore: a different ENC_UTF_8 string extraction path */
		run_handle(h_json, payload, plen);
		break;
	}

	return 0;
}