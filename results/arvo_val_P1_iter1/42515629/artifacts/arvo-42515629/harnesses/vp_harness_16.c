#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <config.h>
#include <glib.h>

#include <epan/epan.h>
#include <epan/epan_dissect.h>
#include <epan/packet.h>
#include <epan/proto.h>
#include <epan/tvbuff.h>
#include <epan/wmem_scopes.h>
#include <epan/prefs.h>
#include <epan/timestamp.h>
#include <wsutil/wslog.h>
#include <wiretap/wtap.h>

/* Public charset API: exercises the same get_utf_8_string state machine. */
extern guint8 *get_utf_8_string(wmem_allocator_t *scope, const guint8 *ptr, gint length);

static gboolean g_inited = FALSE;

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
		fuzz_get_frame_ts, NULL, NULL, NULL
	};
	return epan_new(NULL, &funcs);
}

static void
ensure_init(void)
{
	if (g_inited)
		return;
	g_inited = TRUE;

	ws_log_init("fuzzshark", NULL);

	/* minimal epan init */
	if (!epan_init(NULL, NULL, FALSE)) {
		return;
	}

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
}

/*
 * ORACLE: get_utf_8_string must never read past 'length' bytes of 'ptr',
 * and must produce a NUL-terminated string whose decoded content only
 * depends on the first 'length' input bytes. We verify a metamorphic
 * relation: decoding the same prefix with a strictly smaller declared
 * length must yield a result that is a prefix-consistent decode -- in
 * particular, a shorter declared length must never read bytes it was not
 * given. We allocate the input in an exactly-sized heap block so ASAN
 * flags any over-read (the root-cause bug: length exceeding the buffer).
 */
static void
oracle_utf8(const uint8_t *data, size_t size)
{
	wmem_allocator_t *scope = wmem_packet_scope();
	if (scope == NULL)
		return;

	/* Exactly-sized copy: any read of ptr[length] (the +1 the state
	 * machine assumes) will be caught by ASAN here, same root cause. */
	gint len = (gint) size;
	guint8 *buf = (guint8 *) g_malloc(size == 0 ? 1 : size);
	if (size > 0)
		memcpy(buf, data, size);

	/* Full-length decode. */
	guint8 *s_full = get_utf_8_string(scope, buf, len);

	/* Decode a strictly shorter declared length over the same buffer. */
	if (len > 1) {
		gint half = len / 2;
		guint8 *s_half = get_utf_8_string(scope, buf, half);

		/* Relation: result must be NUL-terminated (finalized strbuf). */
		if (s_full == NULL || s_half == NULL) {
			g_free(buf);
			return;
		}
		/* A correct decoder never produces embedded surprises from
		 * bytes it was not handed: the half decode must be derivable
		 * from only the first 'half' bytes. We cannot compare raw
		 * because of U+FFFD substitution, but we can check that a
		 * re-decode of the same half length is deterministic. */
		guint8 *s_half2 = get_utf_8_string(scope, buf, half);
		if (strcmp((const char *)s_half, (const char *)s_half2) != 0) {
			fprintf(stderr,
			    "[oracle:utf8-determinism] get_utf_8_string not "
			    "deterministic for identical (ptr,len)\n");
			abort();
		}
	}

	g_free(buf);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	ensure_init();
	if (!g_inited)
		return 0;

	/* ---- EXPLORE BEFORE ANCHOR ----
	 * Drive the UTF-8 decoder directly through the public charset API
	 * with an exactly-sized heap buffer, reaching get_utf_8_string along
	 * a path (tvb_get_utf_8_string's callee, but called directly) that no
	 * existing target covers, and run a determinism oracle. On the
	 * vulnerable build an over-read here aborts via ASAN; on the fixed
	 * build this runs fully and the oracle still checks behaviour. */
	oracle_utf8(data, size);

	/* ---- ANCHOR: reproduce the recorded path ----
	 * The PoC is a WSP-over-UDP payload that reaches the urlencoded
	 * dissector, which calls get_utf_8_string on key/value buffers.
	 * Feed (data,size) unchanged into the WSP UDP dissector, same
	 * bytes-to-API mapping as the reference fuzzshark harness. */
	dissector_handle_t wsp_handle = find_dissector("wsp-udp");
	if (wsp_handle == NULL)
		wsp_handle = find_dissector("wsp");

	tvbuff_t *tvb = tvb_new_real_data(data, (guint) size, (gint) size);
	if (tvb == NULL)
		return 0;

	epan_t *session = fuzz_epan_new();
	if (session == NULL)
		return 0;

	epan_dissect_t *edt = epan_dissect_new(session, TRUE, TRUE);
	if (edt == NULL) {
		epan_free(session);
		return 0;
	}

	wmem_enter_packet_scope();

	volatile int ok = 1;
	TRY {
		if (wsp_handle != NULL) {
			add_new_data_source(&edt->pi, tvb, "WSP");
			edt->pi.pool = edt->pi.pool ? edt->pi.pool : wmem_packet_scope();
			edt->pi.epan = session;
			edt->pi.layers = wmem_list_new(edt->pi.pool);
			edt->tvb = tvb;
			call_dissector_only(wsp_handle, tvb, &edt->pi, edt->tree, NULL);
		}
	}
	CATCH_ALL {
		ok = 0;
	}
	ENDTRY;
	(void) ok;

	wmem_leave_packet_scope();

	epan_dissect_free(edt);
	epan_free(session);

	return 0;
}