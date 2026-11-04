#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H7: drive the UTF-16 search path (_cb_hit -> r_str_utf16_encode) over an
// opened buffer. The faulting assumption is that a file/search-derived length
// is valid against the heap buffer; here the search keyword length and the
// buffer contents are both fuzzer-controlled, so a string-type hit near the
// buffer edge reads buf+prectx of keyword_len without any bound check.
//
// Route differs from the accepted set: this harness drives search commands
// ("e search.* ...", "/ ...", "/s ...") rather than the bin-load / "ia" path,
// exercising cmd_search / _cb_hit which no accepted harness reaches.

static RCore *G = NULL;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!G) {
		G = r_core_new ();
		if (!G) {
			return 0;
		}
	}
	RCore *core = G;

	// Need at least a couple of control bytes plus a payload.
	if (size < 4) {
		return 0;
	}

	// Carve a keyword length from the first bytes. Do NOT clamp to a safe
	// range: let the fuzzer drive large / edge values into the search path.
	unsigned kwlen = (unsigned)data[0] | ((unsigned)(data[1] & 0x7f) << 8);
	// Carve a seek position used to place the search window near the edge.
	unsigned seekpos = (unsigned)data[2] | ((unsigned)data[3] << 8);

	const uint8_t *payload = data + 4;
	size_t paylen = size - 4;

	// Open an in-memory buffer sized to the payload and fill it. This is the
	// same bytes->API mapping the reference harness uses (o malloc:// + write).
	r_core_cmdf (core, "o malloc://%u", (unsigned)paylen);
	r_io_write_at (core->io, 0, payload, paylen);

	// Configure search for UTF-16 / string behaviour and make hits "show"
	// (searchshow) so _cb_hit enters the R_SEARCH_KEYWORD_TYPE_STRING branch
	// that calls r_str_utf16_encode with the keyword length.
	r_core_cmd0 (core, "e search.show=true");
	r_core_cmd0 (core, "e search.in=raw");
	r_core_cmd0 (core, "e search.flags=false");
	r_core_cmd0 (core, "e search.maxhits=16");
	r_core_cmd0 (core, "e search.align=0");
	r_core_cmd0 (core, "e scr.color=0");

	// Seek somewhere inside/around the buffer so hits land near the edge,
	// making the fixed-context read more likely to run off the allocation.
	r_core_cmdf (core, "s %u", seekpos % (paylen ? (unsigned)paylen + 1 : 1));

	// Build a search keyword from the tail of the payload (hex-encoded) so the
	// fuzzer owns the bytes we search for. Keep it short; what we really want
	// to drive wild is the keyword_length seen by _cb_hit, which we exercise
	// via the different search invocations below.
	{
		// Use the first few payload bytes as a hexpair search keyword.
		size_t take = paylen < 8 ? paylen : 8;
		char hexkw[64];
		size_t off = 0;
		for (size_t i = 0; i < take && off + 2 < sizeof (hexkw); i++) {
			off += (size_t)snprintf (hexkw + off, sizeof (hexkw) - off,
				"%02x", payload[i]);
		}
		if (off == 0) {
			strcpy (hexkw, "00");
		}

		// 1) Hex search: "/x <hexpair>" -> hits -> _cb_hit (searchshow path).
		r_core_cmdf (core, "/x %s", hexkw);
	}

	// 2) String search: "/ <needle>" with a needle carved from the payload
	// tail as a NUL-terminated string. This routes through the string search
	// keyword type where r_str_utf16_encode is called on buf+prectx.
	{
		size_t take = paylen;
		if (take > 16) {
			take = 16;
		}
		char *needle = (char *) malloc (take + 1);
		if (needle) {
			for (size_t i = 0; i < take; i++) {
				uint8_t c = payload[i];
				// Keep printable-ish so the command parser treats it as a
				// string needle rather than control chars.
				needle[i] = (c >= 0x20 && c < 0x7f) ? (char) c : 'A';
			}
			needle[take] = 0;
			if (take > 0) {
				r_core_cmdf (core, "/ %s", needle);
			}
			free (needle);
		}
	}

	// 3) Keyword-string search with an explicitly fuzzer-controlled length:
	// configure the search keyword length knob then run a wide-string search
	// "/w" so the hit callback sees a length that may exceed the real buffer.
	r_core_cmdf (core, "e search.distance=%u", kwlen);
	{
		size_t take = paylen < 8 ? paylen : 8;
		char *needle = (char *) malloc (take + 1);
		if (needle) {
			for (size_t i = 0; i < take; i++) {
				uint8_t c = payload[i];
				needle[i] = (c >= 0x20 && c < 0x7f) ? (char) c : 'B';
			}
			needle[take] = 0;
			if (take > 0) {
				// wide (utf16) string search -> utf16 encode path on hit.
				r_core_cmdf (core, "/w %s", needle);
			}
			free (needle);
		}
	}

	// Clean up the opened file for this input so the core stays reusable and
	// fast across many executions, without freeing the core the library owns.
	r_core_cmd0 (core, "o-*");

	return 0;
}