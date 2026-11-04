#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H7: drive the search-command path so _cb_hit() fires on a string match near
// end-of-mapping, invoking r_str_utf16_encode with a ctx-extended keyword_len
// that can walk past what r_io_read_at actually read. This is a sibling of the
// r_str_utf16_to_utf8 "length field trusted past buffer" assumption, reached
// through a brand-new route (the '/' search command family) that no accepted
// harness takes.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 1) {
		return 0;
	}

	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// --- ANCHOR: identical byte-to-API mapping as the reference harness ---
	// malloc:// backing of exactly `size` bytes, raw fuzz bytes written in.
	r_core_cmdf(r, "o malloc://%d", (int)size);
	r_io_write_at(r->io, 0, data, size);

	// Make the search path do visible work: searchshow must be on so _cb_hit
	// takes the R_SEARCH_KEYWORD_TYPE_STRING branch that builds the ctx window
	// and calls r_str_utf16_encode(buf + prectx, len).
	r_core_cmd0(r, "e search.show=true");
	r_core_cmd0(r, "e search.flags=false");
	r_core_cmd0(r, "e scr.color=0");

	// Also keep the bin-load route reachable through the same anchor so the PoC
	// still reaches the originally-known site if mutation keeps it an mdmp.
	r_core_cmd0(r, "oba 0");

	// --- EXPLORE: NEW ROUTE via the '/' search command family -------------
	// Carve a keyword out of the fuzz bytes themselves so a match is very
	// likely to land right at (or near) the end of the mapping, forcing the
	// ctx+len read window off the end of what r_io_read_at returned.
	//
	// We build the keyword from the LAST bytes of the payload so that the hit
	// address sits near the buffer edge, and we let the fuzzer own both the
	// mapped data and the keyword content (no clamping of lengths).

	size_t klen = size < 32 ? size : 32;
	// bias the keyword toward the tail of the mapping so hits land at the edge
	const uint8_t *ksrc = data + (size - klen);

	// Hex-encode the carved tail so arbitrary bytes survive the command parser,
	// then issue a hex-pair string search ('/x'); matches of the tail pattern
	// land at end-of-mapping, which is exactly where the ctx window overruns.
	char *hex = (char *)malloc(klen * 2 + 1);
	if (hex) {
		static const char hd[] = "0123456789abcdef";
		for (size_t i = 0; i < klen; i++) {
			hex[i * 2]     = hd[(ksrc[i] >> 4) & 0xf];
			hex[i * 2 + 1] = hd[ksrc[i] & 0xf];
		}
		hex[klen * 2] = 0;
		// ensure the search covers the whole file/mapping
		r_core_cmd0(r, "e search.from=0");
		r_core_cmdf(r, "e search.to=%d", (int)size);
		// hex-pair search: exercises _cb_hit with STRING keyword type window
		r_core_cmdf(r, "/x %s", hex);
		free(hex);
	}

	// Also drive a raw string search using a short ASCII slice of the payload.
	// This takes the same _cb_hit STRING branch via a different keyword source,
	// giving the fuzzer a second way to place a hit at the mapping edge.
	{
		size_t slen = klen < 8 ? klen : 8;
		char *kw = (char *)malloc(slen + 1);
		if (kw) {
			for (size_t i = 0; i < slen; i++) {
				uint8_t c = ksrc[i];
				// keep it a plausible printable keyword but let bytes vary
				kw[i] = (c >= 0x20 && c < 0x7f && c != ' ' && c != '"') ? (char)c : 'A';
			}
			kw[slen] = 0;
			r_core_cmdf(r, "/ %s", kw);
			free(kw);
		}
	}

	// A hex search in json mode routes _cb_hit through the json-escape arm,
	// which also consumes the (possibly over-long) wrd string from
	// r_str_utf16_encode — a distinct exit from the same unchecked length.
	r_core_cmd0(r, "e scr.color=0");
	r_core_cmdf(r, "/j %c%c", (char)('A' + (data[0] & 0x7)), (char)('a' + (data[size-1] & 0x7)));

	r_core_free(r);
	return 0;
}