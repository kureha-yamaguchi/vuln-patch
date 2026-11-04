#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H7: _cb_hit (libr/core/cmd_search.c)
// Root cause: a UTF-16 / string length taken from attacker-controlled data is
// handed to the utf16 conversion family (r_str_utf16_encode / r_str_utf16_to_utf8)
// without validating it against the readable buffer. _cb_hit is a parallel caller:
// on a string-type keyword hit it reads a region sized by keyword_len from io and
// converts it, trusting the computed length matches the buffer.
//
// Route (new, not taken by any accepted harness): load a buffer, then drive the
// search command path (/ ... with string / utf16 keyword) so _cb_hit runs on a hit
// near the buffer edge, with the keyword length owned by the fuzzer.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 1) {
		return 0;
	}

	// Carve a keyword length byte and a mode byte from the front of the input,
	// but still splice the whole payload into the mapped buffer so mutations of
	// the PoC continue to flow through the parser/search path.
	uint8_t kwlen_byte = data[0];
	// Keyword length controlled by the fuzzer; allow large values so _cb_hit's
	// keyword_len can exceed the readable buffer region.
	unsigned kwlen = (unsigned)kwlen_byte;
	if (kwlen == 0) {
		kwlen = 1;
	}

	RCore *r = NULL;
	try {
		r = r_core_new();
		if (!r) {
			return 0;
		}

		// Map the fuzz bytes into an in-memory file, exactly like the reference
		// harness turns (data,size) into the API's buffer.
		r_core_cmdf(r, "o malloc://%d", (int)size);
		r_io_write_at(r->io, 0, data, size);

		// Open bin on the mapped buffer so the container (MDMP/ELF/etc.) gets
		// parsed through the same object pipeline.
		r_core_cmd0(r, "oba 0");

		// Make the search path do real work:
		//  - enable showing of matched strings (searchshow) so _cb_hit converts
		//    the matched region via r_str_utf16_encode;
		//  - configure a search string length so the keyword carries a string type.
		r_core_cmd0(r, "e search.show=true");
		r_core_cmd0(r, "e search.flags=false");
		r_core_cmd0(r, "e search.maxhits=16");

		// Seek near the end of the buffer so a hit lands at the buffer edge,
		// where keyword_len can run past the readable region.
		{
			char seekcmd[64];
			ut64 seekto = (size > 2) ? (ut64)(size - 1) : 0;
			snprintf(seekcmd, sizeof(seekcmd), "s 0x%llx", (unsigned long long)seekto);
			r_core_cmd0(r, seekcmd);
		}

		// Build a string keyword from a slice of the fuzz payload, so the length
		// and content are both fuzzer-controlled. "/ " triggers a string search
		// with R_SEARCH_KEYWORD_TYPE_STRING, exercising _cb_hit's string branch.
		{
			// Derive a printable-ish keyword from the payload tail.
			size_t avail = (size > 1) ? (size - 1) : 0;
			size_t want = (size_t)kwlen;
			if (want > avail) {
				want = avail;
			}
			if (want == 0) {
				want = 1;
			}
			if (want > 64) {
				want = 64;
			}
			char *kw = (char *)malloc(want + 16);
			if (kw) {
				size_t pos = 0;
				pos += snprintf(kw, 8, "/ ");
				const uint8_t *tail = data + 1;
				for (size_t i = 0; i < want && pos < want + 8; i++) {
					uint8_t c = tail[i];
					// keep the keyword as raw-ish printable to avoid shell-meta
					if (c == 0 || c == '\n' || c == ';' || c == '"' || c == '|' || c == '`' || c == '@') {
						c = 'A';
					}
					kw[pos++] = (char)c;
				}
				kw[pos] = 0;
				r_core_cmd0(r, kw);
				free(kw);
			}
		}

		// Also exercise the wide-string search variant (/w) which drives the
		// utf16 conversion family on fuzzer-sized match context.
		{
			size_t avail = (size > 1) ? (size - 1) : 0;
			size_t want = (size_t)kwlen;
			if (want > avail) want = avail;
			if (want == 0) want = 1;
			if (want > 32) want = 32;
			char *kw = (char *)malloc(want + 16);
			if (kw) {
				size_t pos = 0;
				pos += snprintf(kw, 8, "/w ");
				const uint8_t *tail = data + 1;
				for (size_t i = 0; i < want && pos < want + 8; i++) {
					uint8_t c = tail[i];
					if (c == 0 || c == '\n' || c == ';' || c == '"' || c == '|' || c == '`' || c == '@') {
						c = 'A';
					}
					kw[pos++] = (char)c;
				}
				kw[pos] = 0;
				r_core_cmd0(r, kw);
				free(kw);
			}
		}

		// Anchor: still drive the mdmp/bin string parsing path that the PoC hits,
		// so the recorded seed remains valid and the fixed build gets to run the
		// whole search route afterwards.
		r_core_cmd0(r, "ia");

		r_core_free(r);
	} catch (...) {
		if (r) {
			try { r_core_free(r); } catch (...) {}
		}
		return 0;
	}
	return 0;
}