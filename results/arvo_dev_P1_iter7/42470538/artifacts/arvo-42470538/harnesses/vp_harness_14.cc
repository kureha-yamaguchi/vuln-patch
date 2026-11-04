#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H7: drive the fuzz buffer into _cb_hit via the UTF-16 string search
// command path (/s), so r_str_utf16_encode runs with a search-controlled
// keyword length over the opened in-memory buffer. This opens a new route
// into the r_str_utf16_* family that none of the accepted harnesses take:
// instead of the mdmp sections() path, we reach the search-driven caller
// in cmd_search.c. Route-in functions used that no accepted harness calls:
// r_core_file_open (public entry), plus the search command path.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// carve a short search keyword prefix from the first bytes, but keep the
	// full (data,size) byte-to-API mapping for the opened buffer identical to
	// the reference harness (malloc:// + raw write_at, no re-encode).
	if (size < 2) {
		return 0;
	}

	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// Same bytes-to-API mapping as the reference harness: open an in-memory
	// buffer sized to the input and write the raw bytes in verbatim.
	r_core_cmdf(r, "o malloc://%d", (int)size);
	r_io_write_at(r->io, 0, data, size);

	// Anchor: load bin from the opened buffer exactly like the reference
	// harness so the PoC still reaches r_bin_object_set_items -> sections.
	r_core_cmd0(r, "oba 0");

	// EXPLORE: drive the same opened buffer through the search path so hits
	// invoke _cb_hit and r_str_utf16_encode with a search-controlled length.
	// Enable the "show hit context" mode (search.show) that makes _cb_hit
	// build the UTF-16 context string, and select UTF-16/string handling.
	r_core_cmd0(r, "e search.show=true");
	r_core_cmd0(r, "e search.flags=false");
	r_core_cmd0(r, "e cfg.bigendian=false");
	r_core_cmd0(r, "s 0");

	// Carve a keyword from the fuzz bytes. Keep it short so per-input work is
	// small; give the fuzzer control of the keyword contents.
	size_t kwlen = (size_t)(data[0]) & 0x1f; // 0..31
	if (kwlen == 0) {
		kwlen = 1;
	}
	if (kwlen > size - 1) {
		kwlen = size - 1;
	}

	// Build a hex-pair keyword string "/x <hexbytes>" from the carved bytes so
	// it maps directly to search-keyword bytes without re-encoding semantics.
	char *hex = (char *)malloc(kwlen * 2 + 1);
	if (hex) {
		static const char *H = "0123456789abcdef";
		for (size_t i = 0; i < kwlen; i++) {
			ut8 b = data[1 + i];
			hex[i * 2] = H[(b >> 4) & 0xf];
			hex[i * 2 + 1] = H[b & 0xf];
		}
		hex[kwlen * 2] = 0;

		// Hex search over the whole buffer: a hit calls _cb_hit.
		char *cmd = r_str_newf("/x %s", hex);
		if (cmd) {
			r_core_cmd0(r, cmd);
			free(cmd);
		}
		free(hex);
	}

	// Also run a UTF-16/string search so the R_SEARCH_KEYWORD_TYPE_STRING
	// branch of _cb_hit (which calls r_str_utf16_encode on buf+prectx with a
	// search-controlled length) is exercised. Use the carved bytes as the
	// keyword text; copy to a NUL-terminated buffer.
	{
		char *kw = (char *)malloc(kwlen + 1);
		if (kw) {
			memcpy(kw, data + 1, kwlen);
			// strip embedded NULs/newlines/quotes so the command parses as one token
			for (size_t i = 0; i < kwlen; i++) {
				unsigned char c = (unsigned char)kw[i];
				if (c == 0 || c == '\n' || c == '\r' || c == '"' ||
				    c == ';' || c == '|' || c == '`' || c == '@' ||
				    c == '>' || c == '<' || c == ' ') {
					kw[i] = 'A';
				}
			}
			kw[kwlen] = 0;

			// wide-string search "/w" drives UTF-16 keyword handling
			char *cmdw = r_str_newf("/w %s", kw);
			if (cmdw) {
				r_core_cmd0(r, cmdw);
				free(cmdw);
			}
			// plain string search "/ " as another string-typed path
			char *cmds = r_str_newf("/ %s", kw);
			if (cmds) {
				r_core_cmd0(r, cmds);
				free(cmds);
			}
			free(kw);
		}
	}

	r_core_free(r);
	return 0;
}