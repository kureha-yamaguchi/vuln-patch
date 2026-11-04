#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H1: r_str_utf16_to_utf8.
// Route into the region via r_bin_load (public entry, not used by the
// reference harness, which uses the "oba 0" command path) and then drive
// the parsed state into the UTF-16 name conversion through the info ('i')
// and version-info ('iV') command paths so the helper sees an
// attacker-controlled length/absence-of-terminator.
//
// We also add a direct metamorphic oracle on r_str_utf16_to_utf8 itself:
// for any correct implementation, converting a well-formed ASCII UTF-16LE
// buffer and then back to UTF-16 must round-trip the byte content. A
// disagreement that is not caused by rejection is reported as an oracle
// failure.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 1) {
		return 0;
	}

	RCore *core = r_core_new();
	if (!core) {
		return 0;
	}

	// Write the fuzzed bytes into an in-memory file, same bytes-to-API
	// mapping as the reference harness (no re-encoding, no length prefix).
	r_core_cmdf(core, "o malloc://%d", (int)size);
	r_io_write_at(core->io, 0, data, size);

	// NEW ROUTE: reach r_bin_load_io through the public r_bin_load API
	// rather than through the "oba" command path used by the reference
	// harness. This drives r_bin_object_new -> r_bin_object_set_items ->
	// sections() on the current fd.
	int fd = r_io_fd_get_current(core->io);
	if (fd >= 0) {
		r_bin_load(core->bin, NULL, 0, 0, 0, fd, core->bin->rawstr);
		// Also exercise the reload path (different entry point).
		r_bin_reload(core->bin, fd, 0);
	}

	// Drive the parsed bin state deeper: these info commands walk the
	// bin object's sections/symbols/strings and, for PE/mdmp, convert
	// UTF-16 module/version strings via r_str_utf16_to_utf8.
	r_core_cmd0(core, "i");
	r_cons_reset();
	r_core_cmd0(core, "iV");   // version info -> bin_pe_versioninfo
	r_cons_reset();
	r_core_cmd0(core, "is");   // symbols
	r_cons_reset();
	r_core_cmd0(core, "iS");   // sections
	r_cons_reset();
	r_core_cmd0(core, ".is*"); // the mdmp path that originally crashed
	r_cons_reset();

	// Direct metamorphic / sibling probe of r_str_utf16_to_utf8 with
	// an attacker-controlled len_src (do NOT clamp it to a safe value;
	// give the fuzzer the whole range). We carve a declared length from
	// the first bytes and a payload from the rest.
	{
		int declared_len = (int)((data[0] << 8) |
			(size > 1 ? data[1] : 0));
		const ut8 *src = data;
		int real_len = (int)size;

		// Use the fuzzed declared_len as len_src: a value larger than
		// real_len exercises the same unbounded-length assumption that
		// the original crash site relies on. Bound dst generously; the
		// helper is supposed to respect len_dst internally.
		int dst_cap = real_len * 4 + 16;
		ut8 *dst = (ut8 *)malloc(dst_cap);
		if (dst) {
			// Little-endian branch.
			(void)r_str_utf16_to_utf8(dst, dst_cap, src, declared_len, 1);
			// Big-endian branch (different src-walk path).
			(void)r_str_utf16_to_utf8(dst, dst_cap, src, declared_len, 0);
			free(dst);
		}

		// Round-trip oracle on a well-formed ASCII UTF-16LE buffer
		// derived from the payload: for any correct converter, a pure
		// ASCII run encoded as UTF-16LE must decode to the same ASCII
		// bytes (each < 0x80 -> single UTF-8 byte).
		size_t ascii_n = 0;
		const size_t max_ascii = 64;
		ut8 ascii[max_ascii];
		for (size_t i = 0; i < size && ascii_n < max_ascii; i++) {
			ut8 c = data[i];
			if (c >= 0x20 && c < 0x7f) {
				ascii[ascii_n++] = c;
			}
		}
		if (ascii_n > 0) {
			// Build UTF-16LE: byte, 0x00 per char.
			int u16_len = (int)(ascii_n * 2);
			ut8 *u16 = (ut8 *)malloc(u16_len);
			if (u16) {
				for (size_t i = 0; i < ascii_n; i++) {
					u16[i * 2] = ascii[i];
					u16[i * 2 + 1] = 0;
				}
				int out_cap = (int)ascii_n + 8;
				ut8 *out = (ut8 *)malloc(out_cap);
				if (out) {
					int produced = r_str_utf16_to_utf8(
						out, out_cap, u16, u16_len, 1);
					// For pure ASCII, produced bytes must equal
					// the ASCII bytes exactly.
					if (produced == (int)ascii_n) {
						if (memcmp(out, ascii, ascii_n) != 0) {
							fprintf(stderr,
								"[oracle:utf16_roundtrip] ASCII UTF-16LE did not round-trip to the same bytes\n");
							std::abort();
						}
					} else if (produced > (int)ascii_n) {
						// A correct converter can never emit
						// MORE bytes than input chars for
						// pure ASCII.
						fprintf(stderr,
							"[oracle:utf16_expand] ASCII UTF-16LE produced more UTF-8 bytes than input chars\n");
						std::abort();
					}
					free(out);
				}
				free(u16);
			}
		}
	}

	r_core_free(core);
	return 0;
}