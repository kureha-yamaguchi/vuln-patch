#include <stdio.h>
#include <r_core.h>

#include <cstdlib>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// Preserve the reference harness's byte-for-byte binary input.
	r_core_cmdf(r, "o malloc://%d", size);
	r_io_write_at(r->io, 0, data, size);

	// Use a complete Swift class name. Fuzz bytes control the encoded
	// component length, including values around and beyond the output
	// buffer boundary; the component itself stays syntactically simple.
	if (size >= 5) {
		const size_t name_len =
			static_cast<size_t>(data[0]) |
			(static_cast<size_t>(data[4]) << 8);
		if (name_len != 0) {
			std::string symbol = "TtC1A";
			symbol += std::to_string(name_len);
			symbol.append(name_len, 'B');
			char *result = r_bin_demangle_swift(symbol.c_str(), false);
			free(result);
		}
	}

	r_core_cmd0(r, "oba 0");
	r_core_cmd0(r, "ia");

	r_core_free(r);
	return 0;
}