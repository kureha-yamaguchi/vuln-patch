#include <stdio.h>
#include <r_core.h>

#include <cstdlib>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 4 || size > 65536) {
		return 0;
	}

	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// Preserve the reference harness's mapping of the entire input to IO.
	r_core_cmdf(r, "o malloc://%d", static_cast<int>(size));
	r_io_write_at(r->io, 0, data, size);

	// Exercise the sibling API before "oba 0" can encounter the seeded crash.
	// The two-byte length retains its full range, including the boundary of
	// the demangler's output buffer.
	const size_t name_len = static_cast<size_t>(data[0]) |
		(static_cast<size_t>(data[1]) << 8);
	std::string symbol = "TFC4main";
	symbol += std::to_string(name_len);

	const size_t payload_len = size - 4;
	for (size_t i = 0; i < name_len; ++i) {
		const uint8_t b = payload_len ? data[4 + i % payload_len] : 0;
		symbol.push_back(static_cast<char>('a' + b % 26));
	}
	symbol.push_back((data[2] & 1) ? 'f' : 'g');
	symbol.push_back((data[3] & 1) ? 'T' : 'S');

	char *demangled = r_bin_demangle_swift(symbol.c_str(), false);
	std::free(demangled);

	r_core_cmd0(r, "oba 0");
	r_core_cmd0(r, "ia");

	r_core_free(r);
	return 0;
}