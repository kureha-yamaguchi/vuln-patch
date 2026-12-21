#include <stdio.h>
#include <r_core.h>

#include <cstdlib>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 5 || size > 1024 * 1024) {
		return 0;
	}

	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// Preserve the reference harness's mapping of the complete input to IO.
	r_core_cmdf(r, "o malloc://%d", static_cast<int>(size));
	r_io_write_at(r->io, 0, data, size);

	// Build a complete Swift function symbol rather than passing arbitrary
	// ELF bytes to the demangler. The 11-bit name length spans 1..2048,
	// including both sides of its fixed output-buffer boundary.
	const size_t name_len =
		1 + static_cast<size_t>(data[3]) +
		(static_cast<size_t>(data[4] & 7) << 8);

	std::string symbol = "TFC4main3Foo";
	symbol += std::to_string(name_len);
	for (size_t i = 0; i < name_len; ++i) {
		symbol += static_cast<char>('a' + data[(5 + i) % size] % 26);
	}
	symbol += "fT_T_";

	char *demangled = r_bin_demangle_swift(symbol.c_str(), false);
	std::free(demangled);

	r_core_cmd0(r, "oba 0");
	r_core_cmd0(r, "ia");
	r_core_free(r);
	return 0;
}