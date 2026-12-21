#include <stdio.h>
#include <r_core.h>

#include <cstdlib>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 2 || size > 65536) {
		return 0;
	}

	// Use a well-formed Swift function name rather than interpreting arbitrary
	// ELF bytes as mangling syntax. The full 10-bit field controls the encoded
	// identifier length, including values at the output-buffer boundary.
	const size_t name_length =
		1 + ((static_cast<size_t>(data[0]) |
		      (static_cast<size_t>(data[1]) << 8)) & 0x3ff);

	std::string symbol = "_TF4main";
	symbol += std::to_string(name_length);
	for (size_t i = 0; i < name_length; ++i) {
		symbol += static_cast<char>('a' + data[2 + (i % (size - 2 ? size - 2 : 1))] % 26);
	}
	symbol += "fT_T_";

	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// Preserve the reference target's byte-for-byte mapping of the PoC.
	r_core_cmdf(r, "o malloc://%d", static_cast<int>(size));
	r_io_write_at(r->io, 0, data, size);

	char *demangled = r_bin_demangle_swift(symbol.c_str(), false);
	free(demangled);

	r_core_cmd0(r, "oba 0");
	r_core_cmd0(r, "ia");

	r_core_free(r);
	return 0;
}