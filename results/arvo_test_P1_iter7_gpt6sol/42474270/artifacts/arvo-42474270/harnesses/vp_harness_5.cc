#include <stdio.h>
#include <r_core.h>

#include <cstdlib>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 4 || size > 262144) {
		return 0;
	}

	RCore *core = r_core_new();
	if (!core) {
		return 0;
	}

	// Preserve the reference harness's byte-for-byte binary input.
	r_core_cmdf(core, "o malloc://%d", static_cast<int>(size));
	r_io_write_at(core->io, 0, data, size);

	// Swift's decimal identifier length is controlled by the first two fuzz
	// bytes. Supply that many identifier characters so the demangler reaches
	// its output-buffer length check, including the equality boundary.
	const size_t name_len =
		static_cast<size_t>(data[0]) |
		(static_cast<size_t>(data[1]) << 8);
	std::string symbol = "TF4main";
	symbol += std::to_string(name_len);
	symbol.reserve(symbol.size() + name_len + 8);
	for (size_t i = 0; i < name_len; ++i) {
		symbol += static_cast<char>('a' + data[2 + i % (size - 2)] % 26);
	}
	symbol += (data[2] & 1) ? "FT_Si" : "FT_T_";

	char *demangled = r_bin_demangle_swift(symbol.c_str(), false);
	std::free(demangled);

	// Keep the PoC's original binary-load route intact.
	r_core_cmd0(core, "oba 0");
	r_core_cmd0(core, "ia");

	r_core_free(core);
	return 0;
}