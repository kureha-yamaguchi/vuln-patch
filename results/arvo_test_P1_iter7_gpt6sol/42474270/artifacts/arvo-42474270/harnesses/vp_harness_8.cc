#include <stdio.h>
#include <r_core.h>

#include <cstdlib>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size > 1024 * 1024) {
		return 0;
	}

	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// Preserve the reference harness's binary-buffer mapping.
	r_core_cmdf(r, "o malloc://%d", static_cast<int>(size));
	r_io_write_at(r->io, 0, data, size);

	// Enter Microsoft template demangling before loading the PoC as a binary:
	// the vulnerable binary load may crash before any subsequent call runs.
	std::string name = "??$T@";
	for (size_t i = size ? 1 : 0, end = size < 257 ? size : 257;
	     i < end; ++i) {
		unsigned char c = data[i];
		if (!c) {
			break; // Leave the closing @ absent when the input does.
		}
		// Keep command separators out of the command interpreter. In
		// particular, preserve fuzz-controlled '@' template delimiters.
		if (c < '!' || c > '~' || c == ';' || c == '|' ||
		    c == '`' || c == '&') {
			c = 'X';
		}
		name.push_back(static_cast<char>(c));
	}

	std::string command = "iD msvc " + name;
	char *result = r_core_cmd_str_pipe(r, command.c_str());
	std::free(result);

	r_core_cmd0(r, "oba 0");
	r_core_cmd0(r, "ia");

	r_core_free(r);
	return 0;
}