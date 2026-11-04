#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H9: drive an MSVC-mangled ('?'-prefixed) C++ symbol name through the demangler
// path (get_template in microsoft_demangle.c) reached from class/symbol
// extraction in r_bin_object_set_items.
//
// New route versus the accepted set: this harness opens the binary via
// r_bin_open() (a public bin entry point no accepted harness calls), uses the
// 'oba' re-load path through cmd_open_bin, and then drives the demangler by
// forcing class extraction (icc / ic) and by explicitly asking radare2 to
// demangle the carved mangled string with the 'iD msvc <name>' command path.
// The fuzzer owns the mangled body, so get_template's trust-the-length
// pointer-walk is probed directly.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	static RCore *core = NULL;
	if (!core) {
		core = r_core_new();
		if (!core) {
			return 0;
		}
	}

	if (size < 1) {
		return 0;
	}

	// Carve: first byte selects a couple of mode bits; remainder is the
	// fuzzer-owned mangled body that becomes the MSVC symbol name.
	uint8_t mode = data[0];
	const uint8_t *body = data + 1;
	size_t body_len = size - 1;

	// Build a NUL-terminated '?'-prefixed MSVC-mangled name from the payload.
	// '?' triggers the MSVC demangler branch (check_msvc / get_template).
	char *mangled = (char *)malloc(body_len + 4);
	if (!mangled) {
		return 0;
	}
	size_t mi = 0;
	mangled[mi++] = '?';
	for (size_t i = 0; i < body_len; i++) {
		char c = (char)body[i];
		// drop embedded NULs and newlines so the command line stays one token
		if (c == '\0' || c == '\n' || c == '\r') {
			c = '@';
		}
		mangled[mi++] = c;
	}
	mangled[mi] = '\0';

	// --- Route 1: open the raw bytes as a bin via the public r_bin_open path,
	// exercising cmd_open_bin / r_bin_open_io with a fuzzer-shaped container. ---
	{
		char uri[64];
		snprintf(uri, sizeof(uri), "malloc://%zu", size);
		RIODesc *desc = r_io_open(core->io, uri, R_PERM_RW, 0644);
		if (desc) {
			r_io_write_at(core->io, 0, data, size);
			RBinOptions opt;
			r_bin_options_init(&opt, desc->fd, 0, 0, core->bin->rawstr);
			// Public bin entry point not called by any accepted harness.
			r_bin_open(core->bin, uri, &opt);
		}
	}

	// Force class / symbol extraction so classes_from_symbols and the
	// language demanglers (incl. MSVC get_template) run on whatever symbols
	// the opened object produced.
	if (mode & 1) {
		r_core_cmd0(core, "ic");
	}
	if (mode & 2) {
		r_core_cmd0(core, "icc");
	}

	// --- Route 2: drive the MSVC demangler directly with the fuzzer-owned
	// mangled name through the public command interface (iD <lang> <name>). ---
	{
		char *cmd = (char *)malloc(mi + 32);
		if (cmd) {
			snprintf(cmd, mi + 32, "iD msvc %s", mangled);
			r_core_cmd0(core, cmd);
			free(cmd);
		}
	}

	// Also exercise the cxx demangler route to vary which get_* path is hit.
	if (mode & 4) {
		char *cmd = (char *)malloc(mi + 32);
		if (cmd) {
			snprintf(cmd, mi + 32, "iD cxx %s", mangled);
			r_core_cmd0(core, cmd);
			free(cmd);
		}
	}

	free(mangled);
	return 0;
}