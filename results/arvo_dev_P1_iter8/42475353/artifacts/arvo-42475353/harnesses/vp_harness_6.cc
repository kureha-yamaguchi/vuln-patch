#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H5: flirt_parse route. Build an IDASGN (IDA FLIRT) signature container
// in memory, with the version byte and header length/count fields carved
// from the fuzz input, and drive it through the public FLIRT signature load
// command path so parse_vN_header -> r_buf_read sees attacker-controlled
// lengths/counts (the same trust-the-size-field root cause as the PE cert bug).

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	static RCore *core = NULL;
	if (!core) {
		core = r_core_new ();
		if (!core) {
			return 0;
		}
	}
	if (!core) {
		return 0;
	}

	// Minimum bytes to carve a version byte plus some header payload.
	if (size < 8) {
		return 0;
	}

	// The canonical IDA FLIRT magic is "IDASGN" followed by a version byte.
	// Carve the version byte from the fuzz input so the fuzzer can select
	// v5/v6/v7/v8/v9/v10 header parsers (each a separate r_buf_read caller).
	// Give libFuzzer the whole range; do NOT clamp to a "safe" version.
	ut8 version = data[0];

	// Build the FLIRT buffer: fixed magic + fuzzer-chosen version byte,
	// then splice the remaining fuzz bytes verbatim as the header body
	// (which contains the length/count fields parse_vN_header reads and
	// passes to r_buf_read).
	const char magic[6] = { 'I', 'D', 'A', 'S', 'G', 'N' };
	size_t body_len = size - 1; // remaining fuzz bytes become the header body
	size_t total = sizeof (magic) + 1 /*version*/ + body_len;

	ut8 *buf = (ut8 *) malloc (total);
	if (!buf) {
		return 0;
	}
	memcpy (buf, magic, sizeof (magic));
	buf[sizeof (magic)] = version;
	if (body_len) {
		memcpy (buf + sizeof (magic) + 1, data + 1, body_len);
	}

	// Place the signature bytes into an in-memory IO so the FLIRT loader
	// reads through the real RBuffer-backed path (r_buf_read / r_buf_read_at).
	// Open a fresh malloc:// each input; we write the built buffer there.
	char ocmd[64];
	snprintf (ocmd, sizeof (ocmd), "o malloc://%zu", total);

	int ret = 0;
	(void) ret;

	// Route-in work (runs fully on the fixed build before any anchored call):
	// 1) open the in-memory file, 2) write our IDASGN buffer, 3) drive the
	//    FLIRT signature-load command which reaches flirt_parse/parse_vN_header.
	// Wrap each call that can throw / recurse through the command dispatcher.
	try {
		r_core_cmd0 (core, ocmd);
	} catch (...) {
		free (buf);
		return 0;
	}

	try {
		r_io_write_at (core->io, 0, buf, total);
	} catch (...) {
		free (buf);
		return 0;
	}

	// Drive the FLIRT parse through the public signature command family.
	// "zfs <file>" / "zo" load signatures; here we exercise the FLIRT loader
	// against the current file contents. These command strings route into
	// r_sign_is_flirt -> flirt_parse -> parse_vN_header -> r_buf_read, a
	// distinct r_buf_read caller chain that no accepted harness reaches.
	try {
		// Analyze/load signatures from the loaded buffer's backing file.
		// "zfd" dumps, "zfs" scans FLIRT; drive the FLIRT-aware entry points.
		r_core_cmd0 (core, "zfs $$");
	} catch (...) {
		free (buf);
		return 0;
	}

	try {
		// Alternate FLIRT entry: open signatures (the 'zo' family also feeds
		// the FLIRT loader on IDASGN-magic buffers).
		r_core_cmd0 (core, "zo");
	} catch (...) {
		free (buf);
		return 0;
	}

	try {
		// Also drive a plain bin-open over the same buffer so a plugin that
		// sniffs the IDASGN magic (another route into the r_buf_read family)
		// gets a chance to parse header-controlled lengths.
		r_core_cmd0 (core, "oba 0");
	} catch (...) {
		free (buf);
		return 0;
	}

	free (buf);
	return 0;
}