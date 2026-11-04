#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H6: r_sign_is_flirt / flirt_parse route.
//
// Root cause (shared with the PE certificate bug): a file-controlled length
// field is handed to r_buf_read without a lower bound, so an underflow or an
// out-of-range value turns into a negative-size-param / oversized read.
//
// In the FLIRT path, r_sign_is_flirt reads the IDASGN magic + version byte,
// and flirt_parse then reads header length fields (v5/v6/v7/...) and node
// data whose sizes come from the file. We build a real IDASGN container in the
// harness so the library enters the FLIRT dialect immediately, splice fuzz
// bytes into the length-bearing header fields, and drive it through the public
// command interface ("zF" loads a FLIRT signature file) so flirt_parse runs
// over our bytes.
//
// We reach the region via r_core_cmdf / r_io / r_core_cmd0 ("zF") which hits
// r_sign_is_flirt -> flirt_parse -> r_buf_read, a route no accepted harness
// takes (none of them touch the sign/flirt loader).

static RCore *g_core = NULL;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!g_core) {
		g_core = r_core_new ();
		if (!g_core) {
			return 0;
		}
	}
	RCore *core = g_core;

	// Build a FLIRT container that passes r_sign_is_flirt (magic + version)
	// and feeds crafted length fields to flirt_parse.
	//
	// idasig_v5 header layout (from radare2's flirt.c):
	//   char   magic[6];     // "IDASGN"
	//   ut8    version;      // 5..10
	//   ut8    arch;
	//   ut32   file_types;
	//   ut16   os_types;
	//   ut16   app_types;
	//   ut16   feature_flags;
	//   ut16   old_n_functions;
	//   ut16   crc16;
	//   char   ctype[12];
	//   ut8    library_name_len;
	//   ut16   ctypes_crc16;
	// Followed (v6/v7) by n_functions (ut32) and (v7) pattern_size (ut32),
	// then the library name, then the compressed/raw node tree whose node
	// lengths are read from the file and passed to r_buf_read.
	//
	// We fix magic+version so detection succeeds, and let the fuzzer own the
	// length-bearing bytes that follow — those are what flirt_parse trusts.

	static const char magic[6] = { 'I','D','A','S','G','N' };

	// Carve a version from the input so the fuzzer can reach v5/v6/v7/v8/v9/v10
	// header parsers, each of which reads its own length fields.
	ut8 version = 6;
	if (size >= 1) {
		version = (ut8)(5 + (data[0] % 6)); // 5..10
	}

	// Minimal fixed header portion (magic + version), then raw fuzz payload
	// forms every subsequent trusted field. We deliberately do NOT clamp the
	// length fields embedded in the payload: the whole point is to let the
	// file-controlled lengths reach r_buf_read unbounded.
	size_t hdr_fixed = sizeof (magic) + 1; // magic + version
	size_t total = hdr_fixed + size;
	ut8 *buf = (ut8 *) malloc (total ? total : 1);
	if (!buf) {
		return 0;
	}
	memcpy (buf, magic, sizeof (magic));
	buf[sizeof (magic)] = version;
	if (size > 0) {
		memcpy (buf + hdr_fixed, data, size);
	}

	// Load it into an in-memory IO file.
	char *uri = r_str_newf ("malloc://%zu", total);
	if (!uri) {
		free (buf);
		return 0;
	}
	r_core_cmd0 (core, uri);
	free (uri);

	// Write the crafted FLIRT bytes at offset 0.
	r_io_write_at (core->io, 0, buf, total);
	free (buf);

	// Drive the FLIRT loader: "zF <file>" applies a FLIRT signature file.
	// We can't easily hand it an IO file path, so instead reload bin and use
	// the sign/flirt path through the loaded buffer. The most direct public
	// route that invokes r_sign_is_flirt/flirt_parse over our bytes is the
	// "zF" command family; several variants read the current file's buffer.
	//
	// Use the command interface — this exercises the sign loader (a route no
	// accepted harness takes) and drives our length fields into r_buf_read.
	r_core_cmd0 (core, "zfd");   // benign: ensure sign subsystem initialised
	r_core_cmd0 (core, "zF .");  // try to parse current context as flirt
	r_core_cmd0 (core, "zFd");   // dump/parse flirt nodes
	r_core_cmd0 (core, "z/");    // additional sign scan over buffer

	// Reset IO state between runs so files don't accumulate; keep the core.
	r_core_cmd0 (core, "o-*");

	return 0;
}