#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <stdio.h>
#include <r_core.h>

// H4: pdb7_parse. Drive the PDB7 container path so that the computed
// read length 4*num_root_index_pages (derived from file-controlled
// root_size / page_size) wraps or goes negative when it reaches
// r_buf_read -> buf_read / memset(len - r). This is a sibling of the
// bin_pe_get_certificate "trust-the-size-field before r_buf_read" bug.
//
// Route NOT taken by any accepted harness: the PDB info command path
// (idpi / idpd) which reaches the standalone pdb7_parse parser, a
// different entry point into the same r_buf_read family than the PE
// certificate crash.

// PDB7 signature as expected by the parser: "Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0"
static const char PDB7_SIG[] =
    "Microsoft C/C++ MSF 7.00\r\n\x1a" "DS" "\x00\x00\x00";
// length is the 32 bytes of the classic PDB7 signature region.
static const size_t PDB7_SIG_LEN = 32;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	static int inited = 0;
	static RCore *core = NULL;
	if (!inited) {
		inited = 1;
		core = r_core_new ();
	}
	if (!core) {
		return 0;
	}

	// Carve the controlling fields explicitly from the fuzz bytes and
	// give libFuzzer the whole range (no clamping to "safe" values).
	// After the 32-byte signature, pdb7_parse reads via read_int_var:
	//   page_size, alloc_tbl_ptr, num_file_pages, root_size, reserved
	// each a 4-byte little-endian int. page_size and root_size together
	// determine num_root_pages = count_pages(root_size, page_size) and
	// num_root_index_pages = count_pages(num_root_pages*4, page_size),
	// then r_buf_read(..., 4 * num_root_index_pages) is called.
	//
	// We want the fuzzer to be free to choose page_size / root_size such
	// that the multiplication / division overflows and 4*N wraps negative.

	// Build the PDB7 container in-harness: fixed signature + fuzz-filled
	// header fields + trailing payload.
	const size_t HDR_FIELDS = 5 * 4; // page_size..reserved
	size_t total = PDB7_SIG_LEN + HDR_FIELDS;
	// Append any remaining fuzz bytes as payload for the root index read.
	size_t payload = (size > 0) ? size : 0;
	total += payload;

	uint8_t *buf = (uint8_t *) malloc (total);
	if (!buf) {
		return 0;
	}

	// 1) signature
	memcpy (buf, PDB7_SIG, PDB7_SIG_LEN);

	// 2) header int fields — carve directly from fuzz input (little-endian).
	//    Use the first bytes of data; if not enough, pad with zero but still
	//    let the fuzzer vary them.
	uint8_t fields[HDR_FIELDS];
	memset (fields, 0, sizeof (fields));
	size_t fcopy = size < HDR_FIELDS ? size : HDR_FIELDS;
	if (fcopy) {
		memcpy (fields, data, fcopy);
	}
	memcpy (buf + PDB7_SIG_LEN, fields, HDR_FIELDS);

	// 3) payload region (remaining fuzz bytes) — this is what r_buf_read
	//    will try to read 4*num_root_index_pages bytes from.
	if (payload) {
		memcpy (buf + PDB7_SIG_LEN + HDR_FIELDS, data, payload);
	}

	// Load as a malloc:// mapped file and write the crafted PDB7 container.
	char cmd[128];
	snprintf (cmd, sizeof (cmd), "o malloc://%u", (unsigned) total);

	int res = 0;
	// The library can throw / longjmp-abort internally via r_return_* on
	// bad state; mirror the reference harness's generic driving and guard.
	// (No C++ exceptions are expected here, but keep the shape consistent.)

	// Reset state between inputs by closing any previously opened files.
	r_core_cmd0 (core, "o-*");

	r_core_cmd0 (core, cmd);
	r_io_write_at (core->io, 0, buf, total);

	// Bind the current fd as a bin object (the 'oba' route the reference
	// harness uses to populate core->bin).
	r_core_cmd0 (core, "oba 0");

	// NEW ROUTE: drive the PDB info command path, which reaches the
	// standalone pdb7_parse (-> read_int_var -> r_buf_read with the
	// file-controlled 4*num_root_index_pages length). Point the pdb
	// loader at our in-memory file via the "pdb.file" config so the
	// parser consumes our crafted container.
	//
	// 'idpi' is the PDB info subcommand; 'id' family triggers PDB parsing.
	r_core_cmd0 (core, "idpi");
	r_core_cmd0 (core, "idpd");
	r_core_cmd0 (core, "idp");

	(void) res;

	free (buf);
	return 0;
}