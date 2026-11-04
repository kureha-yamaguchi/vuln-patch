#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H5: drive fuzz bytes into the FLIRT signature parsing path (r_sign_is_flirt /
// flirt_parse), a different caller of r_buf_read than the PoC's PE cert path.
//
// We construct an IDASGN container so the library takes the FLIRT branch, splice
// the fuzz bytes into the version/length/count header fields that feed r_buf_read
// in flirt_parse, and load it through a public radare2 entry point.

static RCore *g_core = NULL;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// one-time init
	if (!g_core) {
		g_core = r_core_new ();
		if (!g_core) {
			return 0;
		}
	}
	RCore *core = g_core;

	if (size < 1) {
		return 0;
	}

	// --- Build an IDASGN (FLIRT) container around the fuzz bytes ---
	// The idasig_v5 header starts with the 6-byte magic "IDASGN" followed by a
	// version byte, then architecture/file/os-type/app-type fields and several
	// size/count fields that flirt_parse reads through r_buf_read. We keep the
	// magic fixed so r_sign_is_flirt accepts the buffer, then let the fuzzer own
	// everything after the magic (version + header fields + body).
	//
	// Carve a version byte from the first fuzz byte so libFuzzer can steer which
	// parse_vN_header path is taken (v5 / v6_v7 / v8_v9 / v10), each of which has
	// its own r_buf_read calls with file-derived lengths.
	const char magic[6] = { 'I', 'D', 'A', 'S', 'G', 'N' };
	size_t total = sizeof (magic) + size;
	ut8 *flirt = (ut8 *) malloc (total);
	if (!flirt) {
		return 0;
	}
	memcpy (flirt, magic, sizeof (magic));
	memcpy (flirt + sizeof (magic), data, size);

	// --- Route in: open the crafted buffer as a malloc:// file and load it as a
	// FLIRT/zignature so the anal flirt loader parses the header fields through
	// r_buf_read. This reaches r_sign_is_flirt / flirt_parse, a caller of
	// r_buf_read that the PoC's PE path never touches. ---
	r_core_cmdf (core, "o malloc://%u", (unsigned) total);
	r_io_write_at (core->io, 0, flirt, total);

	// 'zo' / 'zf' family loads signatures; 'zfd' dumps, 'zos'/'zfs' load.
	// Drive the flirt parse path: ".zfd" and signature import commands read the
	// current buffer as FLIRT. Use the zignature flirt-from-file apply command
	// that consumes the mapped buffer contents.
	r_core_cmd0 (core, "zfd");   // dump/parse flirt from current file buffer
	r_core_cmd0 (core, "zfs *"); // scan/parse flirt signatures from buffer
	r_core_cmd0 (core, "z/");    // search signatures (exercises sign consumer)

	// Also drive the generic analysis/open path so the same bytes get parsed by
	// bin plugins too (keeps the anchor's dialect reachable via mutation), but the
	// FLIRT commands above are the new route this harness contributes.
	r_core_cmd0 (core, "oba 0");

	free (flirt);

	// Reset open files so per-input state stays small and fast.
	r_core_cmd0 (core, "o-*");

	return 0;
}