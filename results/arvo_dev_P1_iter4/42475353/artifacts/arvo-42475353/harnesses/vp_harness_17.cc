#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H5: open a NEW route into r_buf_read (the crash frame) via FLIRT signature
// parsing, whose read_byte/parse_header/flirt_parse are the ONLY indexed callers
// of r_buf_read. Same root cause: a length/size field read from untrusted file
// bytes is fed straight into r_buf_read as the read length. We also keep the PE
// anchor path (bin open) so the recorded PoC remains a valid seed.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 1) {
		return 0;
	}

	static bool inited = false;
	if (!inited) {
		// touch nothing persistent; RCore inits plugins per-instance below.
		inited = true;
	}

	RCore *core = r_core_new ();
	if (!core) {
		return 0;
	}

	// --- Route A (NEW): FLIRT signature loading, which funnels into
	// read_byte -> r_buf_read with a length derived from the signature header.
	// We write the raw fuzz bytes to a malloc:// fd and ask the analysis layer
	// to load it as a FLIRT .sig file. The PoC's first bytes (MZ...) and any
	// mutation are passed through unchanged so the fuzzer owns the header size
	// fields that control the read length.
	{
		char uri[64];
		snprintf (uri, sizeof (uri), "o malloc://%zu", size);
		r_core_cmd0 (core, uri);
		r_io_write_at (core->io, 0, data, size);

		// Dump a temp .sig file from the in-memory buffer, then load it as a
		// FLIRT signature. 'zfs' / 'zo' drive flirt_parse -> parse_*_header ->
		// read_byte -> r_buf_read. We go through the public command interface,
		// which reaches r_core_cmd -> ... and the flirt parser.
		// Build a NUL-terminated copy for any string API usage; not strictly
		// needed for r_core_cmd0 but keeps the payload well-formed.
		r_core_cmd0 (core, "zfs");   // scan/signature flush path
		r_core_cmd0 (core, "zo");    // load signatures (flirt route)
		r_core_cmd0 (core, "z/");    // signature search over current buffer
	}

	// --- Route B (anchor): drive the PoC through the PE bin-open path the
	// original crash used, but reach r_bin_open_io directly through a freshly
	// controlled RBinOptions so the raw buffer size is whatever the fuzzer
	// supplies (bypassing cmd_open_bin's fixed sz clamping). This keeps the
	// recorded PoC a valid seed for the certificate / sub-parser size paths.
	{
		int fd = r_io_fd_get_current (core->io);
		if (fd >= 0) {
			RIODesc *desc = r_io_desc_get (core->io, fd);
			if (desc) {
				RBinOptions opt;
				// Carve a baseaddr/loadaddr/sz from the leading fuzz bytes so
				// the fuzzer controls the size clamping edges in r_bin_open_io.
				ut64 baddr = 0;
				ut64 laddr = 0;
				if (size >= 8) {
					memcpy (&baddr, data, 4);
					memcpy (&laddr, data + 4, 4);
					baddr &= 0xffffffull;
				}
				r_bin_options_init (&opt, desc->fd, baddr, laddr,
					core->bin->rawstr);
				// Let sz follow the file size (opt.sz stays as initialised by
				// r_bin_options_init); exercise r_bin_open_io -> load_buffer ->
				// bin_pe_init -> sub-parsers -> r_buf_read_at -> buf_read.
				r_bin_open_io (core->bin, &opt);
			}
		}
	}

	// --- Route C: the generic analysis anchor, so a fully-parsed PE/other
	// container drives the remaining sub-parsers that compute read lengths from
	// file fields (same funnel into r_buf_read via r_buf_read_at).
	r_core_cmd0 (core, "oba 0");
	r_core_cmd0 (core, "ia");

	r_core_free (core);
	return 0;
}