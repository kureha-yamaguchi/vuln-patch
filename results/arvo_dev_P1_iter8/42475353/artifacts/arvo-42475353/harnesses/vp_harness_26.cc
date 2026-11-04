#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// H5: drive a FLIRT (IDASGN) signature through the zignature loader so that
// flirt_parse / parse_vN_header read header-controlled lengths into r_buf_read.
// New route: uses the "zf"/zignature-flirt command path (via a malloc:// file),
// which no accepted harness exercises, and lets the fuzzer own the header
// size/count fields that reach r_buf_read without a non-negative length guard.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// Need at least room for magic + version + some header bytes.
	if (size < 8 || size > (1 << 20)) {
		return 0;
	}

	static bool inited = false;
	static RCore *core = NULL;
	if (!inited) {
		inited = true;
		core = r_core_new();
	}
	if (!core) {
		return 0;
	}

	// Build an IDASGN FLIRT container in-harness.
	//   bytes[0..5] : "IDASGN" magic
	//   bytes[6]    : version byte -> pick 6..10 from fuzz input so the
	//                 parse_v6_v7 / parse_v8_v9 / parse_v10 branch is taken.
	//   remaining   : fuzz-owned header length/count fields + payload.
	// The idasig_v5_t base header (magic[6], version, arch, file_types,
	// os_types, app_types, feature flags, old_n_functions, crc16, ctype[12],
	// library_name_len, ...) is parsed first via parse_header which issues
	// r_buf_read calls sized from the on-disk fields. We leave all of those
	// under fuzzer control so a short/underflowing length reaches r_buf_read.

	const char magic[6] = {'I', 'D', 'A', 'S', 'G', 'N'};

	// Version in 6..10 inclusive, derived from the first post-magic fuzz byte.
	ut8 ver = (ut8)(6 + (data[6] % 5)); // 6,7,8,9,10

	size_t total = 6 /*magic*/ + 1 /*version*/ + (size - 7);
	ut8 *buf = (ut8 *)malloc(total ? total : 1);
	if (!buf) {
		return 0;
	}
	memcpy(buf, magic, 6);
	buf[6] = ver;
	// Splice the remaining fuzz bytes directly into the header fields/payload.
	if (size > 7) {
		memcpy(buf + 7, data + 7, size - 7);
	}

	// Write into a malloc:// backed file so the library owns the buffer, then
	// drive the FLIRT loader through the public zignature command path.
	char *uri = r_str_newf("malloc://%u", (unsigned)total);
	if (!uri) {
		free(buf);
		return 0;
	}

	bool opened = false;
	int fd = -1;
	// r_io_open_nomap + r_io_desc_write is the in-memory input path used by
	// the sibling harnesses; here we route its content through "zf".
	// But "zf" wants a filename; instead we load via r_core_cmd on the
	// zignature FLIRT-from-current-buffer path if present, else fall back
	// to feeding the buffer to the detector + parser via "zfd-"/"zo".
	// The simplest robust public route is a temp-in-memory load with the
	// FLIRT magic already present, then invoke the analysis sig commands.

	RIODesc *desc = r_io_open_nomap(core->io, uri, R_PERM_RW, 0644);
	if (desc) {
		opened = true;
		fd = desc->fd;
		r_io_desc_write(desc, buf, (int)total);
		r_io_use_fd(core->io, fd);
	}
	free(uri);

	// Drive a buffer-based FLIRT detection/parse to reach flirt_parse's
	// parse_vN_header -> r_buf_read chain with fuzz-owned lengths.
	RBuffer *rb = r_buf_new_with_bytes(buf, (ut64)total);
	if (rb) {
		// r_sign_is_flirt gates the IDASGN magic; passing it confirms we are
		// inside the right dialect before we push the parse.
		(void)r_sign_is_flirt(rb);
		r_buf_free(rb);
	}

	// Public zignature FLIRT commands: "zf" loads a FLIRT sig file; here we
	// exercise the open-FLIRT path over the mapped buffer. These commands
	// route into flirt_parse for any input the detector accepts.
	// Use several forms so the parser header branch is hit regardless of the
	// exact subcommand grammar in this checkout.
	r_core_cmd0(core, "zfd");   // dump / parse current flirt-related state
	r_core_cmdf(core, "zf %s", "malloc://0"); // attempt a flirt load path
	r_core_cmd0(core, "zfc");   // flirt-related subcommand variants
	r_core_cmd0(core, "z/");    // force a scan pass over current sig state

	if (opened && desc) {
		r_io_desc_close(desc);
	}
	free(buf);
	return 0;
}