#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// MDMP minidump header layout (see libr/bin/format/mdmp/mdmp_specs.h):
//   char[4]  Signature "MDMP"
//   ut16     Version
//   ut16     ImplementationVersion
//   ut32     NumberOfStreams
//   ut32     StreamDirectoryRVA
//   ut32     CheckSum
//   ut32     TimeDateStamp  (or Reserved)
//   ut64     Flags
// The minidump plugin walks NumberOfStreams entries at StreamDirectoryRVA,
// each a MINIDUMP_DIRECTORY { ut32 StreamType; { ut32 DataSize; ut32 RVA } Location }.
// The crash root cause (H7): stream/string RVAs are recorded from the file
// without clamping against buffer size, so a later UTF-16 read overreads.
//
// We carve NumberOfStreams and StreamDirectoryRVA (and a directory blob)
// straight from the fuzzer and splice them into a well-formed header, so the
// library starts inside the MDMP dialect and the fuzzer drives the exact
// fields that control the overread.

static void build_mdmp(const uint8_t *data, size_t size,
                       uint8_t **out, size_t *out_sz) {
	// Minimum to have a header + some payload.
	size_t body = size;
	size_t total = 32 + body;
	if (total < 64) {
		total = 64;
	}
	uint8_t *buf = (uint8_t *)calloc (1, total + 1);
	if (!buf) {
		*out = NULL;
		*out_sz = 0;
		return;
	}

	// Fixed magic + version so bin_mdmp check_bytes() accepts it.
	memcpy (buf, "MDMP", 4);
	// Version field (ut16) + implementation version (ut16).
	buf[4] = 0x93; buf[5] = 0xa7; // Version
	buf[6] = 0x00; buf[7] = 0x00; // ImplementationVersion

	// Carve fuzzer-controlled NumberOfStreams and StreamDirectoryRVA.
	// Give libFuzzer the full range: do NOT clamp to "safe" values.
	ut32 num_streams = 0;
	ut32 dir_rva = 0;
	if (size >= 4) {
		num_streams = (ut32)data[0] | ((ut32)data[1] << 8) |
		              ((ut32)data[2] << 16) | ((ut32)data[3] << 24);
	}
	if (size >= 8) {
		dir_rva = (ut32)data[4] | ((ut32)data[5] << 8) |
		          ((ut32)data[6] << 16) | ((ut32)data[7] << 24);
	}
	// NumberOfStreams (ut32 @ 8)
	buf[8]  = (num_streams >>  0) & 0xff;
	buf[9]  = (num_streams >>  8) & 0xff;
	buf[10] = (num_streams >> 16) & 0xff;
	buf[11] = (num_streams >> 24) & 0xff;
	// StreamDirectoryRVA (ut32 @ 12)
	buf[12] = (dir_rva >>  0) & 0xff;
	buf[13] = (dir_rva >>  8) & 0xff;
	buf[14] = (dir_rva >> 16) & 0xff;
	buf[15] = (dir_rva >> 24) & 0xff;
	// Remaining header fields (CheckSum, TimeDateStamp, Flags) left zeroed.

	// Splice the whole fuzz payload after the 32-byte header: these bytes
	// become the stream directory + stream bodies + string tables that the
	// parser indexes via the (unclamped) RVAs above.
	if (body > 0) {
		memcpy (buf + 32, data, body);
	}

	*out = buf;
	*out_sz = total;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 8 || size > (1 << 20)) {
		return 0;
	}

	uint8_t *mdmp = NULL;
	size_t mdmp_sz = 0;
	build_mdmp (data, size, &mdmp, &mdmp_sz);
	if (!mdmp) {
		return 0;
	}

	RCore *core = r_core_new ();
	if (!core) {
		free (mdmp);
		return 0;
	}

	// Load an in-memory malloc:// buffer and write our MDMP into it.
	r_core_cmdf (core, "o malloc://%d", (int)mdmp_sz);
	r_io_write_at (core->io, 0, mdmp, mdmp_sz);

	int fd = r_io_fd_get_current (core->io);
	if (fd >= 0) {
		// NEW ROUTE #1: r_bin_load_as() — a public entry point that
		// reaches r_bin_load_io -> r_bin_load_io2 -> r_bin_file_new_from_bytes
		// -> r_bin_object_new -> r_bin_object_set_items -> sections, forcing
		// the mdmp plugin so the string RVAs are parsed and dereferenced.
		r_bin_load_as (core->bin, NULL, 0, 0, 0, fd, core->bin->rawstr,
		               0, "mdmp");

		// NEW ROUTE #2: r_bin_reload() — re-run the whole load path over the
		// same fd. Re-parsing re-derives stream/string RVAs from the buffer
		// and hands them to r_str_utf16_to_utf8 again; a fix that only
		// hardened the first-parse path would still overread here.
		r_bin_reload (core->bin, fd, 0);
	}

	// NEW ROUTE #3: r_core_bin_rebase() -> r_bin_object_set_items() directly,
	// bypassing r_bin_object_new. This re-invokes cp->sections on the already
	// parsed (unvalidated) object, re-driving the string read along a path the
	// from_bytes anchor does not take. 'obr' is the command wrapper.
	r_core_cmd0 (core, "obr 0");

	// Also exercise the generic analysis/info paths that walk sections/strings,
	// giving the parsed-but-unclamped object another chance to be dereferenced.
	r_core_cmd0 (core, "ia");
	r_core_cmd0 (core, "iS");
	r_core_cmd0 (core, "iz");

	r_core_free (core);
	free (mdmp);
	return 0;
}