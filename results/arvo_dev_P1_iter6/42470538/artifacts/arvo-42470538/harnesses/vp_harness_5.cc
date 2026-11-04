#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H5: drive the mdmp parse through r_bin_load_io2's truncation/full-size
// retry path. r_bin_load_io calls r_bin_load_io2 once with MAX_LOAD_SIZE=0
// (full file) and, if that fails, retries with UT64_MAX. We reach it via the
// public r_bin_load_as() entry point (NOT r_bin_load_io / "oba" used by the
// reference harness) so the crash stack enters r_bin_load_as -> r_bin_load_io
// -> r_bin_load_io2 -> r_bin_file_new_from_bytes, a route no accepted harness
// opens.
//
// The root cause: mdmp sections() derives a UTF-16 string pointer/len from
// stream-directory fields parsed by r_bin_mdmp_new_buf, assuming the string is
// inside the copied buffer. By building a valid MDMP container header in the
// harness and splicing fuzz-controlled bytes into the stream count / RVA /
// directory region, we let the fuzzer drive those offsets past the buffer end
// through this distinct entry point.

static RCore *g_core = NULL;

// Minimal MINIDUMP header layout (from mdmp format):
//   ut32 magic          = 'MDMP' (0x504d444d little-endian: "MDMP")
//   ut32 version        (low 16 bits = version, high 16 = implementation)
//   ut32 streams_count
//   ut32 streams_rva    (file offset of the stream directory)
//   ut32 checksum
//   ut32 time_date_stamp
//   ut64 flags
// = 32 bytes.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 48) {
		return 0;
	}

	if (!g_core) {
		g_core = r_core_new ();
		if (!g_core) {
			return 0;
		}
		// Keep it quiet / non-interactive.
		r_config_set_i (g_core->config, "scr.interactive", 0);
		r_config_set_i (g_core->config, "scr.color", 0);
		r_config_set_i (g_core->config, "cfg.debug", 0);
	}

	// Build the mdmp container in the harness so the fuzzer starts inside the
	// right dialect. We keep the fixed magic and a plausible header, then
	// splice the fuzz bytes into the fields that matter: stream count, stream
	// directory RVA, and everything after the header (the stream directory and
	// stream payloads, including module/misc string RVAs and lengths that
	// sections() will trust).
	size_t total = size; // whole buffer length (what r_buf_set_bytes copies)
	uint8_t *buf = (uint8_t *) malloc (total);
	if (!buf) {
		return 0;
	}
	memcpy (buf, data, total);

	// Fixed magic "MDMP".
	buf[0] = 'M'; buf[1] = 'D'; buf[2] = 'M'; buf[3] = 'P';

	// version: low 16 bits. Use a plausible value (0xa793 appears in the PoC),
	// but let the fuzzer still mutate the high bytes via bytes 6..7.
	buf[4] = data[4];
	buf[5] = data[5];
	// bytes 6,7 left from fuzz input (implementation/version high bits)

	// streams_count (offset 8..11): carve directly from fuzz bytes so the
	// fuzzer controls how many stream-directory entries the parser walks.
	// Do NOT clamp to a "safe" value — the whole point is to let this exceed
	// what the buffer actually holds.
	uint32_t streams_count =
		(uint32_t) data[8] | ((uint32_t) data[9] << 8) |
		((uint32_t) data[10] << 16) | ((uint32_t) data[11] << 24);
	memcpy (buf + 8, &streams_count, 4);

	// streams_rva (offset 12..15): file offset of the stream directory.
	// Carve from fuzz bytes but keep it inside the buffer most of the time so
	// the parser actually reaches the directory; the fuzzer can still mutate.
	uint32_t streams_rva =
		(uint32_t) data[12] | ((uint32_t) data[13] << 8) |
		((uint32_t) data[14] << 16) | ((uint32_t) data[15] << 24);
	// Bias toward a readable directory offset so the directory parse proceeds,
	// which is where the string-RVA fields get consumed, but leave the low
	// bits fuzzer-controlled for exploration.
	if (streams_rva >= total) {
		streams_rva = (uint32_t) (32 + (streams_rva % (total - 32 + 1)));
	}
	memcpy (buf + 12, &streams_rva, 4);

	// Open an in-memory RIO desc over the crafted mdmp bytes.
	char uri[64];
	snprintf (uri, sizeof (uri), "malloc://%zu", total);
	RIODesc *desc = r_io_open_nomap (g_core->io, uri, R_IO_READ | R_IO_WRITE, 0644);
	if (!desc) {
		free (buf);
		return 0;
	}
	r_io_use_fd (g_core->io, desc->fd);
	r_io_write_at (g_core->io, 0, buf, total);

	// NEW ROUTE: r_bin_load_as() -> r_bin_load_io() -> r_bin_load_io2() (twice,
	// first with MAX_LOAD_SIZE=0 == full file, then UT64_MAX on failure).
	// This exercises the truncation/full-size retry path through a public bin
	// entry point distinct from the reference harness's "oba"/r_bin_load_io.
	// Force the mdmp plugin by name so the crafted magic is honoured even if
	// autodetect is ambiguous.
	(void) r_bin_load_as (g_core->bin, desc->name, 0, 0, 0, desc->fd,
		g_core->bin->rawstr, 0, "mdmp");

	// Also drive a reload through the same chain (r_bin_reload -> r_bin_load_io
	// -> r_bin_load_io2) so the re-entrant load path over the same fd is
	// exercised; this re-parses the file-controlled stream offsets again.
	(void) r_bin_reload (g_core->bin, desc->fd, 0);

	// Let the library owns desc; do not close/free what it may retain. Close
	// our RIO desc explicitly only if the bin did not take ownership — safe
	// here since we re-create per input and never free buf after bin may have
	// copied it. Free our local staging buffer (the bin copies via
	// r_buf_set_bytes, so this is ours).
	free (buf);

	return 0;
}