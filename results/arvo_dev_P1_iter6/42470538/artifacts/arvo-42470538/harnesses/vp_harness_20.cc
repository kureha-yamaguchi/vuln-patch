#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H4: r_bin_object_set_items dispatcher.
//
// Route selected to be DISTINCT from accepted harnesses:
//   - we build a minidump ('MDMP') container in-harness, splice fuzz-owned
//     stream type tags / RVAs / lengths into the directory, then reach
//     r_bin_object_set_items via r_core_bin_load() (-> r_core_bin_load ->
//     r_bin_load_io) rather than the reference harness's "oba 0" / "ia" path.
//   - r_core_bin_load is NOT in the accepted-harness call list, opening a new
//     public entry point into the region. r_bin_object_set_items then
//     unconditionally fans out to cp->fields / cp->symbols / cp->info /
//     cp->sections / cp->mem, every callback trusting file offsets.
//
// The fuzzer owns the directory stream types/RVAs/lengths so that a callback
// OTHER than the recorded sections() path (e.g. fields/info/mem) can read a
// string with an oversized length — the same "length field trusted past the
// copied buffer" root cause.

static RCore *g_core = NULL;

// Minimal MINIDUMP_HEADER layout (matches format/mdmp parsing):
//   ut32 Signature ('MDMP' = 0x504d444d little-endian 'MDMP')
//   ut32 Version
//   ut32 NumberOfStreams
//   ut32 StreamDirectoryRva
//   ut32 CheckSum
//   ut32 TimeDateStamp
//   ut64 Flags
// Each directory entry (MINIDUMP_DIRECTORY):
//   ut32 StreamType
//   ut32 DataSize
//   ut32 Rva

static inline void w32(uint8_t *p, uint32_t v) {
	p[0] = v & 0xff; p[1] = (v >> 8) & 0xff;
	p[2] = (v >> 16) & 0xff; p[3] = (v >> 24) & 0xff;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!g_core) {
		g_core = r_core_new ();
		if (!g_core) {
			return 0;
		}
		r_config_set_i (g_core->config, "scr.interactive", 0);
		r_config_set_i (g_core->config, "cfg.debug", 0);
	}

	// Need a few bytes to carve controlling fields.
	if (size < 16) {
		return 0;
	}

	// Carve fuzz-owned stream directory fields.
	// Number of streams: keep small but >1 to force multi-stream dispatch.
	uint32_t nstreams = (data[0] % 6) + 1;

	// Build an MDMP container:
	//   [header 32 bytes][payload = fuzz data][directory of nstreams entries]
	// We place the directory AFTER the payload so that RVA/length fields the
	// fuzzer drives can point anywhere inside (or past) the buffer.
	size_t hdr_sz = 32;
	size_t dir_entry_sz = 12;
	size_t dir_sz = (size_t)nstreams * dir_entry_sz;
	size_t payload_sz = size; // splice entire fuzz input as payload region
	size_t total = hdr_sz + payload_sz + dir_sz;

	uint8_t *buf = (uint8_t *) calloc (1, total);
	if (!buf) {
		return 0;
	}

	size_t dir_off = hdr_sz + payload_sz;

	// Header.
	memcpy (buf, "MDMP", 4);          // Signature
	w32 (buf + 4, 0xa793);            // Version (loose, mirrors PoC-ish bytes)
	w32 (buf + 8, nstreams);          // NumberOfStreams
	w32 (buf + 12, (uint32_t) dir_off); // StreamDirectoryRva
	w32 (buf + 16, 0);                // CheckSum
	w32 (buf + 20, 0);                // TimeDateStamp
	w32 (buf + 24, 0);                // Flags low
	w32 (buf + 28, 0);                // Flags high

	// Payload = raw fuzz bytes (same bytes-to-API mapping as reference:
	// no re-encoding, no length prefix).
	memcpy (buf + hdr_sz, data, size);

	// Directory entries: let the fuzzer own StreamType/DataSize/Rva.
	// We derive each field from the fuzz payload so mutations vary which
	// stream callback reads an oversized string, and where it points.
	// Common minidump stream types that mdmp.c walks:
	//   ThreadListStream=3, ModuleListStream=4, MemoryListStream=5,
	//   ExceptionStream=6, SystemInfoStream=7, MiscInfoStream=15, ...
	static const uint32_t stream_types[] = {
		3, 4, 5, 6, 7, 9, 10, 11, 12, 13, 14, 15, 16, 21, 22
	};
	const uint32_t nst = sizeof (stream_types) / sizeof (stream_types[0]);

	for (uint32_t i = 0; i < nstreams; i++) {
		uint8_t *e = buf + dir_off + (size_t) i * dir_entry_sz;

		// Pull controlling bytes from the fuzz payload; wrap around.
		size_t base = ((size_t) i * 7 + 1) % (size ? size : 1);
		uint32_t t_sel = (uint32_t) data[base % size];
		uint32_t stype = stream_types[t_sel % nst];

		// DataSize and Rva: give libFuzzer the whole range (NOT clamped
		// to safe values) so the string length/offset can exceed buffer.
		uint32_t dsz = 0, rva = 0;
		if (base + 4 <= size) {
			dsz = (uint32_t) data[base] |
			      ((uint32_t) data[(base + 1) % size] << 8) |
			      ((uint32_t) data[(base + 2) % size] << 16) |
			      ((uint32_t) data[(base + 3) % size] << 24);
		} else {
			dsz = (uint32_t) data[base % size];
		}
		size_t rbase = (base + 4) % (size ? size : 1);
		if (rbase + 4 <= size) {
			rva = (uint32_t) data[rbase] |
			      ((uint32_t) data[(rbase + 1) % size] << 8) |
			      ((uint32_t) data[(rbase + 2) % size] << 16) |
			      ((uint32_t) data[(rbase + 3) % size] << 24);
		} else {
			rva = (uint32_t) data[rbase % size];
		}

		w32 (e + 0, stype);
		w32 (e + 4, dsz);
		w32 (e + 8, rva);
	}

	// Open an in-memory file sized to our container, then overwrite its
	// bytes with the crafted MDMP.
	r_core_cmdf (g_core, "o malloc://%zu", total);
	r_io_write_at (g_core->io, 0, buf, total);

	// NEW ROUTE: drive the parsed container into r_bin_object_set_items via
	// the public r_core_bin_load entry point (not "oba"/"ia" like the
	// reference harness). This calls r_core_bin_load -> r_bin_load_io ->
	// r_bin_load_io2 -> r_bin_file_new_from_bytes -> r_bin_object_new ->
	// r_bin_object_set_items, which fans out to every stream callback.
	r_core_bin_load (g_core, NULL, UT64_MAX);

	// Also exercise the dispatcher's downstream consumers so field/info/mem
	// callbacks that were populated get walked (strings, symbols, etc).
	r_core_cmd0 (g_core, "i");
	r_core_cmd0 (g_core, "iS");
	r_core_cmd0 (g_core, "is");

	// Reset state between inputs to keep per-input work small and avoid
	// unbounded binfile accumulation.
	r_bin_file_delete_all (g_core->bin);
	r_io_close_all (g_core->io);

	free (buf);
	return 0;
}