#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H5: r_bin_object_set_items via cp->strings (o->strings = cp->strings(binfile))
//
// Route-in NOT used by the accepted set: we open the in-memory buffer and then
// drive the bin load through the public API r_bin_reload() over the io fd, which
// walks r_bin_load_io -> r_bin_load_io2 -> r_bin_file_new_from_bytes ->
// r_bin_object_new -> r_bin_object_set_items. With R_BIN_REQ_STRINGS active
// (filter_rules default) the dispatcher invokes cp->strings(binfile) on the
// freshly-loaded object. For the mdmp plugin (and any plugin that walks the
// buffer at file-reported offsets/lengths) that strings callback may overread
// the heap buffer allocated in r_bin_mdmp_new_buf via r_buf_set_bytes, i.e. the
// same unchecked-length assumption as the crashing sections() site but reached
// through a different callback slot and a different public entry point.
//
// We build an MDMP container in-harness (fixed magic "MDMP") and splice fuzz
// bytes into the stream-directory count / RVA / size fields so the fuzzer owns
// the controlling values directly, then let mutation vary everything else.

static RCore *g_core = NULL;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 32) {
		return 0;
	}

	// One-time library init; keep the core alive across inputs for speed.
	if (!g_core) {
		g_core = r_core_new ();
		if (!g_core) {
			return 0;
		}
	}
	RCore *core = g_core;

	// ---- Build an MDMP container with fuzzer-controlled stream directory ----
	// MINIDUMP_HEADER layout (little-endian):
	//   0x00 ut32 Signature   = 'PMDM' bytes "MDMP"
	//   0x04 ut32 Version
	//   0x08 ut32 NumberOfStreams      <- fuzzer controlled
	//   0x0C ut32 StreamDirectoryRva   <- fuzzer controlled
	//   0x10 ut32 CheckSum
	//   0x14 ut32 TimeDateStamp
	//   0x18 ut64 Flags
	// Then a stream directory of MINIDUMP_DIRECTORY entries at the RVA:
	//   ut32 StreamType
	//   ut32 DataSize   (Location.DataSize)  <- fuzzer controlled (len_src source)
	//   ut32 Rva        (Location.Rva)       <- fuzzer controlled (src offset source)

	// Carve controlling fields from the first bytes of the fuzz input.
	uint32_t num_streams = (uint32_t)data[0] | ((uint32_t)data[1] << 8);
	uint32_t dir_rva     = (uint32_t)data[2] | ((uint32_t)data[3] << 8) |
	                       ((uint32_t)data[4] << 16);
	uint32_t s_type      = (uint32_t)data[5] | ((uint32_t)data[6] << 8);
	uint32_t s_datasize  = (uint32_t)data[7] | ((uint32_t)data[8] << 8) |
	                       ((uint32_t)data[9] << 16) | ((uint32_t)data[10] << 24);
	uint32_t s_rva       = (uint32_t)data[11] | ((uint32_t)data[12] << 8) |
	                       ((uint32_t)data[13] << 16) | ((uint32_t)data[14] << 24);

	const uint8_t *payload = data + 15;
	size_t payload_len = size - 15;

	// Total file: 32-byte header + fuzzer payload (which may contain the stream
	// directory and any stream bodies). The fuzzer owns offsets, so claimed RVAs
	// can point well past the real allocation -> overread opportunity.
	size_t total = 32 + payload_len;
	uint8_t *file = (uint8_t *)malloc (total);
	if (!file) {
		return 0;
	}
	memset (file, 0, 32);

	// Fixed magic so the mdmp plugin is selected by r_bin_get_binplugin_by_bytes.
	file[0] = 'M'; file[1] = 'D'; file[2] = 'M'; file[3] = 'P';
	// Version
	file[4] = 0x93; file[5] = 0xa7; file[6] = 0x08; file[7] = 0x7f;
	// NumberOfStreams
	file[8]  = (uint8_t)(num_streams & 0xff);
	file[9]  = (uint8_t)((num_streams >> 8) & 0xff);
	file[10] = 0; file[11] = 0;
	// StreamDirectoryRva
	file[12] = (uint8_t)(dir_rva & 0xff);
	file[13] = (uint8_t)((dir_rva >> 8) & 0xff);
	file[14] = (uint8_t)((dir_rva >> 16) & 0xff);
	file[15] = 0;

	// Copy fuzz payload after the header.
	memcpy (file + 32, payload, payload_len);

	// If the directory RVA lands inside our file, splice a well-formed first
	// directory entry there so the fuzzer-controlled DataSize/Rva reliably reach
	// the stream reader even before mutation finds the right spot.
	if (dir_rva + 12 <= total && dir_rva >= 32) {
		uint8_t *d = file + dir_rva;
		d[0] = (uint8_t)(s_type & 0xff);  d[1] = (uint8_t)((s_type >> 8) & 0xff);
		d[2] = 0; d[3] = 0;
		d[4] = (uint8_t)(s_datasize & 0xff);
		d[5] = (uint8_t)((s_datasize >> 8) & 0xff);
		d[6] = (uint8_t)((s_datasize >> 16) & 0xff);
		d[7] = (uint8_t)((s_datasize >> 24) & 0xff);
		d[8]  = (uint8_t)(s_rva & 0xff);
		d[9]  = (uint8_t)((s_rva >> 8) & 0xff);
		d[10] = (uint8_t)((s_rva >> 16) & 0xff);
		d[11] = (uint8_t)((s_rva >> 24) & 0xff);
	}

	// ---- Open the crafted bytes as an in-memory io file ----
	r_core_cmdf (core, "o malloc://%u", (unsigned)total);
	r_io_write_at (core->io, 0, file, total);

	int fd = r_io_fd_get_current (core->io);

	// Route-in: r_bin_reload() is a public bin API NOT used by the accepted set.
	// It drives r_bin_load_io -> ... -> r_bin_object_set_items, which invokes
	// cp->strings(binfile) under R_BIN_REQ_STRINGS -> the H5 site.
	if (fd >= 0) {
		r_bin_reload (core->bin, fd, 0);
	}

	// Also exercise the strings dispatch explicitly via the command interface so
	// the strings callback and set_items chain run even if reload short-circuits.
	r_core_cmd0 (core, "oba 0");
	r_core_cmd0 (core, "izz");  // dump all strings -> strings callback path

	free (file);
	return 0;
}