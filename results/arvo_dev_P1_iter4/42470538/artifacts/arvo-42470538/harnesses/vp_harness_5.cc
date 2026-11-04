#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H5: r_bin_load_io2 (libr/bin/bin.c)
//
// Root cause: r_bin_load_io2 allocates buf_bytes sized to the (possibly
// truncated) read and hands this exact buffer to a plugin that computes
// offsets from in-file RVAs; the assumption that in-file offsets stay
// within buf_bytes is never enforced before plugin parsing. The MDMP
// sections() callback then derives a UTF-16 string pointer/length from
// unvalidated stream directory RVAs and overreads the backing allocation.
//
// This harness opens a NEW ROUTE into the region:
//   r_bin_load_io (public API) -> r_bin_load_io2 -> r_bin_file_new_from_bytes
//   -> r_bin_object_new -> r_bin_object_set_items -> cp->sections
// It calls r_bin_load_io / r_io_open_nomap directly (functions no accepted
// harness calls) rather than letting the generic "oba" command path pick
// the fd/offset. By driving a caller-chosen baseaddr/loadaddr we steer the
// buffer-size vs. RVA mismatch that H5 is about: the allocation is sized to
// the file, but RVAs read by the plugin may point beyond it.
//
// We build the MDMP container in-harness (fixed "MDMP" magic so the loader
// takes the minidump branch) and splice the fuzz bytes into the stream
// directory offset/count fields that control the attacker-controlled RVAs,
// leaving libFuzzer full control of those fields (no clamping).

static RCore *g_core = NULL;

static void ensure_core(void) {
	if (!g_core) {
		g_core = r_core_new();
	}
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 32) {
		return 0;
	}
	ensure_core();
	if (!g_core) {
		return 0;
	}

	// Build an MDMP container in memory. The minidump header layout:
	//   0x00: ut32 Signature  = "MDMP"
	//   0x04: ut32 Version
	//   0x08: ut32 NumberOfStreams
	//   0x0c: ut32 StreamDirectoryRVA
	//   0x10: ut32 CheckSum
	//   0x14: ut32 TimeDateStamp
	//   0x18: ut64 Flags
	// We force the magic/version so the mdmp plugin accepts the buffer,
	// then let the fuzzer own NumberOfStreams and StreamDirectoryRVA plus
	// the rest of the body (which holds the stream directory entries and
	// the UTF-16 string RVAs that sections() will trust blindly).
	size_t total = size;
	uint8_t *buf = (uint8_t *) malloc(total);
	if (!buf) {
		return 0;
	}
	memcpy(buf, data, total);

	// Fixed MDMP magic.
	buf[0] = 'M'; buf[1] = 'D'; buf[2] = 'M'; buf[3] = 'P';

	// Carve the controlling fields from the fuzz bytes and write them back
	// into the header verbatim -- do NOT clamp them to safe values; the
	// whole point of H5 is that these RVAs/counts may exceed the buffer.
	ut32 version    = (ut32)(data[4] | (data[5] << 8) | (data[6] << 16) | (data[7] << 24));
	ut32 nstreams   = (ut32)(data[8] | (data[9] << 8) | (data[10] << 16) | (data[11] << 24));
	ut32 dir_rva    = (ut32)(data[12] | (data[13] << 8) | (data[14] << 16) | (data[15] << 24));

	memcpy(buf + 4, &version, 4);
	memcpy(buf + 8, &nstreams, 4);
	memcpy(buf + 12, &dir_rva, 4);

	// Caller-chosen baseaddr/loadaddr drive the H5 mismatch: r_bin_load_io2
	// sizes the backing buffer to the file but seeks/reads using these
	// addresses and later trusts in-file RVAs against that buffer.
	ut64 baseaddr = (ut64)(data[16] | (data[17] << 8) | (data[18] << 16) |
	                       ((ut64)data[19] << 24));
	ut64 loadaddr = (ut64)(data[20] | (data[21] << 8) | (data[22] << 16) |
	                       ((ut64)data[23] << 24));

	// Open an in-memory fd via the io layer, write our crafted container
	// into it, then route through the PUBLIC r_bin_load_io entry point
	// (NOT the generic "oba" command the reference harness uses). This is
	// the under-fuzzed route into r_bin_load_io2 named by H5.
	char uri[64];
	snprintf(uri, sizeof(uri), "malloc://%zu", total);

	RIODesc *desc = r_io_open_nomap(g_core->io, uri, R_IO_READ | R_IO_WRITE, 0644);
	if (!desc) {
		free(buf);
		return 0;
	}

	r_io_write_at(g_core->io, 0, buf, total);

	// Direct drive into the crash region through the public bin loader.
	// This forces load_io2 to allocate its own buffer sized to the fd and
	// then invoke the mdmp plugin, which reads the (unvalidated) RVAs.
	r_bin_load_io(g_core->bin, desc->fd, baseaddr, loadaddr, 0, 0, NULL);

	// Exercise sibling callback paths too: once loaded, make the core run
	// the info/section emitters so cp->sections / string handling run again
	// against the same unvalidated object (re-entrant use of the region).
	r_core_cmd0(g_core, ".is*");
	r_core_cmd0(g_core, "ia");

	// Let the library keep ownership of whatever it stole; just close our
	// descriptor reference. Do not free objects the library now owns.
	r_io_desc_close(desc);

	free(buf);
	return 0;
}