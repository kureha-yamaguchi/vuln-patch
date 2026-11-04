#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H5 route: drive the MDMP container through r_bin_reload (a public entry
// point into r_bin_load_io -> r_bin_load_io2 that no accepted harness uses),
// with a buffer whose minidump directory RVAs are carved from the fuzz bytes
// and left unclamped. r_bin_load_io2 allocates buf_bytes sized to the possibly
// truncated read and hands it to the MDMP plugin, whose sections() derives a
// UTF-16 string pointer/length from in-file RVAs that are never checked against
// the buffer size -> overread in r_str_utf16_to_utf8.
//
// The main input mapping matches the reference harness (bytes written into a
// malloc:// IO file via r_io_write_at), so the recorded PoC remains a valid
// seed. We diverge by splicing a fixed MDMP magic/header at the front, carving
// the stream directory count/RVA from the fuzz bytes, and reaching the region
// through r_bin_reload instead of the "oba" command path.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	static RCore *core = NULL;
	if (!core) {
		core = r_core_new ();
		if (!core) {
			return 0;
		}
	}

	if (size < 32) {
		return 0;
	}

	// Build the MDMP container in-harness. The minidump header layout:
	//   0x00: ut32 Signature  'MDMP' (0x504d444d little-endian)
	//   0x04: ut16 Version
	//   0x06: ut16 ImplementationVersion
	//   0x08: ut32 NumberOfStreams
	//   0x0c: ut32 StreamDirectoryRVA
	//   0x10: ut32 CheckSum
	//   0x14: ut32 TimeDateStamp
	//   0x18: ut64 Flags
	// We force the magic/version so the MDMP plugin claims the file, then carve
	// the attacker-controlled directory count and RVA from the fuzz bytes and
	// leave them unclamped so the plugin computes string offsets past the
	// (possibly truncated) backing allocation.
	size_t buflen = size;
	uint8_t *buf = (uint8_t *) malloc (buflen);
	if (!buf) {
		return 0;
	}
	memcpy (buf, data, buflen);

	// Fixed magic 'MDMP'
	buf[0] = 'M';
	buf[1] = 'D';
	buf[2] = 'M';
	buf[3] = 'P';
	// Version word: keep the PoC's 0xa793 to stay in the recognised dialect.
	buf[4] = 0x93;
	buf[5] = 0xa7;

	// Carve NumberOfStreams and StreamDirectoryRVA from the fuzz bytes.
	// These are the controlling fields for the overread: counts/offsets that
	// point past the mapped buffer. We take them from the fuzz input verbatim
	// (no clamping) so libFuzzer owns their full range.
	ut32 num_streams =
		(ut32)data[8] | ((ut32)data[9] << 8) |
		((ut32)data[10] << 16) | ((ut32)data[11] << 24);
	ut32 dir_rva =
		(ut32)data[12] | ((ut32)data[13] << 8) |
		((ut32)data[14] << 16) | ((ut32)data[15] << 24);

	buf[8]  = (ut8)(num_streams & 0xff);
	buf[9]  = (ut8)((num_streams >> 8) & 0xff);
	buf[10] = (ut8)((num_streams >> 16) & 0xff);
	buf[11] = (ut8)((num_streams >> 24) & 0xff);
	buf[12] = (ut8)(dir_rva & 0xff);
	buf[13] = (ut8)((dir_rva >> 8) & 0xff);
	buf[14] = (ut8)((dir_rva >> 16) & 0xff);
	buf[15] = (ut8)((dir_rva >> 24) & 0xff);

	// Open an in-memory IO file sized to our crafted buffer and write it.
	char uri[64];
	snprintf (uri, sizeof (uri), "malloc://%u", (unsigned)buflen);
	r_core_cmdf (core, "o %s", uri);
	r_io_write_at (core->io, 0, buf, buflen);

	int fd = r_io_fd_get_current (core->io);
	free (buf);

	if (fd < 0) {
		// Nothing to drive; clean up the binfile state and return.
		r_bin_file_delete_all (core->bin);
		return 0;
	}

	// NEW ROUTE: r_bin_reload -> r_bin_load_io -> r_bin_load_io2.
	// This public entry point is not exercised by the accepted harnesses for
	// this region and drives the same truncated-buffer -> unchecked-RVA flow.
	// baseaddr carved from remaining bytes to vary the plugin's addressing.
	ut64 baddr = 0;
	if (size >= 24) {
		baddr =
			(ut64)data[16] | ((ut64)data[17] << 8) |
			((ut64)data[18] << 16) | ((ut64)data[19] << 24);
	}
	r_bin_reload (core->bin, fd, baddr);

	// Also take the standard load path to drive the parsed object through
	// r_bin_object_set_items' section callback (sibling entry into the region).
	r_bin_load_io (core->bin, fd, baddr, 0, 0, 0, NULL);

	// Clean up binfiles owned by core->bin so the next input starts fresh;
	// do not free the RCore (reused across inputs for speed).
	r_bin_file_delete_all (core->bin);
	r_core_cmd0 (core, "o-*");

	return 0;
}