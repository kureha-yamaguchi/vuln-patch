#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H6: reach Pe32_r_bin_pe_new_buf -> bin_pe_init -> bin_pe_get_certificate
// through a different route than the reference harness:
//   - build a PE32 container IN THE HARNESS with a controllable SECURITY
//     data-directory Size/VirtualAddress field carved from the fuzz bytes;
//   - open it and drive r_core_bin_load + the certificate command path ("ic"),
//     which the reference harness never calls.
//
// The root cause: bin_pe_get_certificate does `r_buf_read_at(..., size - 8)`
// where `size` is the SECURITY directory Size read from the file; when
// size < 8 the subtraction underflows to a huge size_t and reaches r_buf_read
// as a negative-size read. We give libFuzzer full control of that field.

// Minimal PE32 layout offsets we construct.
// DOS header: "MZ" at 0, e_lfanew (ut32) at 0x3C pointing to PE header.
// PE header at pe_off: "PE\0\0", COFF file header, then optional header.
// Optional header magic 0x10b (PE32), NumberOfRvaAndSizes >= 5 so that the
// SECURITY directory (index 4) exists. Each data directory entry is
// {VirtualAddress: ut32, Size: ut32}.

static void w16(uint8_t *p, uint16_t v) { p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; }
static void w32(uint8_t *p, uint32_t v) {
	p[0] = v & 0xff; p[1] = (v >> 8) & 0xff;
	p[2] = (v >> 16) & 0xff; p[3] = (v >> 24) & 0xff;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// Need at least some bytes to carve the controlling fields from.
	if (size < 8) {
		return 0;
	}

	// Carve the two controlling fields explicitly from the fuzz input.
	// Give libFuzzer the FULL 32-bit range on both (do not clamp to "safe").
	uint32_t sec_size = (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
	                    ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
	uint32_t sec_vaddr = (uint32_t)data[4] | ((uint32_t)data[5] << 8) |
	                     ((uint32_t)data[6] << 16) | ((uint32_t)data[7] << 24);

	// Build a PE32 container. Layout:
	//   0x00 : MZ header (64 bytes), e_lfanew at 0x3C
	//   0x40 : PE signature "PE\0\0"
	//   0x44 : COFF file header (20 bytes)
	//   0x58 : optional header (magic 0x10b), data dirs after the 28 standard
	//          fields of PE32 optional header + windows-specific fields.
	// We place data directories at a fixed offset and splice in the fuzzed
	// payload after the headers so the certificate "file" is nonempty.

	const uint32_t pe_off = 0x40;
	// PE32 optional header: standard+windows fields before data directories.
	// Standard fields (PE32): 28 bytes up through BaseOfData.
	// Windows-specific fields (PE32): 68 bytes.
	// So data directories begin at optional header offset 96.
	const uint32_t opt_off = pe_off + 4 /*sig*/ + 20 /*coff*/;
	const uint32_t datadir_off = opt_off + 96;
	const uint32_t num_dirs = 16;
	const uint32_t headers_end = datadir_off + num_dirs * 8;

	// Append the fuzz payload as the rest of the "file" so certificate vaddr
	// can point into actual bytes.
	size_t payload_len = size;
	size_t total = headers_end + payload_len;
	if (total < headers_end) {
		return 0;
	}

	uint8_t *buf = (uint8_t *)calloc(1, total + 1);
	if (!buf) {
		return 0;
	}

	// --- DOS header ---
	buf[0] = 'M';
	buf[1] = 'Z';
	w32(buf + 0x3C, pe_off); // e_lfanew

	// --- PE signature ---
	buf[pe_off + 0] = 'P';
	buf[pe_off + 1] = 'E';
	buf[pe_off + 2] = 0;
	buf[pe_off + 3] = 0;

	// --- COFF file header (20 bytes) ---
	uint8_t *coff = buf + pe_off + 4;
	w16(coff + 0, 0x014c);            // Machine = i386
	w16(coff + 2, 0);                 // NumberOfSections = 0
	w32(coff + 4, 0);                 // TimeDateStamp
	w32(coff + 8, 0);                 // PointerToSymbolTable
	w32(coff + 12, 0);                // NumberOfSymbols
	w16(coff + 16, 0xE0);             // SizeOfOptionalHeader
	w16(coff + 18, 0x010F);           // Characteristics (executable image)

	// --- Optional header (PE32) ---
	uint8_t *opt = buf + opt_off;
	w16(opt + 0, 0x010b);             // Magic = PE32
	// Leave most fields zero; set NumberOfRvaAndSizes.
	// NumberOfRvaAndSizes sits at optional header offset 92 (PE32).
	w32(opt + 92, num_dirs);

	// --- Data directories ---
	// SECURITY is index 4. Splice in the carved, attacker-controlled fields.
	uint8_t *secdir = buf + datadir_off + 4 * 8;
	w32(secdir + 0, sec_vaddr);       // VirtualAddress
	w32(secdir + 4, sec_size);        // Size  <-- the underflow driver

	// --- Payload (certificate body region) ---
	memcpy(buf + headers_end, data, payload_len);

	// Initialise radare2 core once.
	static RCore *core = NULL;
	if (!core) {
		core = r_core_new();
		if (!core) {
			free(buf);
			return 0;
		}
	}

	// Route in via a malloc:// mapping, then drive the PE plugin through
	// r_core_bin_load (an uncovered route-in: r_core_bin_load -> ... which
	// reaches r_bin_open -> r_bin_open_io -> r_bin_file_new_from_bytes ->
	// r_bin_object_new -> load_buffer -> Pe32_r_bin_pe_new_buf -> bin_pe_init
	// -> bin_pe_get_certificate), bypassing the per-command cmd_open_bin path
	// that the reference harness used.
	char uri[128];
	snprintf(uri, sizeof(uri), "malloc://%zu", total);

	RCoreFile *cf = r_core_file_open(core, uri, R_PERM_R | R_PERM_W, 0);
	if (cf) {
		int fd = r_io_fd_get_current(core->io);
		r_io_write_at(core->io, 0, buf, total);

		// Drive the PE plugin load through r_core_bin_load — a distinct public
		// entry point none of the accepted harnesses call.
		r_core_bin_load(core, uri, 0);

		// Also exercise the certificate command path over the mapped buffer,
		// re-entering the bin layer through a different command than "ia".
		r_core_cmd0(core, "ic");
		r_core_cmd0(core, "ic.");

		// Clean up this file so the core does not accumulate state across runs.
		(void)fd;
		r_core_cmd0(core, "o-*");
	}

	free(buf);
	return 0;
}