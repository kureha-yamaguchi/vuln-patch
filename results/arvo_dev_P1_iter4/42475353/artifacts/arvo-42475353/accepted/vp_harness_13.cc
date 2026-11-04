#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// Build a minimal PE32+ (optional header magic 0x20b) container with the
// SECURITY data directory Size/VirtualAddress carved from fuzz bytes, so the
// PE64 template instantiation of bin_pe_get_certificate performs size-8.
static ut8 *build_pe64(const uint8_t *data, size_t size, size_t *out_len) {
	// We need: DOS header (0x40), PE sig + file header + optional header64 + 16 dirs.
	// e_lfanew points to PE signature.
	const ut32 e_lfanew = 0x80;
	// optional header64 is ~0x70 bytes before data dirs; 16 dirs * 8 = 0x80
	size_t total = e_lfanew + 4 /*PE\0\0*/ + 20 /*file hdr*/ + 0x70 /*opt hdr64*/ + 16 * 8 /*dirs*/ + 0x40;
	if (total < 0x200) total = 0x200;
	ut8 *buf = (ut8 *)calloc (1, total);
	if (!buf) return NULL;

	// DOS header: "MZ"
	buf[0] = 'M'; buf[1] = 'Z';
	// e_lfanew at offset 0x3c
	buf[0x3c] = (ut8)(e_lfanew & 0xff);
	buf[0x3d] = (ut8)((e_lfanew >> 8) & 0xff);
	buf[0x3e] = (ut8)((e_lfanew >> 16) & 0xff);
	buf[0x3f] = (ut8)((e_lfanew >> 24) & 0xff);

	ut8 *p = buf + e_lfanew;
	// PE signature
	p[0] = 'P'; p[1] = 'E'; p[2] = 0; p[3] = 0;
	// COFF File Header (20 bytes) follows PE sig
	ut8 *fh = p + 4;
	// Machine = 0x8664 (AMD64)
	fh[0] = 0x64; fh[1] = 0x86;
	// NumberOfSections = 0
	fh[2] = 0; fh[3] = 0;
	// SizeOfOptionalHeader at offset 16 of file header
	ut16 opt_hdr_size = 0x70 + 16 * 8;
	fh[16] = (ut8)(opt_hdr_size & 0xff);
	fh[17] = (ut8)((opt_hdr_size >> 8) & 0xff);
	// Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE
	fh[18] = 0x02; fh[19] = 0;

	// Optional header64 begins right after file header
	ut8 *oh = fh + 20;
	// Magic = 0x20b (PE32+)
	oh[0] = 0x0b; oh[1] = 0x02;
	// NumberOfRvaAndSizes lives at offset 108 (0x6c) in opt hdr64
	ut32 numdir = 16;
	oh[0x6c] = (ut8)(numdir & 0xff);
	oh[0x6d] = (ut8)((numdir >> 8) & 0xff);
	oh[0x6e] = (ut8)((numdir >> 16) & 0xff);
	oh[0x6f] = (ut8)((numdir >> 24) & 0xff);

	// Data directories begin at opt hdr64 offset 0x70
	ut8 *dirs = oh + 0x70;
	// SECURITY is index 4 (IMAGE_DIRECTORY_ENTRY_SECURITY). Each entry 8 bytes:
	//   VirtualAddress (u32), Size (u32)
	ut8 *sec = dirs + 4 * 8;

	// Carve VirtualAddress and Size directly from fuzz bytes (give full range).
	ut32 vaddr = 0, dsize = 0;
	if (size >= 4) {
		vaddr = (ut32)data[0] | ((ut32)data[1] << 8) |
			((ut32)data[2] << 16) | ((ut32)data[3] << 24);
	}
	if (size >= 8) {
		dsize = (ut32)data[4] | ((ut32)data[5] << 8) |
			((ut32)data[6] << 16) | ((ut32)data[7] << 24);
	} else {
		// default to a value < 8 to exercise the underflow path
		dsize = (size % 8);
	}
	// keep vaddr within file so the vaddr<=bin->size check passes and the
	// size-8 subtraction is what explodes
	vaddr = (ut32)(vaddr % (total ? total : 1));

	sec[0] = (ut8)(vaddr & 0xff);
	sec[1] = (ut8)((vaddr >> 8) & 0xff);
	sec[2] = (ut8)((vaddr >> 16) & 0xff);
	sec[3] = (ut8)((vaddr >> 24) & 0xff);
	sec[4] = (ut8)(dsize & 0xff);
	sec[5] = (ut8)((dsize >> 8) & 0xff);
	sec[6] = (ut8)((dsize >> 16) & 0xff);
	sec[7] = (ut8)((dsize >> 24) & 0xff);

	*out_len = total;
	return buf;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size == 0) {
		return 0;
	}

	// ---- ANCHOR: identical byte-to-API mapping as the reference harness ----
	// Feed the raw PoC bytes to the IO/file path exactly like ia_fuzz.cc so the
	// recorded PoC still drives the PE32 certificate parser the same way.
	{
		RCore *r = r_core_new ();
		if (r) {
			r_core_cmdf (r, "o malloc://%d", (int)size);
			r_io_write_at (r->io, 0, data, size);
			r_core_cmd0 (r, "oba 0");
			r_core_cmd0 (r, "ia");
			r_core_free (r);
		}
	}

	// ---- EXPLORE: NEW ROUTE via r_bin_open on a harness-built PE32+ image ----
	// This drives load_buffer -> Pe64_r_bin_pe_new_buf -> bin_pe_init (PE64
	// template) -> bin_pe_get_certificate with an attacker-controlled SECURITY
	// Size field, through r_bin_open (uncovered entry point) rather than the
	// cmd_open_bin path.
	{
		size_t plen = 0;
		ut8 *pe = build_pe64 (data, size, &plen);
		if (pe) {
			char uri[64];
			snprintf (uri, sizeof (uri), "malloc://%zu", plen);

			RBin *bin = r_bin_new ();
			if (bin) {
				RIO *io = r_io_new ();
				if (io) {
					r_io_bind (io, &bin->iob);
					RIODesc *desc = r_io_open_nomap (io, uri, R_PERM_RW, 0644);
					if (desc) {
						r_io_write_at (io, 0, pe, plen);

						RBinOptions opt;
						r_bin_options_init (&opt, desc->fd, 0, 0, 0);
						// Direct public entry point into the region.
						r_bin_open (bin, uri, &opt);
					}
					r_io_free (io);
				}
				r_bin_free (bin);
			}
			free (pe);
		}
	}

	return 0;
}