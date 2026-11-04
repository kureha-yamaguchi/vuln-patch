#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H4: r_bin_open_io via r_bin_reload — a sibling entry point into the
// r_bin_open_io -> r_bin_file_new_from_bytes -> r_bin_object_new -> PE path.
// We construct a PE32 container in the harness with the SECURITY data-directory
// Size field carved from fuzz bytes (so it can be < 8, underflowing size-8),
// install it into an RIO fd, then drive r_bin_reload (NOT in the accepted-call
// list) which calls r_bin_open_io on the already-open fd. We also exercise the
// opt->sz clamping path by feeding fuzzer-controlled opt.sz / opt.offset values
// through r_bin_open directly on the same bytes.

static RCore *g_core = NULL;

// Build a minimal PE32 image whose optional-header SECURITY data directory
// carries an attacker-controlled Size and VirtualAddress. Returns a malloc'd
// buffer; *out_len set. The remaining fuzz bytes are spliced into the tail so
// mutation keeps reaching the sub-parsers.
static ut8 *build_pe(const uint8_t *data, size_t size, int *out_len) {
	// Fixed layout:
	//  0x00: "MZ" DOS header, e_lfanew @ 0x3c
	//  0x80: PE signature + file header + optional header (PE32, magic 0x10b)
	// We keep it small; data directory [SECURITY]=index 4.
	const ut32 pe_off = 0x80;
	// optional header for PE32: standard fields + windows-specific + N dirs.
	// We'll place NumberOfRvaAndSizes = 16 directories.
	const ut32 num_dirs = 16;
	// offsets inside PE:
	//   +0 : "PE\0\0"
	//   +4 : COFF file header (20 bytes)
	//   +24: optional header
	const ut32 coff_off = pe_off + 4;
	const ut32 opt_off = coff_off + 20;
	// PE32 optional header: 28 bytes standard + 68 bytes windows + 8*dirs
	const ut32 opt_std = 28;      // through BaseOfData
	const ut32 opt_win = 68;      // ImageBase .. NumberOfRvaAndSizes
	const ut32 dirs_off = opt_off + opt_std + opt_win;
	const ut32 dirs_size = num_dirs * 8;
	ut32 total = dirs_off + dirs_size + 64; // tail room for sections/data

	ut8 *b = (ut8 *)calloc (1, total);
	if (!b) {
		return NULL;
	}
	// DOS header
	b[0] = 'M'; b[1] = 'Z';
	// e_lfanew @ 0x3c
	b[0x3c] = (ut8)(pe_off & 0xff);
	b[0x3d] = (ut8)((pe_off >> 8) & 0xff);
	b[0x3e] = (ut8)((pe_off >> 16) & 0xff);
	b[0x3f] = (ut8)((pe_off >> 24) & 0xff);
	// PE signature
	b[pe_off + 0] = 'P'; b[pe_off + 1] = 'E'; b[pe_off + 2] = 0; b[pe_off + 3] = 0;
	// COFF file header
	// Machine = 0x14c (i386)
	b[coff_off + 0] = 0x4c; b[coff_off + 1] = 0x01;
	// NumberOfSections = 1
	b[coff_off + 2] = 0x01; b[coff_off + 3] = 0x00;
	// SizeOfOptionalHeader = opt_std+opt_win+dirs
	ut16 szopt = (ut16)(opt_std + opt_win + dirs_size);
	b[coff_off + 16] = (ut8)(szopt & 0xff);
	b[coff_off + 17] = (ut8)((szopt >> 8) & 0xff);
	// Characteristics
	b[coff_off + 18] = 0x02; b[coff_off + 19] = 0x01;
	// Optional header magic = 0x10b (PE32)
	b[opt_off + 0] = 0x0b; b[opt_off + 1] = 0x01;
	// NumberOfRvaAndSizes at opt_off + opt_std + 64 (last 4 bytes of win fields)
	ut32 nrva_off = opt_off + opt_std + 64;
	b[nrva_off + 0] = (ut8)(num_dirs & 0xff);
	b[nrva_off + 1] = (ut8)((num_dirs >> 8) & 0xff);
	b[nrva_off + 2] = 0; b[nrva_off + 3] = 0;

	// SECURITY directory is index 4: {VirtualAddress, Size}
	ut32 sec_off = dirs_off + 4 * 8;

	// Carve VirtualAddress and Size from the fuzz bytes.
	ut32 sec_va = 0;
	ut32 sec_sz = 0;
	if (size >= 8) {
		sec_va = (ut32)data[0] | ((ut32)data[1] << 8) |
		         ((ut32)data[2] << 16) | ((ut32)data[3] << 24);
		sec_sz = (ut32)data[4] | ((ut32)data[5] << 8) |
		         ((ut32)data[6] << 16) | ((ut32)data[7] << 24);
	} else {
		// default to a VA inside the buffer and a Size < 8 to trigger the
		// underflow in bin_pe_get_certificate (size - 8).
		sec_va = dirs_off + dirs_size;
		sec_sz = 1;
	}
	// Give the fuzzer the whole range; do NOT clamp to "safe" values.
	b[sec_off + 0] = (ut8)(sec_va & 0xff);
	b[sec_off + 1] = (ut8)((sec_va >> 8) & 0xff);
	b[sec_off + 2] = (ut8)((sec_va >> 16) & 0xff);
	b[sec_off + 3] = (ut8)((sec_va >> 24) & 0xff);
	b[sec_off + 4] = (ut8)(sec_sz & 0xff);
	b[sec_off + 5] = (ut8)((sec_sz >> 8) & 0xff);
	b[sec_off + 6] = (ut8)((sec_sz >> 16) & 0xff);
	b[sec_off + 7] = (ut8)((sec_sz >> 24) & 0xff);

	// Splice remaining fuzz bytes into the tail so other sub-parsers vary too.
	if (size > 8) {
		size_t avail = total - (dirs_off + dirs_size);
		size_t tocopy = size - 8;
		if (tocopy > avail) {
			tocopy = avail;
		}
		memcpy (b + dirs_off + dirs_size, data + 8, tocopy);
	}

	*out_len = (int)total;
	return b;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 1) {
		return 0;
	}
	if (!g_core) {
		g_core = r_core_new ();
		if (!g_core) {
			return 0;
		}
	}
	RCore *core = g_core;

	int pelen = 0;
	ut8 *pe = build_pe (data, size, &pelen);
	if (!pe || pelen <= 0) {
		free (pe);
		return 0;
	}

	// Open a malloc:// backing of the right size and write our PE image.
	r_core_cmdf (core, "o malloc://%d", pelen);
	r_io_write_at (core->io, 0, pe, pelen);

	int fd = r_io_fd_get_current (core->io);
	RIODesc *desc = r_io_desc_get (core->io, fd);

	if (desc) {
		// ROUTE 1 (new): r_bin_open_io via r_bin_open, exercising the opt->sz
		// clamp path with a fuzzer-controlled sz / offset / loadaddr.
		RBinOptions opt;
		r_bin_options_init (&opt, desc->fd, 0, 0, core->bin->rawstr);
		// Carve clamp-path controlling fields from the fuzz bytes.
		// st64 >= 0 is required by r_bin_open_io's precondition, so keep sz
		// non-negative but let it range near UT32_MAX / 0 to exercise clamp.
		ut64 sz_pick = 0;
		ut64 off_pick = 0;
		if (size >= 1) {
			switch (data[size - 1] & 0x3) {
			case 0: sz_pick = 0; break;               // sz==0 -> file_sz path
			case 1: sz_pick = 0x7fffffffULL; break;   // >= UT32_MAX -> 32K clamp
			case 2: sz_pick = (ut64)pelen; break;     // exact
			default: sz_pick = (ut64)(pelen / 2); break;
			}
			off_pick = (ut64)(data[size >> 1] & 0xff);
		}
		opt.sz = sz_pick;
		opt.offset = off_pick;
		opt.loadaddr = 0;
		opt.baseaddr = 0;
		// r_bin_open re-enters r_bin_open_io with these options.
		r_bin_open (core->bin, NULL, &opt);

		// ROUTE 2 (new): r_bin_reload — a different public entry point into
		// r_bin_open_io that reloads bin info from the same fd/baseaddr,
		// re-driving the PE certificate path with the raw buffer size.
		r_bin_reload (core->bin, desc->fd, 0);
	}

	free (pe);
	return 0;
}