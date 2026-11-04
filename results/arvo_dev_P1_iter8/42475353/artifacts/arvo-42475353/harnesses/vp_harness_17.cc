#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// Build a minimal PE32 file with a SECURITY data directory whose Size/VA are
// carved from the fuzz bytes, then drive it into bin_pe_get_certificate via the
// public r_bin_open API (a route the accepted harnesses do not take).

static void w16(uint8_t *p, uint32_t off, uint16_t v) {
	p[off] = v & 0xff;
	p[off + 1] = (v >> 8) & 0xff;
}
static void w32(uint8_t *p, uint32_t off, uint32_t v) {
	p[off] = v & 0xff;
	p[off + 1] = (v >> 8) & 0xff;
	p[off + 2] = (v >> 16) & 0xff;
	p[off + 3] = (v >> 24) & 0xff;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// carve the two controlling fields: SECURITY.Size and SECURITY.VirtualAddress
	// give libFuzzer the whole range (no clamping to "safe" values).
	uint32_t sec_size = 0;
	uint32_t sec_va = 0;
	if (size >= 4) {
		sec_size = (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
		           ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
	}
	if (size >= 8) {
		sec_va = (uint32_t)data[4] | ((uint32_t)data[5] << 8) |
		         ((uint32_t)data[6] << 16) | ((uint32_t)data[7] << 24);
	}
	// Bias toward the dangerous 1..7 window so the fuzzer starts "inside the
	// right dialect", but still let mutations reach any value.
	if ((sec_size & 0xffffff00u) == 0 && (sec_size & 0xff) == 0) {
		sec_size = 1 + (data && size ? (data[0] & 7) : 1);
	}

	// Layout a small PE32 image.
	// DOS header: MZ, e_lfanew at 0x3c pointing to PE header.
	const uint32_t pe_off = 0x40;
	// PE sig(4) + IMAGE_FILE_HEADER(20) + optional header.
	// optional header PE32 standard+windows fields up to data directories.
	// We put NumberOfRvaAndSizes = 16 so the SECURITY (index 4) entry exists.
	const uint16_t num_dirs = 16;
	// Optional header size: 0x60 (standard+windows fixed) + 8*num_dirs.
	const uint32_t opt_fixed = 0x60;
	const uint32_t opt_size = opt_fixed + 8u * num_dirs;
	const uint32_t file_off_sig = pe_off;
	const uint32_t file_off_fhdr = file_off_sig + 4;
	const uint32_t file_off_opt = file_off_fhdr + 20;
	const uint32_t total = file_off_opt + opt_size + 0x40; // headroom

	uint8_t *img = (uint8_t *)calloc(1, total);
	if (!img) {
		return 0;
	}

	// DOS header
	img[0] = 'M';
	img[1] = 'Z';
	w32(img, 0x3c, pe_off); // e_lfanew

	// PE signature
	img[file_off_sig + 0] = 'P';
	img[file_off_sig + 1] = 'E';
	img[file_off_sig + 2] = 0;
	img[file_off_sig + 3] = 0;

	// IMAGE_FILE_HEADER
	w16(img, file_off_fhdr + 0, 0x014c);          // Machine = i386
	w16(img, file_off_fhdr + 2, 0);               // NumberOfSections
	w32(img, file_off_fhdr + 4, 0);               // TimeDateStamp
	w32(img, file_off_fhdr + 8, 0);               // PointerToSymbolTable
	w32(img, file_off_fhdr + 12, 0);              // NumberOfSymbols
	w16(img, file_off_fhdr + 16, (uint16_t)opt_size); // SizeOfOptionalHeader
	w16(img, file_off_fhdr + 18, 0x0102);         // Characteristics

	// IMAGE_OPTIONAL_HEADER32
	w16(img, file_off_opt + 0, 0x010b);           // Magic = PE32
	// a few fields left as zero are tolerated by the parser; set SizeOfHeaders
	w32(img, file_off_opt + 0x3c, total);         // SizeOfHeaders (field @0x3c in opt)
	w32(img, file_off_opt + 0x38, total);         // SizeOfImage
	w32(img, file_off_opt + 0x5c, num_dirs);      // NumberOfRvaAndSizes

	// Data directories start at opt_fixed (0x60) within optional header.
	const uint32_t dir_base = file_off_opt + opt_fixed;
	const uint32_t sec_index = 4; // IMAGE_DIRECTORY_ENTRY_SECURITY
	// VirtualAddress then Size for each 8-byte entry.
	w32(img, dir_base + sec_index * 8 + 0, sec_va);
	w32(img, dir_base + sec_index * 8 + 4, sec_size);

	static RCore *core = NULL;
	if (!core) {
		core = r_core_new();
		if (!core) {
			free(img);
			return 0;
		}
	}

	// Write the crafted image into an in-memory file, then open it with the
	// PUBLIC r_bin_open entry point (distinct route into r_bin_open_io ->
	// r_bin_file_new_from_bytes -> bin_pe_init -> bin_pe_get_certificate).
	char uri[64];
	snprintf(uri, sizeof(uri), "malloc://%u", total);

	try {
		RIODesc *desc = r_io_open_nomap(core->io, uri, R_PERM_RW, 0644);
		if (!desc) {
			free(img);
			return 0;
		}
		r_io_desc_write(desc, img, total);
		r_io_use_fd(core->io, desc->fd);

		RBinOptions opt;
		r_bin_options_init(&opt, desc->fd, 0, 0, core->bin->rawstr);
		// Force the bin size so the vaddr bound check and the Size-8 read are
		// both exercised from the file-load path.
		opt.sz = total;
		r_bin_open_io(core->bin, &opt);

		// Also exercise the higher-level public entry for a second, distinct
		// path into the same region on the fixed build.
		r_bin_open(core->bin, uri, &opt);
	} catch (...) {
		free(img);
		return 0;
	}

	free(img);
	return 0;
}