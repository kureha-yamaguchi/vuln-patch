#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H2: drive a PE32+ (64-bit) image through the file-load path so that
// Pe64_r_bin_pe_new_buf -> bin_pe_init -> bin_pe_get_certificate executes
// the 64-bit template copy of bin_pe_get_certificate. That copy reads the
// SECURITY data-directory Size field unchecked and computes size - 8 as an
// unsigned length to r_buf_read_at/r_buf_read. A fix applied only to the
// Pe32 instantiation would miss this Pe64 route to the same underflow.
//
// We keep the reference harness's byte-to-API mapping EXACTLY for the main
// input (o malloc://, write bytes, oba 0), so the recorded PoC remains a
// valid seed. Then we EXPLORE: before the anchored load we also build a
// synthetic PE32+ container in a second malloc:// descriptor and drive the
// same fuzz bytes into its SECURITY data-directory Size/VirtualAddress
// fields, then load *that* through the file-load path, reaching the Pe64
// certificate parser.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	static int inited = 0;
	if (!inited) {
		inited = 1;
	}

	RCore *r = r_core_new ();
	if (!r) {
		return 0;
	}

	// ---------------------------------------------------------------
	// EXPLORATION ROUTE (runs fully on the fixed build): build a PE32+
	// image whose SECURITY data-directory Size is carved from the fuzz
	// bytes (give libFuzzer the whole 1..7 wrap range), and load it so
	// the Pe64 template copy of bin_pe_get_certificate executes.
	// ---------------------------------------------------------------
	{
		// Construct a minimal PE32+ (magic 0x20b) image.
		// Layout: DOS header (0x40) with e_lfanew at 0x3c -> PE header.
		ut8 pe[0x200];
		memset (pe, 0, sizeof (pe));

		ut32 e_lfanew = 0x80;

		// DOS header
		pe[0] = 'M';
		pe[1] = 'Z';
		pe[0x3c] = (ut8)(e_lfanew & 0xff);
		pe[0x3d] = (ut8)((e_lfanew >> 8) & 0xff);
		pe[0x3e] = 0;
		pe[0x3f] = 0;

		ut32 off = e_lfanew;
		// PE signature "PE\0\0"
		pe[off + 0] = 'P';
		pe[off + 1] = 'E';
		pe[off + 2] = 0;
		pe[off + 3] = 0;

		// IMAGE_FILE_HEADER at off+4 (20 bytes)
		ut32 fh = off + 4;
		// Machine = IMAGE_FILE_MACHINE_AMD64 (0x8664)
		pe[fh + 0] = 0x64;
		pe[fh + 1] = 0x86;
		// NumberOfSections = 0
		pe[fh + 2] = 0;
		pe[fh + 3] = 0;
		// SizeOfOptionalHeader -> enough for 5+ data directories.
		// optional header for PE32+ up to data dirs is ~112 bytes;
		// 5 data dirs * 8 = 40 => use 0xF0.
		ut16 sizeOfOpt = 0xF0;
		pe[fh + 16] = (ut8)(sizeOfOpt & 0xff);
		pe[fh + 17] = (ut8)((sizeOfOpt >> 8) & 0xff);
		// Characteristics
		pe[fh + 18] = 0x02;
		pe[fh + 19] = 0x00;

		// IMAGE_OPTIONAL_HEADER64 at off+4+20
		ut32 oh = fh + 20;
		// Magic = 0x20b (PE32+)
		pe[oh + 0] = 0x0b;
		pe[oh + 1] = 0x02;

		// NumberOfRvaAndSizes at optional-header offset 108 for PE32+
		ut32 numrvas_off = oh + 108;
		ut32 numrvas = 5;
		pe[numrvas_off + 0] = (ut8)(numrvas & 0xff);
		pe[numrvas_off + 1] = (ut8)((numrvas >> 8) & 0xff);
		pe[numrvas_off + 2] = (ut8)((numrvas >> 16) & 0xff);
		pe[numrvas_off + 3] = (ut8)((numrvas >> 24) & 0xff);

		// Data directories begin at optional-header offset 112 for PE32+.
		// Each entry is 8 bytes: VirtualAddress(4), Size(4).
		// SECURITY entry index = 4.
		ut32 dd = oh + 112;
		ut32 sec = dd + 4 * 8;

		// Carve the controlling fields directly from fuzz bytes so the
		// fuzzer owns the full range (we do NOT clamp to safe values).
		ut32 sec_vaddr = 0;
		ut32 sec_size = 0;
		if (size >= 1) {
			// Size low byte from fuzz data; keep it in a range that can be
			// 1..7 (the wrap case) but also larger, so the fuzzer explores.
			sec_size = data[0];
			if (size >= 2) {
				sec_size |= ((ut32)data[1]) << 8;
			}
		} else {
			sec_size = 4; // default into the dangerous 1..7 window
		}
		if (size >= 4) {
			sec_vaddr = data[2] | ((ut32)data[3] << 8);
		}

		pe[sec + 0] = (ut8)(sec_vaddr & 0xff);
		pe[sec + 1] = (ut8)((sec_vaddr >> 8) & 0xff);
		pe[sec + 2] = (ut8)((sec_vaddr >> 16) & 0xff);
		pe[sec + 3] = (ut8)((sec_vaddr >> 24) & 0xff);
		pe[sec + 4] = (ut8)(sec_size & 0xff);
		pe[sec + 5] = (ut8)((sec_size >> 8) & 0xff);
		pe[sec + 6] = (ut8)((sec_size >> 16) & 0xff);
		pe[sec + 7] = (ut8)((sec_size >> 24) & 0xff);

		ut32 pe_len = sizeof (pe);

		char *cmd = r_str_newf ("o malloc://%u", pe_len);
		if (cmd) {
			r_core_cmd0 (r, cmd);
			free (cmd);
			// write our synthetic PE32+ image to the current fd at 0
			r_io_write_at (r->io, 0, pe, pe_len);
			// load it as a bin via the file-load path -> Pe64 template
			r_core_cmd0 (r, "oba 0");
			r_core_cmd0 (r, "ia");
		}
	}

	// ---------------------------------------------------------------
	// ANCHOR: keep the reference harness's exact byte-to-API mapping so
	// the recorded PoC still reaches the original crash site.
	// ---------------------------------------------------------------
	{
		char *cmd = r_str_newf ("o malloc://%d", (int)size);
		if (cmd) {
			r_core_cmd0 (r, cmd);
			free (cmd);
			r_io_write_at (r->io, 0, data, size);
			r_core_cmd0 (r, "oba 0");
			r_core_cmd0 (r, "ia");
		}
	}

	r_core_free (r);
	return 0;
}