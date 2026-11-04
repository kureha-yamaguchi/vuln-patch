#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// H2: drive r_str_utf16_to_utf8 through bin_pe_versioninfo (PE VS_VERSION_INFO),
// a different dialect from the PoC's MDMP, reached via the 'iV' command and the
// not-yet-exercised public entry point r_core_cmd_str_pipe.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// ---- ANCHOR: keep the reference harness's exact byte-to-API mapping. ----
	// The recorded PoC (MDMP) must still reach its original route unchanged.
	{
		r_core_cmdf(r, "o malloc://%d", (int)size);
		r_io_write_at(r->io, 0, data, size);
		r_core_cmd0(r, "oba 0");
		// Drive sections/info/fields parsing on the raw input (MDMP anchor path).
		r_core_cmd0(r, "ia");
	}

	// ---- EXPLORE: build a minimal PE container with a version-info-ish .rsrc ----
	// so the PE plugin is selected and bin_pe_versioninfo() runs, calling
	// r_str_utf16_to_utf8 with file-controlled WORD length fields that may
	// overstate the real UTF-16 string length (the H2 assumption).
	//
	// We own the length/offset WORDs and the UTF-16 string region: splice the
	// fuzz bytes into those fields so the fuzzer varies them freely.
	{
		// Minimal MZ + PE header layout.
		const size_t HDR = 0x400;
		size_t paysz = size;
		size_t total = HDR + paysz + 0x100;
		unsigned char *pe = (unsigned char *)calloc(1, total);
		if (pe) {
			// DOS header
			pe[0] = 'M'; pe[1] = 'Z';
			// e_lfanew at 0x3c -> PE header at 0x80
			const uint32_t e_lfanew = 0x80;
			memcpy(pe + 0x3c, &e_lfanew, 4);

			unsigned char *nt = pe + e_lfanew;
			nt[0] = 'P'; nt[1] = 'E'; nt[2] = 0; nt[3] = 0;
			// COFF file header (offset +4)
			unsigned char *coff = nt + 4;
			const uint16_t machine = 0x014c; // i386
			memcpy(coff + 0, &machine, 2);
			const uint16_t nsects = 1;
			memcpy(coff + 2, &nsects, 2);
			const uint16_t opt_size = 0xE0; // PE32 optional header size
			memcpy(coff + 16, &opt_size, 2);
			const uint16_t chars = 0x0102; // executable image
			memcpy(coff + 18, &chars, 2);

			// Optional header (offset +4+20 = +24)
			unsigned char *opt = coff + 20;
			const uint16_t magic = 0x010b; // PE32
			memcpy(opt + 0, &magic, 2);

			// Splice fuzz bytes into the region after the headers. The PE
			// resource/version parsing reads WORD length fields from here;
			// let the fuzzer own every byte of it so the overstated-length
			// condition can be synthesized by mutation.
			size_t cap = total - HDR - 1;
			size_t cp = paysz < cap ? paysz : cap;
			if (cp) {
				memcpy(pe + HDR, data, cp);
			}

			// Load this synthetic PE through a fresh RCore via the NEW route:
			// r_core_cmd_str_pipe (public entry point not used by prior harnesses).
			RCore *r2 = r_core_new();
			if (r2) {
				r_core_cmdf(r2, "o malloc://%d", (int)total);
				r_io_write_at(r2->io, 0, pe, total);
				// Force PE plugin selection and load the bin object.
				r_core_cmd0(r2, "oba 0");

				// Exercise bin_pe_versioninfo via the version-info command
				// through r_core_cmd_str_pipe (distinct public API).
				char *out = r_core_cmd_str_pipe(r2, "iV");
				free(out);

				// Also drive info/fields which parse resource structures.
				char *out2 = r_core_cmd_str_pipe(r2, "ia");
				free(out2);

				r_core_free(r2);
			}
			free(pe);
		}
	}

	r_core_free(r);
	return 0;
}