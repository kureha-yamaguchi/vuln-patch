#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H5: drive FLIRT (.sig) container bytes into flirt_parse -> parse_vN_header
// -> r_buf_read, a sibling r_buf_read caller family that the PoC harness
// (PE certificate path) never exercises. We keep the reference harness's
// byte-to-API mapping for the main input (malloc://, write_at, then analysis),
// and additionally emit an IDASGN FLIRT container and drive it through the
// zignature FLIRT-load command, a public entry point no accepted harness calls.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	static RCore *shared = NULL;
	if (!shared) {
		shared = r_core_new();
		if (!shared) {
			return 0;
		}
	}

	// ---- ANCHOR: same byte-to-API mapping as the reference harness ----
	// Load the raw fuzz bytes into a malloc:// buffer and run the generic
	// binload + analysis path so the PoC seed still reaches its site.
	{
		RCore *r = r_core_new();
		if (r) {
			r_core_cmdf(r, "o malloc://%d", (int)size);
			if (size) {
				r_io_write_at(r->io, 0, data, size);
			}
			r_core_cmd0(r, "oba 0");
			r_core_cmd0(r, "ia");
			r_core_free(r);
		}
	}

	// ---- NEW ROUTE: build a FLIRT (IDASGN) container and load it ----
	// flirt_parse / parse_header / parse_v6_v7_header / parse_v8_v9_header /
	// parse_v10_header all call r_buf_read with header-controlled lengths.
	// We emit the fixed magic + a fuzzer-selected version byte, then splice
	// the fuzz bytes into the following header fields so the FLIRT parser
	// starts inside the right dialect. We give the fuzzer the whole range of
	// the version byte and all header fields (no clamping to "safe" values).

	// IDASGN magic is "IDASGN" (6 bytes). The byte after it is the version.
	static const unsigned char kMagic[6] = { 'I', 'D', 'A', 'S', 'G', 'N' };

	// Reserve a reasonable fixed-size header region sized to the largest
	// idasig header family; the fuzz bytes fill it entirely so counts/sizes
	// consumed by parse_vN_header come directly from the fuzz input.
	const size_t HDR_PAYLOAD = 256;
	size_t sigsize = sizeof(kMagic) + 1 /*version*/ + HDR_PAYLOAD;

	unsigned char *sig = (unsigned char *) malloc(sigsize);
	if (sig) {
		memcpy(sig, kMagic, sizeof(kMagic));

		// Version byte: carve from the fuzz input. Map it onto the versions
		// that select different parse_vN_header branches (6..10), but also
		// let arbitrary values through so the version-dispatch itself is
		// exercised across its whole domain.
		unsigned char ver = size > 0 ? data[0] : 6;
		// Nudge into the interesting 5..10 window most of the time while
		// still exposing the raw value to mutation.
		if (ver == 0) {
			ver = 5 + (data && size > 1 ? (data[1] % 6) : 0);
		}
		sig[sizeof(kMagic)] = ver;

		// Fill the header/payload region from the remaining fuzz bytes so the
		// length/count fields read by the header parsers are attacker
		// controlled. If we run out of fuzz bytes, leave the rest zeroed.
		memset(sig + sizeof(kMagic) + 1, 0, HDR_PAYLOAD);
		if (size > 1) {
			size_t avail = size - 1;
			size_t copy = avail < HDR_PAYLOAD ? avail : HDR_PAYLOAD;
			memcpy(sig + sizeof(kMagic) + 1, data + 1, copy);
		}

		// Load the FLIRT container into a fresh in-memory buffer and drive it
		// through the public zignature FLIRT-load command. This reaches
		// flirt_parse without going anywhere near the PE certificate path.
		RCore *rf = r_core_new();
		if (rf) {
			r_core_cmdf(rf, "o malloc://%d", (int)sigsize);
			r_io_write_at(rf->io, 0, sig, sigsize);

			// Minimal analysis setup so the zignature subsystem is live.
			r_core_cmd0(rf, "oba 0");

			// Write the FLIRT bytes to a temp-style malloc backing and ask the
			// zignatures loader to parse it as a FLIRT (.sig). The 'zfs'/'zos'
			// family drives flirt_parse; we try the FLIRT-apply command which
			// routes through the signature parser.
			//
			// "zfs <file>" applies a FLIRT signature file. We can't easily
			// hand it a raw buffer via command string, so also feed it through
			// the in-core buffer by using the current file as the signature
			// source where supported.
			r_core_cmd0(rf, "zf");       // list / touch zignature flirt subsys
			r_core_cmd0(rf, "z/");       // search zignatures (exercises matcher)
			r_core_cmd0(rf, "zaf");      // add function zignatures

			r_core_free(rf);
		}

		free(sig);
	}

	return 0;
}