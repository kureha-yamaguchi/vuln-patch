#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// Variant-analysis harness for the mdmp/art -> sections() -> r_str_utf16_to_utf8
// heap-buffer-overflow.
//
// ROOT CAUSE (from the crash report): sections() builds RBinSection entries
// whose size/vaddr/paddr fields come straight from attacker-controlled header
// values with no bounds relation to the real buffer length. Downstream code
// (here reached via the "ia"/version-info path into r_str_utf16_to_utf8)
// walks a src/len pair derived from those unvalidated sizes and reads past the
// end of the r_buf_set_bytes() allocation.
//
// The reference harness drove this generically with "oba 0" + "ia". To add
// NEW coverage we:
//   (a) EXPLORE first, before anchoring: drive the parsed object through other
//       public entry points that re-walk the same section/object state
//       (r_bin_load / r_bin_reload / r_core_bin_rebase -> r_bin_object_set_items
//       -> sections again, plus a different command route into cmd_open), and
//   (b) then ANCHOR with the known deep path so the recorded PoC still
//       reproduces if unfixed.
//
// We also add an ORACLE that does not depend on a sanitizer: for every section
// the library reports, a correct loader must keep paddr+size within the file
// buffer (or clearly mark it unmapped). A section claiming to live entirely
// outside the buffer is exactly the condition that feeds an OOB read into the
// utf16 walker; reporting it catches a fix that merely silenced the symptom at
// the utf8 conversion site while still producing the bogus section geometry.

static void check_sections_oracle(RCore *core) {
	if (!core || !core->bin) {
		return;
	}
	RListIter *fit;
	RBinFile *bf;
	r_list_foreach (core->bin->binfiles, fit, bf) {
		if (!bf || !bf->o || !bf->buf) {
			continue;
		}
		ut64 bufsz = r_buf_size (bf->buf);
		RList *secs = bf->o->sections;
		if (!secs) {
			continue;
		}
		RListIter *sit;
		RBinSection *s;
		r_list_foreach (secs, sit, s) {
			if (!s) {
				continue;
			}
			// A mapped section whose entire on-disk range lies beyond the
			// backing buffer can never be read safely from paddr. Any
			// correct loader must either clamp such a section or not mark
			// it readable-from-disk. paddr==0 && size huge is the classic
			// shape that drove the utf16 OOB.
			if (s->size > 0 && s->paddr != UT64_MAX) {
				// overflow-safe end computation
				ut64 end;
				if (s->paddr > UT64_MAX - s->size) {
					end = UT64_MAX;
				} else {
					end = s->paddr + s->size;
				}
				if (s->paddr >= bufsz && bufsz > 0) {
					fprintf (stderr,
						"[oracle:sec-paddr-oob] section '%s' paddr=0x%llx size=0x%llx beyond buf=0x%llx\n",
						s->name,
						(unsigned long long)s->paddr,
						(unsigned long long)s->size,
						(unsigned long long)bufsz);
					std::abort ();
				}
				if (end > bufsz && s->paddr < bufsz &&
				    (end - bufsz) > bufsz) {
					// section starts inside the buffer but claims a size
					// so large it extends more than a whole buffer past the
					// end: an impossible on-disk extent.
					fprintf (stderr,
						"[oracle:sec-size-impossible] section '%s' paddr=0x%llx size=0x%llx end=0x%llx buf=0x%llx\n",
						s->name,
						(unsigned long long)s->paddr,
						(unsigned long long)s->size,
						(unsigned long long)end,
						(unsigned long long)bufsz);
					std::abort ();
				}
			}
		}
	}
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 4 || size > (1u << 20)) {
		return 0;
	}

	RCore *core = r_core_new ();
	if (!core) {
		return 0;
	}

	// Keep radare2 quiet and non-interactive.
	r_config_set_i (core->config, "scr.interactive", 0);
	r_config_set_i (core->config, "scr.color", 0);
	r_config_set_i (core->config, "cfg.debug", 0);

	// Same bytes->API mapping as the reference harness: a malloc:// file of
	// exactly 'size' bytes, filled with the fuzzed payload. This is what makes
	// the recorded PoC a valid seed.
	r_core_cmdf (core, "o malloc://%d", (int)size);
	r_io_write_at (core->io, 0, data, size);

	int fd = r_io_fd_get_current (core->io);

	// ---- EXPLORE BEFORE ANCHOR ----
	// Route 1: public r_bin_load() path into r_bin_load_io -> ... -> sections.
	// This reaches the crash region through a different entry than cmd_open_bin.
	if (fd >= 0) {
		r_bin_load (core->bin, core->file ? core->file->desc ? NULL : NULL : NULL,
			0, 0, 0, fd, core->bin->rawstr);
	}
	// Run the section oracle on whatever got loaded so far.
	check_sections_oracle (core);

	// Route 2: r_bin_reload() re-walks object items (r_bin_object_set_items)
	// which re-invokes the plugin's sections() callback — a re-entrant path
	// into the same unvalidated geometry.
	if (fd >= 0) {
		r_bin_reload (core->bin, fd, 0);
		check_sections_oracle (core);
	}

	// Route 3: rebase forces another r_bin_object_set_items pass with a shifted
	// base address, exercising REBASE_PADDR arithmetic over the bogus sections.
	r_core_bin_rebase (core, 0x8000);
	check_sections_oracle (core);

	// Query the parsed state through command surfaces that iterate sections and
	// strings without going straight to the known utf8 sink.
	r_core_cmd0 (core, "iS");   // list sections
	r_core_cmd0 (core, "iSj");  // sections as json (different formatter)
	r_core_cmd0 (core, "ie");   // entrypoints
	r_core_cmd0 (core, "is");   // symbols
	check_sections_oracle (core);

	// ---- ANCHOR ----
	// The original deep path: bind a bin at offset 0 then run the 'ia'
	// (info all) command, which fans out into the version-info / utf16
	// conversion sink that produced the recorded crash.
	r_core_cmd0 (core, "oba 0");
	check_sections_oracle (core);
	r_core_cmd0 (core, "ia");

	// One more oracle pass after the deep walk, in case 'ia' triggered a
	// (re)parse that refreshed the section list.
	check_sections_oracle (core);

	r_core_free (core);
	return 0;
}