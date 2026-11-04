#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

/*
 * Sibling-bug harness for the heap-buffer-overflow in r_str_utf16_to_utf8,
 * reached via the mdmp/art bin plugin 'sections' callback during bin loading.
 *
 * Root cause: r_bin_object_set_items -> plugin->sections() reads UTF-16 strings
 * straight out of a buffer sized by r_buf_set_bytes, trusting header-supplied
 * lengths/offsets against a buffer that is too small. The crash frame does an
 * out-of-bounds READ while walking the source utf16 with no bound against the
 * actual buffer length.
 *
 * The reference harness drives this through:
 *     o malloc://N ; <write bytes> ; oba 0 ; ia
 * We keep that exact bytes->API mapping (same 'o malloc' + r_io_write_at), so
 * the recorded PoC remains a valid seed. Then we DIVERGE: instead of just "ia",
 * we drive the freshly-parsed binary state through *different* entry paths into
 * the same touched region:
 *   - r_bin_reload  -> r_bin_load_io  (a sibling route into r_bin_load_io2 /
 *                     r_bin_file_new_from_bytes / r_bin_object_new / sections)
 *   - r_core_bin_rebase ("obr") -> r_bin_object_set_items again (second caller
 *                     of set_items besides r_bin_object_new)
 *   - "is", "iS", "ii", "iz" force the various cp->... callbacks (symbols,
 *                     sections, imports, strings) to be exercised again.
 *
 * These are call paths the generic reference target does not take, so a fix that
 * only hardened one entry (e.g. the 'ia' / load_bytes path) would still crash
 * here.
 *
 * We also add a metamorphic oracle for r_str_utf16_to_utf8 itself: its return
 * value is the number of bytes written and must never exceed the destination
 * length it was given. A correct implementation can never report more output
 * than the buffer it was told about. (This catches a fix that silences ASan but
 * still miscounts.)
 */

static void oracle_utf16(const uint8_t *data, size_t size) {
	/* Treat the fuzz payload as UTF-16 source, with a bounded dst. */
	int len_src = (int)(size > 4096 ? 4096 : size);
	if (len_src <= 0) {
		return;
	}
	int len_dst = len_src * 4 + 8;
	ut8 *dst = (ut8 *)calloc (1, len_dst + 16);
	if (!dst) {
		return;
	}
	for (int le = 0; le < 2; le++) {
		int r = r_str_utf16_to_utf8 (dst, len_dst, data, len_src, le);
		if (r > len_dst) {
			fprintf (stderr,
				"[oracle:utf16_overrun] returned %d > len_dst %d (le=%d)\n",
				r, len_dst, le);
			free (dst);
			std::abort ();
		}
	}
	free (dst);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 1 || size > (1 << 20)) {
		return 0;
	}

	/* Standalone metamorphic probe of the crash frame. */
	oracle_utf16 (data, size);

	RCore *core = r_core_new ();
	if (!core) {
		return 0;
	}

	/* Keep the reference harness's bytes->API mapping exactly:
	 * open a malloc:// of the right size and write the raw fuzz bytes. */
	r_core_cmdf (core, "o malloc://%d", (int)size);
	r_io_write_at (core->io, 0, data, size);

	/* Primary anchor: bind a bin at offset 0 (the PoC was shaped for this). */
	r_core_cmd0 (core, "oba 0");

	/* Diverge: exercise the various bin callbacks that pull strings/sections
	 * out of the (too-small) buffer along the same call graph. */
	r_core_cmd0 (core, "iS");   /* sections -> sibling of the crash callback */
	r_core_cmd0 (core, "is");   /* symbols */
	r_core_cmd0 (core, "ii");   /* imports */
	r_core_cmd0 (core, "iz");   /* strings */
	r_core_cmd0 (core, "ia");   /* the original generic 'info all' path */

	/* Sibling route into r_bin_object_set_items via rebase (second caller). */
	r_core_cmd0 (core, "obr 0x1000");

	/* Sibling route into r_bin_load_io -> load_io2 -> new_from_bytes ->
	 * object_new -> set_items -> sections, by reloading the current fd. */
	{
		int fd = r_io_fd_get_current (core->io);
		if (fd >= 0) {
			r_bin_reload (core->bin, fd, 0);
		}
	}

	r_core_free (core);
	return 0;
}