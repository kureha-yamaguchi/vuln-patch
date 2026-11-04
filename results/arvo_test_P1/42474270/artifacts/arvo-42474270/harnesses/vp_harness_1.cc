#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// Sibling-bug probe for the heap-buffer-overflow in Elf32_r_bin_elf_compiler,
// reached through r_bin_object_set_items -> info() -> plugin ELF parsing.
//
// The reference harness drives this via:
//   o malloc://<size> ; write ; oba 0 ; ia
//
// The root cause is in the ELF "compiler" string reconstruction that the `info`
// plugin frame triggers on the parsed object. To discover siblings we keep the
// exact same bytes->io mapping (write the raw fuzz bytes into a malloc:// buffer,
// then rebind bin objects) but reach r_bin_open_io / r_bin_object_set_items along
// additional/re-entrant command routes that the reference harness never exercises:
//   - "oba" variants (the PoC's anchor route, into cmd_open_bin -> r_bin_open_io)
//   - "ob" / "obr" (object raise / rebase -> r_core_bin_rebase ->
//      r_bin_object_set_items, a second caller of the crash frame)
//   - a second "oba" to force re-entrant object (re)creation on the same buffer
//   - info-extracting commands that walk the freshly built RBinInfo
//
// Any of these can re-drive the same ELF-info reconstruction and overflow the
// same compiler buffer along a path the (future) fix might not harden.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size == 0) {
		return 0;
	}

	RCore *core = r_core_new ();
	if (!core) {
		return 0;
	}

	// Anchor: same bytes->API mapping as the reference harness.
	// Open a malloc:// buffer sized to the input, then write the raw bytes.
	r_core_cmdf (core, "o malloc://%u", (unsigned)size);
	r_io_write_at (core->io, 0, data, size);

	// Primary route (matches the PoC): load bin object from the current fd.
	// cmd_open_bin("oba 0") -> r_bin_open_io -> r_bin_file_new_from_bytes ->
	// r_bin_object_new -> r_bin_object_set_items -> ELF info() -> compiler.
	r_core_cmd0 (core, "oba 0");

	// Walk the just-built RBinInfo (info() output consumers).
	r_core_cmd0 (core, "ia");
	r_core_cmd0 (core, "iI");
	r_core_cmd0 (core, "i");

	// Explore: force a rebase, which hits r_core_bin_rebase -> the OTHER
	// caller of r_bin_object_set_items, re-driving info()/compiler on the
	// same parsed object along a distinct call path.
	r_core_cmd0 (core, "obr 0");

	// Explore: re-run bin object creation on the same buffer. Re-entrant
	// object (re)build is a second shaping of r_bin_object_new /
	// r_bin_object_set_items that may trip the compiler reconstruction
	// under slightly different object state.
	r_core_cmd0 (core, "oba 0");
	r_core_cmd0 (core, "ia");

	// Explore: object raise / listing, exercising cmd_open_bin's other
	// switch arms that sit alongside the vulnerable "oba" path.
	r_core_cmd0 (core, "ob");
	r_core_cmd0 (core, "ob 3");

	r_core_free (core);
	return 0;
}