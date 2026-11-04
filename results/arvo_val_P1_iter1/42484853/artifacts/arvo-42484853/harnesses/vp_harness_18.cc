#include <stddef.h>
#include <stdint.h>

#include <string>

#include <libraw.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>

enum InterpolationOptions {
  Linear = 0,
  Vng = 1,
  Ppg = 2,
  Ahd = 3,
  Dcb = 4,
  Dht = 11,
  AhdModified = 12
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's bytes-to-API mapping exactly: the whole
  // (data,size) buffer is handed to open_buffer unmodified. This keeps the
  // recorded PoC a valid seed.
  if (size > 15000000) {
    return 0;
  }

  LibRaw lib_raw;

  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // ---- EXPLORE BEFORE ANCHOR ----------------------------------------------
  // Drive the parsed metadata through public query / accessor entry points
  // that the reference harness never touches. These run to completion on the
  // fixed build and exercise state derived from the same parsed input, before
  // we reach the known crash site. They must tolerate not-yet-unpacked state.
  {
    // Public accessors over the parsed header/metadata.
    volatile int w = lib_raw.imgdata.sizes.width;
    volatile int h = lib_raw.imgdata.sizes.height;
    volatile int raw_w = lib_raw.imgdata.sizes.raw_width;
    volatile int raw_h = lib_raw.imgdata.sizes.raw_height;
    (void)w; (void)h; (void)raw_w; (void)raw_h;

    // Public string/version/metadata helpers — sibling entry points.
    (void)lib_raw.version();
    (void)lib_raw.versionNumber();

    const char *cam = lib_raw.imgdata.idata.make;
    const char *model = lib_raw.imgdata.idata.model;
    (void)cam; (void)model;

    // Adjust sizes info is a cheap transform exercising parsed geometry.
    lib_raw.adjust_sizes_info_only();
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // After a successful unpack, exercise a couple more public transforms that
  // the reference harness skips. These derive from the same parsed+unpacked
  // state the crash region depends on.
  {
    (void)lib_raw.raw2image();
    lib_raw.free_image();
  }

  // ---- ANCHOR + ORACLE -----------------------------------------------------
  // The reference harness iterated this array with `i < sizeof(options)`,
  // treating a byte-count (28) as an element-count (7) and reading far past
  // the end of the global/stack array: READ of size 4 at options[7..27].
  //
  // Root cause: sizeof(array) misused as element count. We reproduce the same
  // loop shape to keep the anchor reachable with the PoC, but add an oracle
  // that asserts the iteration contract (never index past the real element
  // count) that any correct implementation must satisfy. On the vulnerable
  // build the oracle fires with a precise diagnosis before the OOB read; on a
  // build where the harness bug is "fixed" to use the element count, the loop
  // runs cleanly and we instead exercise every real demosaic mode.
  InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd, Dcb, Dht, AhdModified};
  const size_t kElemCount = sizeof(options) / sizeof(options[0]);

  // Reproduce the original (buggy) upper bound to stay on the crashing path.
  const size_t buggy_bound = sizeof(options);

  for (size_t i = 0; i < buggy_bound; i++) {
    // ORACLE: a correct iteration must never address beyond the array's real
    // element count. If the loop bound would carry us past it, that is the
    // sibling defect itself, reported before the sanitizer sees the OOB read.
    if (i >= kElemCount) {
      fprintf(stderr,
              "[oracle:sizeof-as-count] loop index %zu reached past real "
              "element count %zu (buggy bound was %zu) -- sizeof(array) used "
              "as element count\n",
              i, kElemCount, buggy_bound);
      std::abort();
    }

    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      return 0;
    }
  }

  return 0;
}