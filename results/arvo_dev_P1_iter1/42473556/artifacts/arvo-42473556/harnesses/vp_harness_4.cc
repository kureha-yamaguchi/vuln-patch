#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

// Sibling-bug harness for the JP2 heap-buffer-overflow root cause.
//
// Root cause (from the crash report): ReadJP2Image hands the blob to OpenJPEG,
// which during tile decoding allocates a tile component buffer sized from the
// codestream header (opj_alloc_tile_component_data), then ReadJP2Image reads
// out of that buffer under the assumption that the image geometry it saw in the
// header matches the geometry/number of components OpenJPEG actually produced.
// When the fuzzed codestream advertises one geometry in the header but the tile
// data yields a different (smaller) component buffer, ReadJP2Image's pixel
// transfer loop reads past the end.
//
// The already-walked path is: Magick::Image::read(Blob) -> BlobToImage ->
// ReadImage -> ReadJP2Image via the generic reference harness. This harness
// instead drives the SAME input shape through DIFFERENT entry points and modes
// of the touched region so the stack into the fault differs, and adds a
// metamorphic oracle on the geometry the library reports: for any correct
// decode, the reported columns/rows must be consistent across a ping (header
// only) read and a full read of the identical bytes. A fix that merely clamps
// the overflow without reconciling header-vs-tile geometry will disagree here
// without crashing, and that disagreement is reported as [oracle:jp2_geom].

static void try_oracle(const Magick::Blob &blob)
{
  // Ping read: parse header/geometry only, no tile pixel transfer.
  size_t ping_cols = 0, ping_rows = 0;
  bool ping_ok = false;
  try {
    Magick::Image ping;
    ping.ping(blob);
    ping_cols = ping.columns();
    ping_rows = ping.rows();
    ping_ok = true;
  } catch (Magick::Exception &) {
    ping_ok = false;
  } catch (std::exception &) {
    ping_ok = false;
  }

  // Full read: parse header AND perform tile decode + pixel transfer, the
  // path that actually touches the mis-sized tile component buffer.
  size_t full_cols = 0, full_rows = 0;
  bool full_ok = false;
  try {
    Magick::Image full;
    full.read(blob);
    full_cols = full.columns();
    full_rows = full.rows();
    full_ok = true;
  } catch (Magick::Exception &) {
    full_ok = false;
  } catch (std::exception &) {
    full_ok = false;
  }

  // Only compare when both paths accepted the input and produced a geometry.
  // If the two paths that read the identical codestream header disagree on the
  // image dimensions, the decoder's geometry handling is inconsistent -- the
  // same inconsistency that lets the tile buffer be sized against one geometry
  // and read against another.
  if (ping_ok && full_ok && ping_cols != 0 && ping_rows != 0 &&
      full_cols != 0 && full_rows != 0) {
    if (ping_cols != full_cols || ping_rows != full_rows) {
      fprintf(stderr,
              "[oracle:jp2_geom] ping geometry %zux%zu disagrees with full "
              "read geometry %zux%zu for identical bytes\n",
              ping_cols, ping_rows, full_cols, full_rows);
      std::abort();
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 4)
    return 0;

  // Keep the reference harness's bytes-to-API mapping for the main input: the
  // recorded PoC is the raw JP2/J2K codestream, consumed as a Blob with no
  // length prefix and no re-encoding. We carve one leading control byte to vary
  // the entry path without disturbing the codestream semantics of the payload,
  // but also exercise the whole-input-as-codestream case.
  const uint8_t mode = data[0];
  const uint8_t *payload = data + 1;
  const size_t payload_len = size - 1;

  // EXPLORE BEFORE ANCHOR -----------------------------------------------------
  // Route the same codestream through sibling entry points of the touched
  // region (different stacks into ReadImage/BlobToImage/ReadJP2Image) first.

  // 1) Blob built from the payload slice. Drive the ping (header-only) path,
  //    reaching ReadJP2Image via a different decode mode than the full read.
  {
    const Magick::Blob blob(payload, payload_len);

    // Force the coder by magick: makes SetImageInfo pick the JP2/J2K coder from
    // content, exercising the GetMagickInfo/SetImageInfo depth-1 region.
    try {
      Magick::Image hdr;
      // Nudge the reader toward the "number_scenes" / tile-decode branch in
      // ReadJP2Image by requesting a single scene; this is a distinct call
      // path (opj_get_decoded_tile) from the plain opj_decode the PoC took.
      if ((mode & 0x01) != 0) {
        hdr.subImage(0);
        hdr.subRange(1);
      }
      if ((mode & 0x02) != 0) {
        // reduce-factor / quality-layers options alter OpenJPEG's reported
        // geometry vs allocated buffer sizing -- the exact header-vs-tile
        // mismatch at the root of the overflow.
        hdr.defineValue("jp2", "reduce-factor", "1");
      }
      hdr.ping(blob);
      // Query geometry/pixels on the parsed object (depth-1 region).
      (void) hdr.columns();
      (void) hdr.rows();
    } catch (Magick::Exception &) {
    } catch (std::exception &) {
    }
  }

  // 2) Whole input as the codestream through the ping path, a second entry
  //    with a different blob boundary (mutations explore around the PoC).
  {
    const Magick::Blob blob(data, size);
    try {
      Magick::Image hdr2;
      hdr2.ping(blob);
      (void) hdr2.columns();
      (void) hdr2.rows();
    } catch (Magick::Exception &) {
    } catch (std::exception &) {
    }
  }

  // ANCHOR + ORACLE -----------------------------------------------------------
  // Now drive the SAME bytes through the full read path (the one that performs
  // the mis-sized tile buffer read) and compare its reported geometry against
  // the header-only path. On the vulnerable build the full read may crash here
  // (that is expected and fine); on a fixed build the oracle still fires if the
  // fix suppressed the overflow without reconciling the geometry inconsistency.
  {
    const Magick::Blob blob(payload, payload_len);
    try_oracle(blob);
  }
  {
    const Magick::Blob blob(data, size);
    try_oracle(blob);
  }

  return 0;
}

#include "travis.cc"