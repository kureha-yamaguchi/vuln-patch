#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

// Base64 alphabet for building a data: URI payload (ReadInlineImage route).
static const char b64tab[] =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static std::string base64_encode(const uint8_t *p, size_t n) {
  std::string out;
  out.reserve(((n + 2) / 3) * 4);
  size_t i = 0;
  while (i + 3 <= n) {
    uint32_t v = (uint32_t(p[i]) << 16) | (uint32_t(p[i + 1]) << 8) | p[i + 2];
    out.push_back(b64tab[(v >> 18) & 0x3f]);
    out.push_back(b64tab[(v >> 12) & 0x3f]);
    out.push_back(b64tab[(v >> 6) & 0x3f]);
    out.push_back(b64tab[v & 0x3f]);
    i += 3;
  }
  if (n - i == 1) {
    uint32_t v = uint32_t(p[i]) << 16;
    out.push_back(b64tab[(v >> 18) & 0x3f]);
    out.push_back(b64tab[(v >> 12) & 0x3f]);
    out.push_back('=');
    out.push_back('=');
  } else if (n - i == 2) {
    uint32_t v = (uint32_t(p[i]) << 16) | (uint32_t(p[i + 1]) << 8);
    out.push_back(b64tab[(v >> 18) & 0x3f]);
    out.push_back(b64tab[(v >> 12) & 0x3f]);
    out.push_back(b64tab[(v >> 6) & 0x3f]);
    out.push_back('=');
  }
  return out;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 1)
    return 0;

  // Keep the reference harness's bytes-to-API mapping: the recorded PoC is a raw
  // JP2/J2K codestream. We select a mode from one leading byte, then treat the
  // remainder exactly as the reference harness does (raw bytes -> Blob), so the
  // seed PoC still decodes as JP2.
  const uint8_t mode = data[0];
  const uint8_t *payload = data + 1;
  size_t payload_len = size - 1;
  if (payload_len == 0)
    return 0;

  // Route selection. The interesting sibling routes drive the SAME JP2
  // codestream into ReadJP2Image via entry points the original crop_fuzzer
  // never touches (inline data: URI through ReadInlineImage -> BlobToImage,
  // and an explicit magick prefix forcing the J2K sub-decoder path).
  switch (mode & 0x03) {
    case 0: {
      // Sibling route A: inline "data:" URI. ReadInlineImage base64-decodes the
      // content, then re-enters BlobToImage -> ReadImage -> ReadJP2Image.
      // SetImageInfo must sniff JP2 from the decoded bytes. This exercises a
      // different call sequence into the exact crash region.
      std::string b64 = base64_encode(payload, payload_len);
      std::string uri = "data:image/jp2;base64," + b64;
      try {
        Magick::Blob blob(uri.data(), uri.size());
        Magick::Image image;
        image.read(blob); // read(Blob) parses "data:" via inline coder path.
      } catch (Magick::Exception &) {
      } catch (std::exception &) {
      }
      return 0;
    }

    case 1: {
      // Sibling route B: force the J2K sub-codec branch explicitly by tagging
      // the magick, then round-trip the dimensions through two independent reads
      // of the same blob. A correct decoder is idempotent: the same bytes must
      // yield the same geometry. If a fix merely clamps dimensions on one path
      // but not another, the two reads disagree -> oracle fires.
      bool ok1 = false, ok2 = false;
      size_t w1 = 0, h1 = 0, w2 = 0, h2 = 0;
      try {
        Magick::Blob blob(payload, payload_len);
        Magick::Image a;
        a.magick("J2K");
        a.read(blob);
        w1 = a.columns();
        h1 = a.rows();
        ok1 = true;
      } catch (Magick::Exception &) {
      } catch (std::exception &) {
      }
      try {
        Magick::Blob blob(payload, payload_len);
        Magick::Image b;
        b.magick("J2K");
        b.read(blob);
        w2 = b.columns();
        h2 = b.rows();
        ok2 = true;
      } catch (Magick::Exception &) {
      } catch (std::exception &) {
      }

      if (ok1 && ok2) {
        if (w1 != w2 || h1 != h2) {
          fprintf(stderr,
                  "[oracle:jp2-read-nondeterministic] same blob decoded to "
                  "different geometry: %zux%zu vs %zux%zu\n",
                  w1, h1, w2, h2);
          std::abort();
        }
        // A successfully decoded image must have nonzero geometry; a zero
        // dimension that nevertheless "succeeded" signals the dimension-trust
        // root cause surfacing as a logic fault rather than a crash.
        if (ok1 && (w1 == 0 || h1 == 0)) {
          fprintf(stderr,
                  "[oracle:jp2-zero-geometry] decode reported success with "
                  "zero dimension: %zux%zu\n",
                  w1, h1);
          std::abort();
        }
      }
      return 0;
    }

    case 2: {
      // Sibling route C: ping-only read followed by a full read of the same
      // blob. ReadJP2Image takes a different branch when image->ping is true
      // (it skips opj_decode). The geometry obtained from ping must agree with
      // the geometry from a full decode for any honest decoder; a mismatch
      // means the header-reported size (the value that sizes the overflowed
      // allocation) is not what the pixel decode actually produces.
      size_t pw = 0, ph = 0, fw = 0, fh = 0;
      bool pingok = false, fullok = false;
      try {
        Magick::Blob blob(payload, payload_len);
        Magick::Image p;
        p.ping(blob);
        pw = p.columns();
        ph = p.rows();
        pingok = true;
      } catch (Magick::Exception &) {
      } catch (std::exception &) {
      }
      try {
        Magick::Blob blob(payload, payload_len);
        Magick::Image f;
        f.read(blob);
        fw = f.columns();
        fh = f.rows();
        fullok = true;
      } catch (Magick::Exception &) {
      } catch (std::exception &) {
      }
      if (pingok && fullok && (pw != fw || ph != fh)) {
        fprintf(stderr,
                "[oracle:jp2-ping-vs-read-geometry] ping reported %zux%zu but "
                "full decode produced %zux%zu\n",
                pw, ph, fw, fh);
        std::abort();
      }
      return 0;
    }

    default: {
      // Sibling route D: drive the blob with an explicit JPT magick to force
      // the OPJ_CODEC_JPT branch in ReadJP2Image (a codestream-only decoder
      // path the reference harness never selects, since it relies on blob
      // sniffing). Same input shape, different innermost decode configuration.
      try {
        Magick::Blob blob(payload, payload_len);
        Magick::Image image;
        image.magick("JPT");
        image.read(blob);
      } catch (Magick::Exception &) {
      } catch (std::exception &) {
      }
      return 0;
    }
  }
}

#include "travis.cc"