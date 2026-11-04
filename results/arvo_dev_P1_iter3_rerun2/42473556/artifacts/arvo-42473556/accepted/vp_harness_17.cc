#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "travis.cc"

// H4: ReadICONImage / ReadEPTImage (BlobToImage re-entry).
//
// Root cause under test: the JP2 decode path trusts the tile/component
// geometry declared in the SIZ marker when sizing opj_alloc_tile_component_data
// and then indexing into it during opj_tcd_decode_tile. A codestream whose
// declared geometry is inconsistent with the actual decoded data causes an
// out-of-bounds read of the tile-component buffer.
//
// This harness reaches ReadJP2Image NOT directly, but through a container
// coder: an EPT (Encapsulated PostScript with TIFF preview) wrapper or an
// ICO wrapper whose embedded payload is the raw J2K codestream. SetImageInfo
// selects the container coder, which calls BlobToImage on the embedded sub
// blob; since the embedded bytes begin with the J2K SOC marker (ff 4f ...),
// the inner BlobToImage -> ReadImage dispatches them to ReadJP2Image with no
// extra geometry validation. If the fix only hardened the top-level JP2
// dispatch, this re-entry route stays reachable.
//
// Bytes-to-API mapping matches the reference harness: the first 4 bytes are a
// width/height carve (left to the fuzzer, never clamped), and the remainder is
// the raw blob payload — which, as a seed, is the recorded J2K codestream. We
// wrap that payload inside a container header so the re-entry path is taken,
// and we also try the J2K payload directly with a forced JP2/J2K magick so the
// anchor PoC still reaches ReadJP2Image on the vulnerable build.

static void try_read(const Magick::Blob &blob) {
  Magick::Image image;
  try {
    image.read(blob);
  } catch (Magick::Exception &) {
  } catch (std::exception &) {
  }
}

// Build an EPT container: "%!PS-Adobe" magic, then %%BeginPreview / the
// embedded payload. ReadEPTImage carves the embedded image and re-enters
// BlobToImage. We simply prepend a minimal EPT-style binary header that
// SetImageInfo recognises (EPT uses the 0xC5D0D3C6 magic DOS/EPS header).
static Magick::Blob make_ept(const uint8_t *payload, size_t plen) {
  // EPSF DOS binary header: C5 D0 D3 C6, then 4-byte little-endian offsets:
  //   ps_offset, ps_length, meta_offset, meta_length, tiff_offset, tiff_length
  // We point the PostScript section at our payload so the container machinery
  // carves and dispatches it. Layout: [30-byte header][payload].
  const uint32_t header_len = 30;
  const uint32_t ps_offset = header_len;
  const uint32_t ps_length = (uint32_t)plen;
  unsigned char hdr[30];
  memset(hdr, 0, sizeof(hdr));
  hdr[0] = 0xC5; hdr[1] = 0xD0; hdr[2] = 0xD3; hdr[3] = 0xC6;
  // ps_offset at [4..7]
  hdr[4] = (unsigned char)(ps_offset & 0xff);
  hdr[5] = (unsigned char)((ps_offset >> 8) & 0xff);
  hdr[6] = (unsigned char)((ps_offset >> 16) & 0xff);
  hdr[7] = (unsigned char)((ps_offset >> 24) & 0xff);
  // ps_length at [8..11]
  hdr[8] = (unsigned char)(ps_length & 0xff);
  hdr[9] = (unsigned char)((ps_length >> 8) & 0xff);
  hdr[10] = (unsigned char)((ps_length >> 16) & 0xff);
  hdr[11] = (unsigned char)((ps_length >> 24) & 0xff);
  // remaining offset/length fields left zero.

  size_t total = sizeof(hdr) + plen;
  unsigned char *buf = (unsigned char *)malloc(total ? total : 1);
  if (buf == NULL)
    return Magick::Blob();
  memcpy(buf, hdr, sizeof(hdr));
  if (plen != 0)
    memcpy(buf + sizeof(hdr), payload, plen);
  Magick::Blob blob(buf, total);
  free(buf);
  return blob;
}

// Build an ICO container whose single directory entry points at an embedded
// payload. ReadICONImage dispatches PNG-magic entries via BlobToImage; we lay
// out a minimal ICONDIR + ICONDIRENTRY referencing the raw payload. Even when
// the embedded data is not a recognised image, the carve still re-enters the
// read dispatch, exercising the container's re-entry assumption.
static Magick::Blob make_ico(const uint8_t *payload, size_t plen,
                             uint16_t w, uint16_t h) {
  // ICONDIR (6 bytes) + 1 * ICONDIRENTRY (16 bytes) = 22 byte header.
  const uint32_t header_len = 22;
  unsigned char hdr[22];
  memset(hdr, 0, sizeof(hdr));
  // ICONDIR
  hdr[0] = 0x00; hdr[1] = 0x00;   // reserved
  hdr[2] = 0x01; hdr[3] = 0x00;   // type = 1 (icon)
  hdr[4] = 0x01; hdr[5] = 0x00;   // count = 1
  // ICONDIRENTRY
  hdr[6] = (unsigned char)(w & 0xff);     // width
  hdr[7] = (unsigned char)(h & 0xff);     // height
  hdr[8] = 0x00;                          // color count
  hdr[9] = 0x00;                          // reserved
  hdr[10] = 0x01; hdr[11] = 0x00;         // planes
  hdr[12] = 0x20; hdr[13] = 0x00;         // bit count
  uint32_t bytes_in_res = (uint32_t)plen;
  hdr[14] = (unsigned char)(bytes_in_res & 0xff);
  hdr[15] = (unsigned char)((bytes_in_res >> 8) & 0xff);
  hdr[16] = (unsigned char)((bytes_in_res >> 16) & 0xff);
  hdr[17] = (unsigned char)((bytes_in_res >> 24) & 0xff);
  uint32_t image_offset = header_len;
  hdr[18] = (unsigned char)(image_offset & 0xff);
  hdr[19] = (unsigned char)((image_offset >> 8) & 0xff);
  hdr[20] = (unsigned char)((image_offset >> 16) & 0xff);
  hdr[21] = (unsigned char)((image_offset >> 24) & 0xff);

  size_t total = sizeof(hdr) + plen;
  unsigned char *buf = (unsigned char *)malloc(total ? total : 1);
  if (buf == NULL)
    return Magick::Blob();
  memcpy(buf, hdr, sizeof(hdr));
  if (plen != 0)
    memcpy(buf + sizeof(hdr), payload, plen);
  Magick::Blob blob(buf, total);
  free(buf);
  return blob;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Same carve shape as the reference harness: first two uint16s, then payload.
  if (size < 4)
    return 0;
  uint16_t Width = *reinterpret_cast<const uint16_t *>(data);
  uint16_t Height = *reinterpret_cast<const uint16_t *>(data + 2);
  const uint8_t *payload = data + 4;
  size_t plen = size - 4;
  if (plen == 0)
    return 0;

  // Route 1 (NEW): wrap the payload in an EPT container so that
  // ReadEPTImage -> BlobToImage -> ReadImage -> ReadJP2Image re-entry fires.
  {
    Magick::Blob ept = make_ept(payload, plen);
    if (ept.length() != 0) {
      Magick::Image image;
      try {
        // Force container coder selection explicitly as well, so the inner
        // dispatch is exercised whether or not SetImageInfo auto-detects.
        image.magick("EPT");
        image.read(ept);
      } catch (Magick::Exception &) {
      } catch (std::exception &) {
      }
    }
  }

  // Route 2 (NEW): wrap the payload in an ICO container so that
  // ReadICONImage -> BlobToImage re-entry fires. The carved Width/Height
  // feed the directory-entry geometry (deliberately unconstrained).
  {
    Magick::Blob ico = make_ico(payload, plen, Width, Height);
    if (ico.length() != 0) {
      Magick::Image image;
      try {
        image.magick("ICO");
        image.read(ico);
      } catch (Magick::Exception &) {
      } catch (std::exception &) {
      }
    }
  }

  // Anchor: drive the raw payload itself through the JP2/J2K coder so the
  // recorded PoC still reaches ReadJP2Image. We force the magick so the SIZ
  // geometry assumption is tested directly even if container routes reject.
  {
    Magick::Blob raw(payload, plen);
    {
      Magick::Image image;
      try {
        image.magick("J2K");
        image.read(raw);
      } catch (Magick::Exception &) {
      } catch (std::exception &) {
      }
    }
    // Plain auto-detected read as the reference harness would do it.
    try_read(raw);
  }

  return 0;
}