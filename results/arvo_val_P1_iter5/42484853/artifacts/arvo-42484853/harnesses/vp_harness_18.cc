#include <stddef.h>
#include <stdint.h>
#include <string>
#include <libraw.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

// H4 route: palette-colour classic little-endian TIFF with a ColorMap (320)
// whose count and BitsPerSample are owned by the fuzzer, driven through
// open_buffer/unpack/unpack_thumb/dcraw_process/dcraw_make_mem_image.
// Afterwards the raw fuzz bytes are fed unchanged (reference mapping) through
// the same deeper pipeline.

static void put16(std::vector<uint8_t> &b, size_t off, uint16_t v) {
  b[off] = (uint8_t)(v & 0xff);
  b[off + 1] = (uint8_t)(v >> 8);
}
static void put32(std::vector<uint8_t> &b, size_t off, uint32_t v) {
  b[off] = (uint8_t)(v & 0xff);
  b[off + 1] = (uint8_t)((v >> 8) & 0xff);
  b[off + 2] = (uint8_t)((v >> 16) & 0xff);
  b[off + 3] = (uint8_t)((v >> 24) & 0xff);
}

static void entry(std::vector<uint8_t> &b, size_t &off, uint16_t tag,
                  uint16_t type, uint32_t count, uint32_t value) {
  put16(b, off, tag);
  put16(b, off + 2, type);
  put32(b, off + 4, count);
  if (type == 3 && count == 1) {
    put16(b, off + 8, (uint16_t)value);
    put16(b, off + 10, 0);
  } else {
    put32(b, off + 8, value);
  }
  off += 12;
}

static void check_mem_image(LibRaw *lr) {
  int w = 0, h = 0, c = 0, bps = 0;
  lr->get_mem_image_format(&w, &h, &c, &bps);
  int err = 0;
  libraw_processed_image_t *img = lr->dcraw_make_mem_image(&err);
  if (!img) return;
  if (img->type == LIBRAW_IMAGE_BITMAP) {
    unsigned long long expect = (unsigned long long)img->width * img->height *
                                img->colors * (img->bits / 8);
    if ((unsigned long long)img->data_size != expect) {
      fprintf(stderr,
              "[oracle:mem_image_size] data_size=%u but w*h*c*bytes=%llu\n",
              (unsigned)img->data_size, expect);
      std::abort();
    }
    if (img->width != (unsigned)w || img->height != (unsigned)h ||
        img->colors != c || img->bits != bps) {
      fprintf(stderr,
              "[oracle:mem_image_fmt] image %ux%ux%d@%d vs format %dx%dx%d@%d\n",
              (unsigned)img->width, (unsigned)img->height, (int)img->colors,
              (int)img->bits, w, h, c, bps);
      std::abort();
    }
  }
  LibRaw::dcraw_clear_mem(img);
}

static void drive(const uint8_t *buf, size_t len, int qual, bool half) {
  LibRaw *lr = new LibRaw();
  if (lr->open_buffer(const_cast<char *>(reinterpret_cast<const char *>(buf)),
                      len) != LIBRAW_SUCCESS) {
    delete lr;
    return;
  }
  // Thumbnail path first: separate tag consumers of the same IFD.
  if (lr->unpack_thumb() == LIBRAW_SUCCESS) {
    int terr = 0;
    libraw_processed_image_t *th = lr->dcraw_make_mem_thumb(&terr);
    if (th) LibRaw::dcraw_clear_mem(th);
  }
  if (lr->unpack() != LIBRAW_SUCCESS) {
    delete lr;
    return;
  }
  lr->output_params_ptr()->user_qual = qual;
  lr->output_params_ptr()->half_size = half ? 1 : 0;
  if (lr->dcraw_process() == LIBRAW_SUCCESS) {
    check_mem_image(lr);
  }
  lr->recycle();
  delete lr;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 15000000) return 0;

  static const int quals[] = {0, 1, 2, 3, 4, 11, 12};
  static const char *makes[] = {"Canon", "NIKON", "SONY", "Kodak",
                                "OLYMPUS", "Leaf", "Phase One", "Hasselblad"};

  // ---- Route H4: synthesized palette TIFF ----
  if (size >= 14) {
    uint16_t bps = (uint16_t)(data[0] | (data[1] << 8));          // unclamped
    uint32_t cmap_count = (uint32_t)data[2] | ((uint32_t)data[3] << 8) |
                          ((uint32_t)data[4] << 16) |
                          ((uint32_t)data[5] << 24);               // unclamped
    uint16_t width = (uint16_t)(((data[6] | (data[7] << 8)) % 1024) + 1);
    uint16_t height = (uint16_t)(((data[8] | (data[9] << 8)) % 1024) + 1);
    const char *make = makes[data[10] % 8];
    uint16_t cmap_type = (data[11] & 1) ? 4 : 3;
    uint16_t spp = (uint16_t)((data[12] % 4) + 1);
    int qual = quals[data[13] % 7];

    const uint8_t *payload = data + 14;
    size_t plen = size - 14;
    if (plen > (1u << 20)) plen = 1u << 20;

    const int N = 11;
    size_t ifd = 8;
    size_t make_off = ifd + 2 + N * 12 + 4;
    size_t data_off = make_off + 16;
    std::vector<uint8_t> b(data_off + plen, 0);
    b[0] = 'I'; b[1] = 'I'; b[2] = 42; b[3] = 0;
    put32(b, 4, (uint32_t)ifd);
    put16(b, ifd, N);
    size_t off = ifd + 2;
    entry(b, off, 256, 3, 1, width);
    entry(b, off, 257, 3, 1, height);
    entry(b, off, 258, 3, 1, bps);
    entry(b, off, 259, 3, 1, 1);
    entry(b, off, 262, 3, 1, 3);  // Photometric = palette
    size_t mlen = strlen(make) + 1;
    entry(b, off, 271, 2, (uint32_t)mlen, (uint32_t)make_off);
    entry(b, off, 273, 4, 1, (uint32_t)data_off);
    entry(b, off, 277, 3, 1, spp);
    entry(b, off, 278, 3, 1, height);
    entry(b, off, 279, 4, 1, (uint32_t)plen);
    entry(b, off, 320, cmap_type, cmap_count, (uint32_t)data_off);
    put32(b, off, 0);
    memcpy(&b[make_off], make, mlen);
    if (plen) memcpy(&b[data_off], payload, plen);

    drive(b.data(), b.size(), qual, true);
  }

  // ---- Anchor: raw bytes exactly as the reference harness passes them ----
  if (size > 0) {
    int qual = quals[data[size - 1] % 7];
    drive(data, size, qual, (data[size - 1] & 0x80) != 0);
  }
  return 0;
}