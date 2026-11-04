#include <stddef.h>
#include <stdint.h>
#include <string>
#include <libraw.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

// Harness for H4: strip offset/count handling. LibRaw is driven through
// routes the accepted harnesses do not take: unpack_thumb, raw2image_ex,
// subtract_black, get_decoder_info, dcraw_make_mem_image,
// dcraw_make_mem_thumb and dcraw_clear_mem. A second pass builds a
// classic little-endian TIFF in the harness whose StripOffsets and
// StripByteCounts count/value fields come straight from the fuzz bytes.

static uint32_t rd32(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
         ((uint32_t)p[3] << 24);
}

static void put16(std::vector<uint8_t> &v, size_t off, uint16_t x) {
  v[off] = (uint8_t)x;
  v[off + 1] = (uint8_t)(x >> 8);
}

static void put32(std::vector<uint8_t> &v, size_t off, uint32_t x) {
  v[off] = (uint8_t)x;
  v[off + 1] = (uint8_t)(x >> 8);
  v[off + 2] = (uint8_t)(x >> 16);
  v[off + 3] = (uint8_t)(x >> 24);
}

static void put_entry(std::vector<uint8_t> &v, size_t off, uint16_t tag,
                      uint16_t type, uint32_t count, uint32_t value) {
  put16(v, off, tag);
  put16(v, off + 2, type);
  put32(v, off + 4, count);
  put32(v, off + 8, value);
}

static void drive(LibRaw &lr, uint8_t sel, bool full) {
  libraw_decoder_info_t dinfo;
  memset(&dinfo, 0, sizeof(dinfo));
  lr.get_decoder_info(&dinfo);

  // Thumbnail route: separate reader of offset/length pairs from the file.
  if (lr.unpack_thumb() == LIBRAW_SUCCESS) {
    int err = 0;
    libraw_processed_image_t *th = lr.dcraw_make_mem_thumb(&err);
    if (th) LibRaw::dcraw_clear_mem(th);
  }

  // Bound the work so the fuzzer stays fast.
  uint64_t rw = lr.imgdata.sizes.raw_width;
  uint64_t rh = lr.imgdata.sizes.raw_height;
  if (rw * rh > 50ull * 1000 * 1000) return;

  if (lr.unpack() != LIBRAW_SUCCESS) return;
  if (!full) return;

  if (sel & 1) {
    lr.raw2image_ex(0);
    lr.subtract_black();
  }

  static const int quals[] = {0, 1, 2, 3, 4, 11, 12};
  lr.output_params_ptr()->user_qual =
      quals[(sel >> 1) % (sizeof(quals) / sizeof(quals[0]))];

  if (lr.dcraw_process() != LIBRAW_SUCCESS) return;

  int err = 0;
  libraw_processed_image_t *img = lr.dcraw_make_mem_image(&err);
  if (img) {
    if (img->type == LIBRAW_IMAGE_BITMAP && img->bits >= 8) {
      uint64_t expect = (uint64_t)img->width * img->height * img->colors *
                        (img->bits / 8);
      if ((uint64_t)img->data_size != expect) {
        fprintf(stderr,
                "[oracle:mem_image_size] data_size=%u expected=%llu\n",
                (unsigned)img->data_size, (unsigned long long)expect);
        std::abort();
      }
    }
    LibRaw::dcraw_clear_mem(img);
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 15000000 || size == 0) return 0;

  uint8_t sel = data[size - 1];

  // Pass 1: the input as-is, mapped exactly like the reference harness.
  {
    LibRaw lr;
    int r = lr.open_buffer(
        const_cast<char *>(reinterpret_cast<const char *>(data)), size);
    if (r == LIBRAW_SUCCESS) drive(lr, sel, true);
  }

  // Pass 2: harness-built classic LE TIFF with fuzz-controlled
  // StripOffsets / StripByteCounts count and value fields.
  if (size < 20) return 0;
  uint32_t so_count = rd32(data);
  uint32_t so_val = rd32(data + 4);
  uint32_t bc_count = rd32(data + 8);
  uint32_t bc_val = rd32(data + 12);
  uint16_t width = (uint16_t)(data[16] | (data[17] << 8));
  uint16_t height = (uint16_t)(data[18] | (data[19] << 8));

  const uint16_t nent = 12;
  const size_t ifd_off = 8;
  const size_t ifd_len = 2 + nent * 12 + 4;
  const size_t make_off = ifd_off + ifd_len;
  const char make[] = "Canon";
  const size_t model_off = make_off + 8;
  const char model[] = "EOS D30";
  const size_t payload_off = model_off + 8;
  size_t plen = size > 65536 ? 65536 : size;

  std::vector<uint8_t> t(payload_off + plen, 0);
  t[0] = 'I'; t[1] = 'I'; t[2] = 42; t[3] = 0;
  put32(t, 4, (uint32_t)ifd_off);
  put16(t, ifd_off, nent);
  size_t e = ifd_off + 2;
  put_entry(t, e, 254, 4, 1, 0); e += 12;
  put_entry(t, e, 256, 3, 1, width); e += 12;
  put_entry(t, e, 257, 3, 1, height); e += 12;
  put_entry(t, e, 258, 3, 1, 8 + (sel & 7)); e += 12;
  put_entry(t, e, 259, 3, 1, (sel & 0x10) ? 7 : 1); e += 12;
  put_entry(t, e, 262, 3, 1, (sel & 0x20) ? 32803 : 2); e += 12;
  put_entry(t, e, 271, 2, sizeof(make), (uint32_t)make_off); e += 12;
  put_entry(t, e, 272, 2, sizeof(model), (uint32_t)model_off); e += 12;
  put_entry(t, e, 273, 4, so_count, so_val); e += 12;
  put_entry(t, e, 277, 3, 1, (sel & 0x40) ? 3 : 1); e += 12;
  put_entry(t, e, 278, 4, 1, (uint32_t)height); e += 12;
  put_entry(t, e, 279, 4, bc_count, bc_val); e += 12;
  put32(t, e, 0);
  memcpy(&t[make_off], make, sizeof(make));
  memcpy(&t[model_off], model, sizeof(model));
  memcpy(&t[payload_off], data, plen);

  {
    LibRaw lr;
    int r = lr.open_buffer(reinterpret_cast<char *>(t.data()), t.size());
    if (r == LIBRAW_SUCCESS) drive(lr, sel, false);
  }

  return 0;
}