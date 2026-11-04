#include <stddef.h>
#include <stdint.h>
#include <string>
#include <libraw.h>

#include <cstring>
#include <vector>

// Interpolation modes, in a bounded array: the loop below uses the element
// count, not sizeof(), so the harness itself never reads past the end.
static const int kQualities[] = {0, 1, 2, 3, 4, 11, 12};
static const size_t kNumQualities = sizeof(kQualities) / sizeof(kQualities[0]);

static void drive(LibRaw &lr, const char *buf, size_t len, int qsel, bool make_mem) {
  int r = lr.open_buffer(const_cast<char *>(buf), len);
  if (r != LIBRAW_SUCCESS) return;
  r = lr.unpack();
  if (r != LIBRAW_SUCCESS) return;
  lr.output_params_ptr()->user_qual =
      kQualities[(unsigned)qsel % kNumQualities];
  r = lr.dcraw_process();
  if (r != LIBRAW_SUCCESS) return;
  if (make_mem) {
    int err = 0;
    libraw_processed_image_t *img = lr.dcraw_make_mem_image(&err);
    if (img) LibRaw::dcraw_clear_mem(img);
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 15000000) return 0;
  if (size < 1) return 0;

  // 1) Anchor: the raw bytes exactly as the reference harness passes them.
  {
    LibRaw lr;
    int qsel = size > 4 ? data[size - 1] : 0;
    drive(lr, reinterpret_cast<const char *>(data), size, qsel, true);
    lr.recycle();
  }

  // 2) H2: big-endian classic TIFF container (MM\0*), fuzz bytes own the IFD
  //    entries (tag/type/count/value in big-endian order) and the trailing
  //    payload the value/offset fields may point into (or beyond).
  if (size < 2 || size > 1000000) return 0;
  {
    size_t pos = 0;
    unsigned nent = (data[pos++] % 24) + 1;
    uint8_t qsel = data[pos++];
    size_t avail_entries = (size - pos) / 12;
    if (avail_entries < nent) nent = (unsigned)avail_entries;
    if (nent == 0) return 0;

    std::vector<uint8_t> buf;
    buf.reserve(8 + 2 + nent * 12 + 4 + (size - pos));
    // Header: "MM", magic 42 BE, first IFD offset = 8 BE.
    const uint8_t hdr[8] = {'M', 'M', 0x00, 0x2A, 0x00, 0x00, 0x00, 0x08};
    buf.insert(buf.end(), hdr, hdr + 8);
    buf.push_back((uint8_t)(nent >> 8));
    buf.push_back((uint8_t)(nent & 0xff));
    // Entries straight from fuzz bytes: no clamping of count/offset fields.
    buf.insert(buf.end(), data + pos, data + pos + nent * 12);
    pos += nent * 12;
    // Next IFD offset: 0 (single directory).
    buf.push_back(0); buf.push_back(0); buf.push_back(0); buf.push_back(0);
    // Remaining fuzz bytes as data area referenced by entry offsets.
    buf.insert(buf.end(), data + pos, data + size);

    LibRaw lr;
    drive(lr, reinterpret_cast<const char *>(buf.data()), buf.size(), qsel,
          (qsel & 1) != 0);
    lr.recycle();

    // Re-entrant use on the same object: open a second time after recycle.
    if (qsel & 2) {
      drive(lr, reinterpret_cast<const char *>(buf.data()), buf.size(),
            qsel >> 2, false);
      lr.recycle();
    }
  }

  return 0;
}