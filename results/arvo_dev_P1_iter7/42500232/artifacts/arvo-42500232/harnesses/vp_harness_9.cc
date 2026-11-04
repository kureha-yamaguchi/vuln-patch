#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <stddef.h>
#include <stdlib.h>

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <vector>

// Route: build a Pentax (AOC / QVC / v1) MakerNote container from the fuzz
// bytes, load it through exif_data_new_mem + exif_data_load_data, then walk
// the MakerNote via the per-entry accessors (id/name/title/description/value).
// This drives mnote_pentax_entry_get_value -> exif_get_short(entry->data).
// Afterwards, the raw input goes through the reference anchor
// exif_data_new_from_data(data, size).

static void put16(uint8_t *p, uint16_t v, bool mm) {
  if (mm) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
  else    { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
}

static void put32(uint8_t *p, uint32_t v, bool mm) {
  if (mm) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
  } else {
    p[0] = (uint8_t)v;         p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
  }
}

// Raw (pre-base) tag ids that land on the SHORT-valued MODE/QUALITY/... cases.
static const uint16_t kShortTags[] = {
    0x0001, 0x0002, 0x0003, 0x0004, 0x0007, 0x0008, 0x0009, 0x000b,
    0x000c, 0x000d, 0x000e, 0x000f, 0x0014, 0x0017, 0x0019, 0x3007};

static void walk_mnote(ExifMnoteData *mn, uint8_t lenSel) {
  if (!mn) return;
  exif_mnote_data_ref(mn);
  unsigned int n = exif_mnote_data_count(mn);
  if (n > 512) n = 512;
  for (unsigned int i = 0; i < n; ++i) {
    (void)exif_mnote_data_get_id(mn, i);
    (void)exif_mnote_data_get_name(mn, i);
    (void)exif_mnote_data_get_title(mn, i);
    (void)exif_mnote_data_get_description(mn, i);

    char buf[512];
    memset(buf, 0x5a, sizeof(buf));
    unsigned int maxlen = 1 + ((unsigned int)lenSel + i * 7u) % 255u;
    const char *r = exif_mnote_data_get_value(mn, i, buf, maxlen);
    for (size_t k = maxlen; k < sizeof(buf); ++k) {
      if ((unsigned char)buf[k] != 0x5a) {
        fprintf(stderr,
                "[oracle:mnote-maxlen] get_value wrote past maxlen=%u at %zu\n",
                maxlen, k);
        abort();
      }
    }
    if (r == buf && !memchr(buf, 0, maxlen)) {
      fprintf(stderr,
              "[oracle:mnote-nul] get_value result not NUL-terminated within %u\n",
              maxlen);
      abort();
    }
  }
  exif_mnote_data_unref(mn);
}

static void dump_value(ExifEntry *entry, void *) {
  char buf[1024];
  exif_entry_get_value(entry, buf, sizeof(buf));
}

static void data_func(ExifContent *content, void *) {
  exif_content_foreach_entry(content, dump_value, NULL);
}

static void pentax_route(const uint8_t *data, size_t size) {
  if (size < 4) return;
  const uint8_t flags = data[0];
  const uint8_t cntLo = data[1], cntHi = data[2];
  const unsigned nent = data[3] % 9;
  size_t pos = 4;

  const bool outerMM = flags & 1;
  const unsigned dialect = (flags >> 1) & 3;  // 0 AOC, 1 QVC, 2 v1, 3 AOC/bad order
  const bool mnMMsel = (flags >> 3) & 1;

  // Maker note header
  std::vector<uint8_t> mn;
  bool mnMM = outerMM;
  if (dialect == 2) {
    mn.push_back(0x00);
    mn.push_back(0x1b);  // v1: this is also the count
  } else {
    const char *magic = (dialect == 1) ? "QVC" : "AOC";
    mn.push_back(magic[0]); mn.push_back(magic[1]); mn.push_back(magic[2]);
    mn.push_back(0);
    if (dialect == 3) {
      mn.push_back(0); mn.push_back(0);
    } else if (mnMMsel) {
      mn.push_back('M'); mn.push_back('M'); mnMM = true;
    } else {
      mn.push_back('I'); mn.push_back('I'); mnMM = false;
    }
    mn.push_back(cntLo);  // count: fuzzer-owned, unclamped
    mn.push_back(cntHi);
  }

  const uint32_t mnTiffOff = 44;
  const uint32_t payloadOff = mnTiffOff + (uint32_t)mn.size() + 12u * nent;

  for (unsigned e = 0; e < nent; ++e) {
    uint8_t raw[11];
    memset(raw, 0, sizeof(raw));
    for (int k = 0; k < 11 && pos < size; ++k) raw[k] = data[pos++];
    uint8_t ent[12];
    const uint8_t sel = raw[0];
    if (sel & 1) {
      put16(ent, kShortTags[(sel >> 1) % (sizeof(kShortTags) / sizeof(kShortTags[0]))], mnMM);
    } else {
      ent[0] = raw[1]; ent[1] = raw[2];
    }
    if (sel & 0x40) {
      put16(ent + 2, 3 /* SHORT */, mnMM);
      put32(ent + 4, (sel & 0x80) ? 2u : 1u, mnMM);
    } else {
      ent[2] = raw[3]; ent[3] = raw[4];
      ent[4] = raw[5]; ent[5] = raw[6]; ent[6] = raw[7]; ent[7] = raw[8];
    }
    if (sel & 0x20) {
      put32(ent + 8, payloadOff + raw[9], mnMM);
    } else {
      ent[8] = raw[9]; ent[9] = raw[10];
      ent[10] = raw[1]; ent[11] = raw[2];
    }
    mn.insert(mn.end(), ent, ent + 12);
  }

  size_t rest = size - pos;
  if (rest > 4096) rest = 4096;
  mn.insert(mn.end(), data + pos, data + pos + rest);

  // Outer EXIF/TIFF container
  std::vector<uint8_t> buf(6 + mnTiffOff, 0);
  memcpy(buf.data(), "Exif\0\0", 6);
  uint8_t *t = buf.data() + 6;
  t[0] = t[1] = outerMM ? 'M' : 'I';
  put16(t + 2, 0x002a, outerMM);
  put32(t + 4, 8, outerMM);
  // IFD0: ExifIfdPointer
  put16(t + 8, 1, outerMM);
  put16(t + 10, 0x8769, outerMM);
  put16(t + 12, 4, outerMM);
  put32(t + 14, 1, outerMM);
  put32(t + 18, 26, outerMM);
  put32(t + 22, 0, outerMM);
  // EXIF IFD: MakerNote
  put16(t + 26, 1, outerMM);
  put16(t + 28, 0x927c, outerMM);
  put16(t + 30, 7, outerMM);
  put32(t + 32, (uint32_t)mn.size(), outerMM);
  put32(t + 36, mnTiffOff, outerMM);
  put32(t + 40, 0, outerMM);
  buf.insert(buf.end(), mn.begin(), mn.end());

  ExifMem *mem = exif_mem_new_default();
  if (!mem) return;
  ExifData *ed = exif_data_new_mem(mem);
  exif_mem_unref(mem);
  if (!ed) return;
  exif_data_load_data(ed, buf.data(), (unsigned int)buf.size());
  walk_mnote(exif_data_get_mnote_data(ed), cntLo ^ flags);
  exif_data_foreach_content(ed, data_func, NULL);
  exif_data_unref(ed);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // New route first: synthesized Pentax MakerNote container.
  pentax_route(data, size);

  // Anchor: same bytes-to-API mapping as the reference harness.
  ExifData *image = exif_data_new_from_data(data, size);
  if (image) {
    walk_mnote(exif_data_get_mnote_data(image), size > 0 ? data[size - 1] : 0);
    exif_data_foreach_content(image, data_func, NULL);
    exif_data_fix(image);
    exif_data_unref(image);
  }
  return 0;
}