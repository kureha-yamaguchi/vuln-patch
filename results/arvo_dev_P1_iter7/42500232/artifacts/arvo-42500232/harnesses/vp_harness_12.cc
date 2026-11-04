#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Walk every content/entry so the loaded data (incl. MakerNote path) is
 * forced through the value-formatting code after load. */
static void dump_value(ExifEntry *entry, void *user_data) {
  char buf[1024];
  exif_entry_get_value(entry, buf, sizeof(buf));
}
static void data_func(ExifContent *content, void *user_data) {
  exif_content_foreach_entry(content, dump_value, NULL);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 2)
    return 0;

  /* Carve a chunk size from the first byte so libFuzzer controls how the
   * byte stream is split across the loader's state machine. Keep it >=1 so
   * progress is always made. The remaining bytes (including the leading
   * "Exif\0\0" header the PoC carries) are fed verbatim -- same byte-to-API
   * mapping as the reference harness, just delivered through the streaming
   * loader instead of exif_data_new_from_data. */
  unsigned int chunk = (unsigned int)data[0];
  if (chunk == 0)
    chunk = 1;

  const uint8_t *payload = data + 1;
  size_t plen = size - 1;

  ExifLoader *loader = exif_loader_new();
  if (!loader)
    return 0;

  /* Stream the payload into the loader in attacker-chosen chunks, exercising
   * exif_loader_write's chunked EL_* state machine -- a route into
   * exif_data_load_data / interpret_maker_note / the Apple MakerNote loader
   * that does not go through exif_data_new_from_data. */
  size_t off = 0;
  while (off < plen) {
    size_t n = plen - off;
    if (n > chunk)
      n = chunk;
    unsigned char rc = exif_loader_write(
        loader, (unsigned char *)(payload + off), (unsigned int)n);
    off += n;
    if (!rc)
      break; /* loader signalled it has all it needs / rejected input */
  }

  /* Ultimately calls exif_data_load_data -> interpret_maker_note ->
   * exif_mnote_data_load -> exif_mnote_data_apple_load -> exif_get_short /
   * exif_get_sshort (the faulting chain), but reached via the loader API. */
  ExifData *image = exif_loader_get_data(loader);

  if (image) {
    /* Drive the loaded state deeper: force MakerNote value interpretation
     * and generic entry formatting, both of which re-read entry->data that
     * the (unchecked) Apple load path may have under-populated. */
    ExifMnoteData *mn = exif_data_get_mnote_data(image);
    if (mn) {
      int num = exif_mnote_data_count(mn);
      for (int i = 0; i < num; ++i) {
        char buf[1024];
        exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
      }
    }
    exif_data_foreach_content(image, data_func, NULL);

    unsigned char *sbuf = NULL;
    unsigned int ssz = 0;
    exif_data_save_data(image, &sbuf, &ssz);
    if (sbuf)
      free(sbuf);

    exif_data_fix(image);
    exif_data_unref(image);
  }

  exif_loader_unref(loader);
  return 0;
}