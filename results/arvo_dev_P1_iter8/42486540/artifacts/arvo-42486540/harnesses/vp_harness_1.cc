#include <stddef.h>
#include <stdint.h>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H2 harness: reach hfs_cat_traverse via hfs_cat_get_record_offset.
//
// Route: tsk_fs_open_img -> hfs_open succeeds, then drive metadata lookup
// (tsk_fs_file_open_meta on a fuzzer-chosen CNID) which internally resolves
// records via hfs_cat_get_record_offset -> hfs_cat_traverse. This exercises
// the leaf/index record offset + key walk through a *different* callback
// than the find_highest_inum path that the PoC rode.
//
// The reference target maps (data,size) straight into mem_open() to build an
// in-memory image, then opens it. We keep that exact mapping so the recorded
// PoC remains a valid seed: the whole input buffer IS the HFS+ image. We then
// carve a CNID (inum) explicitly from the tail of the buffer and hand the full
// fuzzer range to tsk_fs_file_open_meta so it drives the catalog B-tree walk
// with an attacker-chosen needle key.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  TSK_IMG_INFO *img = nullptr;
  TSK_FS_INFO *fs = nullptr;

  // Build the in-memory image exactly the way the reference harness does:
  // the whole (data,size) buffer is the raw image. This keeps the PoC's
  // bytes-to-API mapping intact.
  try {
    img = mem_open(data, size);
  } catch (...) {
    return 0;
  }
  if (img == nullptr)
    return 0;

  // Open as HFS+ explicitly (the PoC dialect). Using the DETECT type would
  // also work, but pinning HFS gets us into hfs_open directly and keeps the
  // fuzzer focused on the catalog B-tree parser.
  try {
    fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);
  } catch (...) {
    try { img->close(img); } catch (...) {}
    return 0;
  }

  if (fs != nullptr) {
    // Carve several candidate CNIDs from the fuzz bytes and drive metadata
    // lookups. tsk_fs_file_open_meta on an HFS+ fs resolves the inode by
    // looking up the catalog record, which walks the catalog B-tree nodes via
    // hfs_cat_get_record_offset -> hfs_cat_traverse. Giving the full 32-bit
    // range to the fuzzer lets it hit matching and non-matching key records,
    // exercising the record-offset / key-length record walk.

    // Pull a few inums from the input. Use the first bytes (which are also
    // part of the image, but reading them again as integers is harmless and
    // lets the fuzzer steer the CNID independently via mutation).
    TSK_INUM_T inums[4];
    size_t n = 0;

    // Always probe the well-known HFS+ catalog/root CNIDs; these guarantee we
    // reach the traversal even before the fuzzer discovers useful CNIDs.
    inums[n++] = fs->root_inum;
    inums[n++] = 2;  // HFS+ root folder CNID

    // Then two fuzzer-controlled CNIDs carved from the buffer.
    for (size_t slot = 0; slot < 2 && n < 4; ++slot) {
      size_t off = size >= 8 ? size - 8 + slot * 4 : 0;
      uint32_t v = 0;
      for (int b = 0; b < 4; ++b) {
        size_t idx = off + b;
        if (idx < size)
          v |= (uint32_t)data[idx] << (8 * b);
      }
      inums[n++] = (TSK_INUM_T)v;
    }

    for (size_t i = 0; i < n; ++i) {
      TSK_INUM_T inum = inums[i];

      // Clamp only to the fs-declared addressable range to avoid trivially
      // rejected args, but do NOT clamp to "safe" values — the whole point is
      // to let the record walk see arbitrary needle keys.
      if (inum < fs->first_inum || inum > fs->last_inum)
        continue;

      TSK_FS_FILE *file = nullptr;
      try {
        file = tsk_fs_file_open_meta(fs, nullptr, inum);
      } catch (...) {
        file = nullptr;
      }

      if (file != nullptr) {
        try {
          tsk_fs_file_close(file);
        } catch (...) {
        }
      }
    }

    try {
      fs->close(fs);
    } catch (...) {
    }
  }

  try {
    img->close(img);
  } catch (...) {
  }

  return 0;
}