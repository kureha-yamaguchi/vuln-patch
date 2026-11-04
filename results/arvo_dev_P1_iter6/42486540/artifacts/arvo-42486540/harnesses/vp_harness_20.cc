#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H3: drive the exact PoC byte-to-API mapping of the reference harness
// (mem image -> tsk_fs_open_img with autodetect), which reaches
// hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse.
//
// New route: after the anchored open succeeds (on the fixed build), drive the
// same parsed HFS catalog state through a DIFFERENT region entry point that the
// accepted set does not call: hfs_find_highest_inum is reached again via
// hfs_dir_open_meta / tsk_fs_dir_open_meta-style directory enumeration, but
// here we additionally exercise tsk_fs_file_open_meta over a fuzzer-chosen
// inode range, which re-enters the catalog B-tree walk through
// hfs_cat_get_record_offset (a sibling caller of hfs_cat_traverse that the
// set has NOT exercised).

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness byte-to-API mapping EXACTLY: the whole buffer
  // is the raw image, passed to tsk_fs_open_img at offset 0 with autodetect.
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
  if (fs != nullptr) {
    // Anchor behaviour preserved: hfs_open already called
    // hfs_find_highest_inum -> hfs_cat_traverse during open.

    // Exploration: re-drive the same catalog B-tree through sibling callers.
    // Carve a set of inode numbers from the trailing fuzz bytes and feed them
    // to tsk_fs_file_open_meta, which re-enters the catalog walk
    // (hfs_cat_get_record_offset -> hfs_cat_traverse) with attacker-chosen
    // CNIDs rather than the root inum only.
    TSK_INUM_T base = fs->root_inum;

    // Try the root metadata open (the reference harness only does fls).
    {
      TSK_FS_FILE *f = tsk_fs_file_open_meta(fs, nullptr, base);
      if (f != nullptr)
        tsk_fs_file_close(f);
    }

    // Carve several candidate inode numbers from the input and walk the
    // catalog B-tree for each, driving hfs_cat_get_record_offset.
    size_t off = 0;
    for (int i = 0; i < 8 && off + 4 <= size; ++i, off += 4) {
      uint32_t raw = (uint32_t)data[off] |
                     ((uint32_t)data[off + 1] << 8) |
                     ((uint32_t)data[off + 2] << 16) |
                     ((uint32_t)data[off + 3] << 24);
      // Do not clamp: give the full range to the catalog lookup so a CNID
      // that drives an out-of-range node index is reachable.
      TSK_INUM_T inum = (TSK_INUM_T)raw;

      TSK_FS_FILE *f = tsk_fs_file_open_meta(fs, nullptr, inum);
      if (f != nullptr)
        tsk_fs_file_close(f);
    }

    // Also drive directory enumeration, another path into hfs_dir_open_meta.
    {
      TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, base);
      if (dir != nullptr) {
        size_t n = tsk_fs_dir_getsize(dir);
        if (n > 64) n = 64;
        for (size_t j = 0; j < n; ++j) {
          TSK_FS_FILE *df = tsk_fs_dir_get(dir, j);
          if (df != nullptr)
            tsk_fs_file_close(df);
        }
        tsk_fs_dir_close(dir);
      }
    }

    fs->close(fs);
  }

  img->close(img);
  return 0;
}