#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H4: drive the recorded HFS+ catalog bytes into
//   tsk_fs_open_img -> hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse
//
// Anchor: feed (data,size) to the API EXACTLY as the reference harness does,
//   tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT), so the recorded PoC still
//   crashes the vulnerable build at the known site.
//
// Explore: after the anchor, re-run the same bytes through a DIFFERENT route
//   not used by any accepted harness -- an explicit HFS-typed open at a
//   fuzzer-controlled byte offset (TSK_FS_TYPE_HFS_DETECT), which forces the
//   hfs_open branch directly (skipping the other FS_OPENERS probes) and lets
//   mutations push the wrapper / embedded-offset fields through hfs_open's
//   HFS-wrapped-HFS+ recursion into hfs_find_highest_inum/hfs_cat_traverse at
//   a different offset with the same unchecked catalog fields.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 8)
    return 0;

  // ---- Anchor: identical byte-to-API mapping as the reference harness ----
  {
    TSK_IMG_INFO *img = mem_open(data, size);
    if (img != nullptr) {
      TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
      if (fs != nullptr) {
        // Drive the parsed state a little further, like the reference harness.
        tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
                   TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);
        fs->close(fs);
      }
      img->close(img);
    }
  }

  // ---- Explore: NEW route, explicit HFS type, fuzzer-chosen offset ----
  // Carve an offset from the first bytes but keep the same payload bytes going
  // to the API (no re-encoding of the catalog content). Clamp only so the read
  // stays inside the in-memory image; do NOT clamp the catalog fields.
  {
    TSK_IMG_INFO *img = mem_open(data, size);
    if (img == nullptr)
      return 0;

    // Offset is a multiple of 512 (sector-aligned, as real volumes are),
    // derived from fuzz bytes, kept within the image.
    uint64_t raw = ((uint64_t)data[0]) | ((uint64_t)data[1] << 8);
    TSK_OFF_T off = (TSK_OFF_T)((raw % 8) * 512);
    if (off >= (TSK_OFF_T)size)
      off = 0;

    // TSK_FS_TYPE_HFS_DETECT forces tsk_fs_open_img_decrypt straight into
    // hfs_open (bypassing the autodetect probe loop), so the same attacker
    // controlled superblock / wrapper / catalog bytes reach
    // hfs_find_highest_inum -> hfs_cat_traverse through a route no accepted
    // harness exercises.
    TSK_FS_INFO *fs = tsk_fs_open_img(img, off, TSK_FS_TYPE_HFS_DETECT);
    if (fs != nullptr) {
      // Exercise the directory-open path too (another caller of the catalog
      // traversal), driving the same bytes deeper before teardown.
      TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
      if (dir != nullptr) {
        size_t n = tsk_fs_dir_getsize(dir);
        for (size_t i = 0; i < n && i < 64; ++i) {
          TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
          if (f != nullptr)
            tsk_fs_file_close(f);
        }
        tsk_fs_dir_close(dir);
      }
      fs->close(fs);
    }
    img->close(img);
  }

  return 0;
}