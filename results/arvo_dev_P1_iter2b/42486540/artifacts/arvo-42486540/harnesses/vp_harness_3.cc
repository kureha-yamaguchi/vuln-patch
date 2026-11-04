#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// This harness opens a NEW ROUTE into hfs_cat_traverse / hfs_open compared with
// the reference fls harness (which goes tsk_fs_open_img -> tsk_fs_fls).
//
// Route taken here:
//   1) tsk_fs_open_img  (same anchored byte-to-API mapping as the reference
//      harness: raw (data,size) wrapped by mem_open, offset 0, forced HFS type).
//      hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse runs during open,
//      which is the anchored crash site.
//   2) On a fixed build, where that open-time crash is gone, we then drive the
//      SAME parsed filesystem state into hfs_dir_open_meta via the public
//      tsk_fs_dir_open_meta entry point.  hfs_dir_open_meta is a *distinct*
//      caller of hfs_cat_traverse (see call graph) and is reached by NO existing
//      accepted harness.  This exercises hfs_cat_traverse along a second route
//      (the catalog B-tree lookup for a directory), probing whether a fix that
//      hardened the find_highest_inum path also covers the dir-open path.
//   3) We also pull meta for each listed entry via tsk_fs_file_open_meta, which
//      drives hfs_cat_get_record_offset -> hfs_cat_traverse for arbitrary CNIDs
//      carved from the fuzz input, so the fuzzer can reach the B-tree traversal
//      with attacker-chosen inode numbers rather than only the root.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 8)
    return 0;

  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Anchor: identical byte mapping to the reference harness.
  // hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse happens here.
  TSK_FS_INFO *fs =
      tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);

  if (fs != nullptr) {
    // Route A: open the root directory's metadata directly.  This goes through
    // hfs_dir_open_meta, a different caller of hfs_cat_traverse than the one on
    // the open path, exercising the catalog B-tree directory lookup.
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
    if (dir != nullptr) {
      size_t n = tsk_fs_dir_getsize(dir);
      // Cap work to keep each run bounded.
      if (n > 4096)
        n = 4096;
      for (size_t i = 0; i < n; ++i) {
        TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
        if (f != nullptr)
          tsk_fs_file_close(f);
      }
      tsk_fs_dir_close(dir);
    }

    // Route B: drive hfs_cat_traverse with attacker-chosen CNIDs by opening
    // metadata for inode numbers carved from the fuzz input.  This reaches the
    // catalog record lookup (hfs_cat_get_record_offset -> hfs_cat_traverse)
    // with values the open path never selects.
    {
      size_t off = 0;
      int attempts = 0;
      while (off + 4 <= size && attempts < 32) {
        TSK_INUM_T inum =
            (TSK_INUM_T)data[off] |
            ((TSK_INUM_T)data[off + 1] << 8) |
            ((TSK_INUM_T)data[off + 2] << 16) |
            ((TSK_INUM_T)data[off + 3] << 24);
        off += 4;
        ++attempts;

        // Keep within the declared inode range so the library actually attempts
        // a catalog lookup rather than rejecting on bounds immediately.
        if (fs->last_inum >= fs->first_inum) {
          TSK_INUM_T span = fs->last_inum - fs->first_inum + 1;
          if (span != 0)
            inum = fs->first_inum + (inum % span);
        }

        TSK_FS_FILE *f = tsk_fs_file_open_meta(fs, nullptr, inum);
        if (f != nullptr)
          tsk_fs_file_close(f);
      }
    }

    // Route C: also try opening the chosen inums as directories, hitting
    // hfs_dir_open_meta for non-root CNIDs.
    {
      size_t off = 0;
      int attempts = 0;
      while (off + 4 <= size && attempts < 16) {
        TSK_INUM_T inum =
            (TSK_INUM_T)data[off] |
            ((TSK_INUM_T)data[off + 1] << 8) |
            ((TSK_INUM_T)data[off + 2] << 16) |
            ((TSK_INUM_T)data[off + 3] << 24);
        off += 4;
        ++attempts;

        if (fs->last_inum >= fs->first_inum) {
          TSK_INUM_T span = fs->last_inum - fs->first_inum + 1;
          if (span != 0)
            inum = fs->first_inum + (inum % span);
        }

        TSK_FS_DIR *d = tsk_fs_dir_open_meta(fs, inum);
        if (d != nullptr)
          tsk_fs_dir_close(d);
      }
    }

    fs->close(fs);
  }

  img->close(img);
  return 0;
}