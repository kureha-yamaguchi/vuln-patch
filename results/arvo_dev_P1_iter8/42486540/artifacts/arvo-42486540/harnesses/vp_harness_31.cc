#include <stddef.h>
#include <stdint.h>
#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H7: tsk_fs_open_img_decrypt auto-detect route.
//
// Anchor: feed (data,size) as the raw image EXACTLY the way the reference
// harness does -- mem_open(data,size) then tsk_fs_open_img(img,0,DETECT).
// The DETECT path runs every FS opener (ntfs/fat/ext/ffs/yaffs/hfs/iso/apfs)
// over the same bytes, so the recorded HFS+ PoC still reaches hfs_open ->
// hfs_find_highest_inum -> hfs_cat_traverse and reproduces the overflow.
//
// Explore: after (and instead of) the plain FULL recursive fls, we drive the
// detected filesystem through additional public entry points that no accepted
// harness calls -- tsk_fs_dir_open_meta on multiple inode numbers carved from
// the fuzz bytes, and metadata file opens -- so that on the FIXED build the
// fuzzer's mutations (which can flip the volume magic to NTFS/ISO/FAT/EXT)
// explore each sibling opener's own header-trust logic through the same bytes.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  TSK_IMG_INFO *img = nullptr;
  TSK_FS_INFO *fs = nullptr;

  // --- Anchor: identical byte-to-API mapping as the reference harness ---
  img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);

  if (fs != nullptr) {
    // Primary route (same as reference): full recursive listing.
    tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
               TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);

    // --- Explore: drive the detected FS through directory/metadata lookups,
    //     which traverse the same catalog B-tree (for HFS+) via different
    //     callbacks, and exercise sibling openers' metadata paths otherwise. ---

    // Walk the root directory explicitly.
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
    if (dir != nullptr) {
      size_t n = tsk_fs_dir_getsize(dir);
      if (n > 4096) n = 4096;
      for (size_t i = 0; i < n; ++i) {
        TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
        if (f != nullptr) {
          tsk_fs_file_close(f);
        }
      }
      tsk_fs_dir_close(dir);
    }

    // Carve a handful of inode numbers from the fuzz bytes and attempt
    // metadata opens -- this exercises hfs_dir_open_meta / file_add_meta,
    // which call hfs_cat_traverse / hfs_cat_get_record_offset along paths
    // the find_highest_inum route does not cover.
    size_t off = 0;
    for (int attempt = 0; attempt < 8 && off + 8 <= size; ++attempt) {
      TSK_INUM_T addr = 0;
      for (int b = 0; b < 8; ++b) {
        addr = (addr << 8) | (TSK_INUM_T)data[off + b];
      }
      off += 8;

      // Clamp into a plausible inode range so the lookup actually walks the
      // catalog rather than being rejected instantly; but keep the full low
      // bits variable so the fuzzer owns the record-walk target.
      TSK_INUM_T a = fs->first_inum + (addr % (fs->last_inum - fs->first_inum + 1));

      TSK_FS_DIR *d2 = tsk_fs_dir_open_meta(fs, a);
      if (d2 != nullptr) {
        size_t m = tsk_fs_dir_getsize(d2);
        if (m > 1024) m = 1024;
        for (size_t i = 0; i < m; ++i) {
          TSK_FS_FILE *f = tsk_fs_dir_get(d2, i);
          if (f != nullptr)
            tsk_fs_file_close(f);
        }
        tsk_fs_dir_close(d2);
      }

      TSK_FS_FILE *mf = tsk_fs_file_open_meta(fs, nullptr, a);
      if (mf != nullptr) {
        tsk_fs_file_close(mf);
      }
    }

    fs->close(fs);
  }

  img->close(img);
  return 0;
}