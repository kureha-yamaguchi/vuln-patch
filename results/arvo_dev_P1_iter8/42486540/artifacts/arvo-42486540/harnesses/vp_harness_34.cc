#include <stddef.h>
#include <stdint.h>
#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H7: tsk_fs_open_img_decrypt auto-detect route.
//
// Anchor: exactly the reference harness byte-to-API mapping — the raw
// (data,size) buffer becomes the in-memory image and is handed to
// tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT). TSK_FS_TYPE_DETECT drives
// the auto-detect loop in tsk_fs_open_img_decrypt, which calls EVERY opener
// (ntfs_open, fatfs_open, ext2fs_open, ffs_open, yaffs2_open, hfs_open,
// iso9660_open, apfs_open_auto_detect) on the same bytes. The recorded PoC
// therefore still reaches hfs_open -> hfs_find_highest_inum ->
// hfs_cat_traverse unchanged, while the fuzzer's mutations can flip the
// volume magic so a different opener consumes the bytes and walks its own
// on-disk structures (the sibling-opener variant for this root cause).
//
// Exploration beyond the reference harness: after detection we drive the
// detected filesystem through tsk_fs_dir_open_meta / tsk_fs_dir_getsize /
// tsk_fs_dir_get on the root inode and on a fuzz-chosen inode, exercising
// hfs_dir_open_meta (a different caller of hfs_cat_traverse) and the
// per-opener metadata-record walks, rather than the fls recursion the
// reference harness performs.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  TSK_FS_INFO *fs = nullptr;

  // --- ANCHOR: identical byte-to-API mapping as the reference harness,
  // except FSTYPE is forced to auto-detect so the whole opener table runs.
  try {
    fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
  } catch (...) {
    img->close(img);
    return 0;
  }

  if (fs == nullptr) {
    img->close(img);
    return 0;
  }

  // --- EXPLORE: walk metadata/directory records of whichever filesystem
  // was detected. This reaches hfs_dir_open_meta (sibling caller of
  // hfs_cat_traverse) and the equivalent record-walk code in other openers.
  try {
    // Root directory enumeration.
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
    if (dir != nullptr) {
      size_t n = tsk_fs_dir_getsize(dir);
      // Keep per-input work small.
      if (n > 64)
        n = 64;
      for (size_t i = 0; i < n; ++i) {
        TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
        if (f != nullptr)
          tsk_fs_file_close(f);
      }
      tsk_fs_dir_close(dir);
    }

    // Also drive a fuzz-chosen inode so mutations can steer the record walk
    // to arbitrary catalog nodes (the field that controls where the overflow
    // reads come from is thereby given the full range).
    if (size >= 8) {
      TSK_INUM_T want = 0;
      for (int b = 0; b < 8; ++b)
        want = (want << 8) | (TSK_INUM_T)data[b];

      if (want >= fs->first_inum && want <= fs->last_inum) {
        TSK_FS_FILE *mf = tsk_fs_file_open_meta(fs, nullptr, want);
        if (mf != nullptr)
          tsk_fs_file_close(mf);

        TSK_FS_DIR *dir2 = tsk_fs_dir_open_meta(fs, want);
        if (dir2 != nullptr) {
          size_t n2 = tsk_fs_dir_getsize(dir2);
          if (n2 > 64)
            n2 = 64;
          for (size_t i = 0; i < n2; ++i) {
            TSK_FS_FILE *f = tsk_fs_dir_get(dir2, i);
            if (f != nullptr)
              tsk_fs_file_close(f);
          }
          tsk_fs_dir_close(dir2);
        }
      }
    }
  } catch (...) {
    // fall through to cleanup
  }

  fs->close(fs);
  img->close(img);
  return 0;
}