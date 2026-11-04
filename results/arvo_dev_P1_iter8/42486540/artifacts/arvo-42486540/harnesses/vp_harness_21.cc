#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H7 route: drive the raw PoC bytes through tsk_fs_open_img with
// TSK_FS_TYPE_DETECT exactly as the reference harness does. The auto-detect
// loop in tsk_fs_open_img_decrypt runs EVERY opener (ntfs_open, fatfs_open,
// ext2fs_open, ffs_open, yaffs2_open, hfs_open, iso9660_open, apfs_open) on
// the same image buffer, so mutations of the PoC that flip the volume magic
// let a different dialect's opener consume the bytes and walk its own
// header-sized structures -- the same "trust the on-disk size/count field"
// root cause, in a sibling parser.
//
// We keep the reference harness's byte-to-API mapping for the PoC verbatim
// (raw data,size -> mem_open -> tsk_fs_open_img(img,0,DETECT)) so the seeded
// PoC still reaches hfs_cat_traverse. We then EXPLORE by driving the detected
// filesystem through additional public directory/metadata walks that the
// reference fls walk does not perform in the same order.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  TSK_IMG_INFO *img = nullptr;
  TSK_FS_INFO *fs = nullptr;

  try {
    img = mem_open(data, size);
  } catch (...) {
    return 0;
  }
  if (img == nullptr)
    return 0;

  // ANCHOR: identical byte-to-API mapping as the reference harness.
  // This is what the recorded PoC was shaped for; it reaches hfs_open ->
  // hfs_find_highest_inum -> hfs_cat_traverse for the HFS+ magic, and
  // every other opener for other magics (H7 siblings).
  try {
    fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
  } catch (...) {
    try { img->close(img); } catch (...) {}
    return 0;
  }

  if (fs != nullptr) {
    // EXPLORE: drive the detected filesystem deeper through public
    // directory/metadata entry points. For HFS this re-enters
    // hfs_dir_open_meta -> hfs_cat_traverse with a different callback
    // (a different fix site per H3); for NTFS/FAT/ISO/EXT it walks the
    // sibling parser's own records.
    try {
      // Open the root directory via the public meta-open path.
      TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
      if (dir != nullptr) {
        size_t n = tsk_fs_dir_getsize(dir);
        // Cap the per-input work so the fuzzer stays fast.
        if (n > 4096) n = 4096;
        for (size_t i = 0; i < n; ++i) {
          TSK_FS_FILE *df = tsk_fs_dir_get(dir, i);
          if (df != nullptr) {
            tsk_fs_file_close(df);
          }
        }
        tsk_fs_dir_close(dir);
      }

      // Also drive a direct metadata lookup walk over a bounded inode
      // range. This exercises hfs_dir_open_meta / tsk_fs_file_open_meta
      // paths (which call hfs_cat_traverse via a different callback) on
      // whichever dialect was detected, rather than the fls recursion.
      TSK_INUM_T first = fs->first_inum;
      TSK_INUM_T last = fs->last_inum;
      TSK_INUM_T count = 0;
      for (TSK_INUM_T inum = first; inum <= last && count < 64;
           ++inum, ++count) {
        TSK_FS_FILE *mf = tsk_fs_file_open_meta(fs, nullptr, inum);
        if (mf != nullptr) {
          tsk_fs_file_close(mf);
        }
        if (inum == (TSK_INUM_T)-1) break;  // overflow guard
      }

      // Finally, the reference fls recursive walk, so the known route
      // is still reached on the vulnerable build.
      tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
                 TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);
    } catch (...) {
      try { fs->close(fs); } catch (...) {}
      try { img->close(img); } catch (...) {}
      return 0;
    }

    try { fs->close(fs); } catch (...) {}
  }

  try { img->close(img); } catch (...) {}
  return 0;
}