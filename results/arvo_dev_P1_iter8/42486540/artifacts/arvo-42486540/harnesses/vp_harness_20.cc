#include <stddef.h>
#include <stdint.h>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H7: tsk_fs_open_img_decrypt auto-detect route.
//
// The reference harness calls tsk_fs_open_img(img, 0, FSTYPE) with the raw
// (data,size) bytes as the in-memory image. We keep that byte-to-API mapping
// EXACTLY -- the recorded PoC is passed verbatim as the image -- but drive the
// open via TSK_FS_TYPE_DETECT so the auto-detection loop in
// tsk_fs_open_img_decrypt runs every opener (ntfs_open, fatfs_open,
// ext2fs_open, ffs_open, yaffs2_open, hfs_open, iso9660_open, apfs) on the same
// raw bytes. The PoC's HFS+ magic still makes hfs_open consume the bytes and
// reach hfs_cat_traverse (the anchor); the fuzzer's mutations of the leading
// magic/boot-sector bytes can flip detection to a different dialect so a
// sibling opener walks its own untrusted header structures.
//
// This opens a NEW route by also exercising the detected filesystem through a
// directory enumeration path (hfs_dir_open_meta / tsk_fs_dir_open_meta on the
// root inode) which no accepted harness reaches via this entry.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Primary route: auto-detect open over the raw PoC bytes. This runs the full
  // FS_OPENERS loop inside tsk_fs_open_img_decrypt. The anchored crash site
  // (hfs_cat_traverse) is reached when hfs_open consumes the HFS+ bytes.
  TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);

  if (fs != nullptr) {
    // Exploration: drive the detected filesystem deeper through directory
    // enumeration, a path not exercised via this detect entry point.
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

    // Also drive a direct metadata open of the root inode.
    TSK_FS_FILE *rf = tsk_fs_file_open_meta(fs, nullptr, fs->root_inum);
    if (rf != nullptr)
      tsk_fs_file_close(rf);

    fs->close(fs);
  }

  img->close(img);
  return 0;
}