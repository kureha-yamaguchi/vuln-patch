#include <stddef.h>
#include <stdint.h>
#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H7: drive the recorded PoC bytes through the auto-detect open path
// exactly as the reference harness does (same bytes-to-API mapping:
// raw (data,size) as the in-memory image, offset 0, TSK_FS_TYPE_DETECT).
// This reaches tsk_fs_open_img -> tsk_fs_open_img_decrypt, which runs the
// whole FS_OPENERS auto-detect loop (ntfs_open, fatfs_open, ext2fs_open,
// ffs_open, yaffs2_open, hfs_open, iso9660_open, apfs_open_auto_detect).
// The PoC still reaches hfs_cat_traverse; the fuzzer's mutations of the
// leading magic/boot-sector bytes can flip detection so another opener
// consumes the same buffer and walks its own trusted-header structures.
//
// After a successful open we also exercise metadata / directory routes
// that the reference fls harness does not drive through these same FS
// structures (tsk_fs_file_open_meta on the root inum, and a walk of the
// root directory via tsk_fs_dir_open_meta), so on the fixed build the
// harness keeps exploring deeper structure walks from the detected FS.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  TSK_IMG_INFO *img = nullptr;

  // Same mapping as the reference harness: raw bytes become the image.
  img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Anchor: identical call shape to the reference harness. On the
  // vulnerable build the PoC crashes inside this call (hfs_cat_traverse).
  TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);

  if (fs != nullptr) {
    // Exploration 1: open the root metadata record directly. This drives
    // the detected FS's inode/record lookup path, distinct from the fls
    // recursive dir-walk the reference harness performs.
    TSK_FS_FILE *file = tsk_fs_file_open_meta(fs, nullptr, fs->root_inum);
    if (file != nullptr) {
      tsk_fs_file_close(file);
    }

    // Exploration 2: open and walk the root directory's records. For HFS+
    // this drives hfs_dir_open_meta -> hfs_cat_traverse through the
    // directory-listing callback (a different caller of the faulting
    // helper than hfs_find_highest_inum). For other detected dialects it
    // drives their own record/offset walks over the same trusted headers.
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
    if (dir != nullptr) {
      size_t n = tsk_fs_dir_getsize(dir);
      for (size_t i = 0; i < n; ++i) {
        TSK_FS_FILE *df = tsk_fs_dir_get(dir, i);
        if (df != nullptr) {
          tsk_fs_file_close(df);
        }
      }
      tsk_fs_dir_close(dir);
    }

    fs->close(fs);
  }

  img->close(img);
  return 0;
}