#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H7: tsk_fs_open_img_decrypt auto-detect loop.
//
// Anchor: feed the raw (data,size) bytes to tsk_fs_open_img(img, 0,
// TSK_FS_TYPE_DETECT) exactly the way the reference harness does (same
// mem_open, same offset, same whole-buffer image, no prefix consumed, no
// re-encoding). With TSK_FS_TYPE_DETECT the auto-detect loop calls every
// opener (ntfs_open, fatfs_open, ext2fs_open, ffs_open, yaffs2_open,
// hfs_open, iso9660_open, apfs_open_auto_detect) on the same bytes, so the
// recorded HFS+ PoC still reaches hfs_cat_traverse and reproduces the known
// crash, while the fuzzer's mutations of the leading magic/boot-sector bytes
// can flip detection so a DIFFERENT opener consumes the bytes and walks its
// own trusted-header structures -- the sibling route this harness opens.
//
// Exploration beyond the reference harness: after the detect-mode open, we
// also probe directory enumeration via tsk_fs_dir_open_meta on the detected
// filesystem's root, driving the same parsed state through the directory
// walk path (hfs_dir_open_meta is one of the other hfs_cat_traverse callers).

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  TSK_IMG_INFO *img = nullptr;
  try {
    img = mem_open(data, size);
  } catch (...) {
    return 0;
  }
  if (img == nullptr)
    return 0;

  // Primary anchored route: auto-detect open over the whole buffer.
  // Identical byte-to-API mapping as the reference harness.
  TSK_FS_INFO *fs = nullptr;
  try {
    fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
  } catch (...) {
    img->close(img);
    return 0;
  }

  if (fs != nullptr) {
    // Exploration: drive the detected filesystem's state through the
    // directory-enumeration path (another hfs_cat_traverse caller) before
    // tearing down.
    try {
      TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
      if (dir != nullptr) {
        size_t n = tsk_fs_dir_getsize(dir);
        // cap the walk so per-input work stays small
        if (n > 4096) n = 4096;
        for (size_t i = 0; i < n; ++i) {
          TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
          if (f != nullptr)
            tsk_fs_file_close(f);
        }
        tsk_fs_dir_close(dir);
      }
    } catch (...) {
      // fall through to cleanup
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