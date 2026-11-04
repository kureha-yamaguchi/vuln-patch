#include <stddef.h>
#include <stdint.h>
#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H7: tsk_fs_open_img_decrypt auto-detect route.
//
// Anchor: feed the raw PoC bytes straight into the memory image and call
// tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT) exactly as the reference
// harness does for its FSTYPE. In DETECT mode the library runs EVERY opener
// (ntfs_open, fatfs_open, ext2fs_open, ffs_open, yaffs2_open, hfs_open,
// iso9660_open, apfs_open_auto_detect) against the same raw bytes, so the HFS
// catalog B-tree overflow at hfs_cat_traverse is reached through hfs_open just
// as in the recorded crash, while the fuzzer's mutations can flip the leading
// magic so a SIBLING opener consumes the bytes and walks its own on-disk
// structures (the H7 variant).
//
// We do not re-implement the opener table or name the internal *_open symbols
// (they are not declared in the public headers); we just drive the public
// detect path.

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

  // Auto-detect: this is the H7 route. Every registered filesystem opener is
  // invoked on the same raw image, so mutation of the magic bytes selects a
  // different dialect's parser while the unmutated PoC still reaches hfs_open.
  TSK_FS_INFO *fs = nullptr;
  try {
    fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
  } catch (...) {
    try { img->close(img); } catch (...) {}
    return 0;
  }

  if (fs != nullptr) {
    // Drive the detected filesystem a little deeper through directory walking,
    // which on HFS reaches hfs_dir_open_meta -> hfs_cat_traverse (a different
    // callback/caller than find_highest_inum), and on sibling filesystems
    // exercises their own metadata/record walks.
    try {
      TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
      if (dir != nullptr) {
        size_t n = tsk_fs_dir_getsize(dir);
        for (size_t i = 0; i < n; ++i) {
          TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
          if (f != nullptr)
            tsk_fs_file_close(f);
        }
        tsk_fs_dir_close(dir);
      }
    } catch (...) {
      // fall through to teardown
    }

    try { fs->close(fs); } catch (...) {}
  }

  try { img->close(img); } catch (...) {}
  return 0;
}