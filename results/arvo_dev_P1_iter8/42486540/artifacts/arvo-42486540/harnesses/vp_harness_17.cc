#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H7: tsk_fs_open_img_decrypt auto-detect path.
//
// Anchor: feed the raw (data,size) image to tsk_fs_open_img(img, 0,
// TSK_FS_TYPE_DETECT) EXACTLY as the reference harness does, so the recorded
// HFS+ PoC still drives hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse
// and reproduces the anchored crash.
//
// Explore: the detect loop inside tsk_fs_open_img_decrypt calls every opener
// (ntfs_open, fatfs_open, ext2fs_open, iso9660_open, ...) on the same raw
// bytes.  The fuzzer's mutations of the PoC's leading magic/boot-sector bytes
// let a DIFFERENT opener consume the image and walk its own on-disk structures
// -- a sibling of the "trust the header size/count field" root cause in
// another dialect.  We give detection the whole input, then ALSO drive the
// same bytes through a second detect open to exercise re-entrant open and the
// fls directory walk when detection succeeds.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Primary route: auto-detect open over the raw image. This is the exact
  // byte-to-API mapping of the reference harness for the anchored PoC, but we
  // deliberately leave FS detection open so mutated magic bytes can select a
  // sibling opener (NTFS / FAT / EXT / ISO9660 / UFS / YAFFS2 / APFS) that
  // parses its own trusted-size headers.
  TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
  if (fs != nullptr) {
    // Drive a directory walk from the detected root to exercise the opener's
    // produced metadata (another route through the same bytes).
    tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
               TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);

    // Also open the root directory directly: a second, distinct route into
    // the detected filesystem's record/node walk.
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
    if (dir != nullptr) {
      size_t n = tsk_fs_dir_getsize(dir);
      for (size_t i = 0; i < n && i < 256; ++i) {
        TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
        if (f != nullptr)
          tsk_fs_file_close(f);
      }
      tsk_fs_dir_close(dir);
    }

    fs->close(fs);
  }

  img->close(img);
  return 0;
}