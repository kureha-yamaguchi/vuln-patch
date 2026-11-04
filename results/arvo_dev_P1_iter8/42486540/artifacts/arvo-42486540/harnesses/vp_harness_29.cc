#include <stddef.h>
#include <stdint.h>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H7 route: drive the raw image bytes through tsk_fs_open_img with
// TSK_FS_TYPE_DETECT so tsk_fs_open_img_decrypt's auto-detect loop runs
// every opener (ntfs_open, fatfs_open, ext2fs_open, ... hfs_open,
// iso9660_open, apfs) on the same bytes. The PoC's HFS+ header still
// reaches hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse exactly as
// the reference harness does; fuzzer mutations can flip the magic so a
// different opener consumes the bytes and walks its own on-disk structures.
//
// Byte-to-API mapping is IDENTICAL to the reference harness: (data,size)
// is passed straight to mem_open with no prefix/consume/re-encode.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  TSK_IMG_INFO *img = nullptr;
  TSK_FS_INFO *fs = nullptr;

  img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // ANCHOR: same call the reference harness makes with the PoC bytes.
  // TSK_FS_TYPE_DETECT drives the full auto-detect opener loop (H7 route).
  fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
  if (fs != nullptr) {
    // Explore: exercise directory / metadata walks on whichever opener
    // succeeded, driving the same parsed state deeper. hfs_dir_open_meta
    // (another caller of hfs_cat_traverse) is reached via tsk_fs_dir_open_meta.
    TSK_INUM_T root = fs->root_inum;

    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, root);
    if (dir != nullptr) {
      size_t n = tsk_fs_dir_getsize(dir);
      for (size_t i = 0; i < n && i < 256; ++i) {
        TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
        if (f != nullptr)
          tsk_fs_file_close(f);
      }
      tsk_fs_dir_close(dir);
    }

    // Also drive the metadata-open path (reaches catalog record lookups).
    TSK_FS_FILE *mf = tsk_fs_file_open_meta(fs, nullptr, root);
    if (mf != nullptr)
      tsk_fs_file_close(mf);

    fs->close(fs);
  }

  img->close(img);
  return 0;
}