// H2 sibling harness: reach hfs_cat_traverse via hfs_dir_open_meta (directory-walk mode),
// while keeping the reference harness's exact byte-to-API mapping so the recorded PoC
// (which crashes during tsk_fs_open_img itself) still fires.

#include <stddef.h>
#include <stdint.h>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

#ifndef FSTYPE
// The PoC is an HFS+ image; when the build does not define FSTYPE, use DETECT so that
// tsk_fs_open_img_decrypt's autodetect loop reaches hfs_open (matching crash frame #3/#2).
#define FSTYPE TSK_FS_TYPE_DETECT
#endif

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  TSK_IMG_INFO *img;
  TSK_FS_INFO *fs;

  // ---- ANCHOR: identical byte-to-API mapping as the reference harness. ----
  // This is the path that triggers the recorded PoC:
  //   mem_open(data,size) -> tsk_fs_open_img -> tsk_fs_open_img_decrypt
  //   -> hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse  (crash site)
  img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  fs = tsk_fs_open_img(img, 0, FSTYPE);

  // ---- EXPLORE (H2): drive the just-opened HFS+ volume through the directory
  // enumeration entry points so mutated inputs re-enter hfs_cat_traverse via
  // hfs_dir_open_meta (the leaf-finding dir-walk callback) rather than via
  // hfs_find_highest_inum.  This exercises the same unvalidated catalog header /
  // record-offset arithmetic along a different traversal entry. ----
  if (fs != nullptr) {
    // Open the root directory metadata: this routes through hfs_dir_open_meta,
    // which calls hfs_cat_traverse with a key-search callback.
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
    if (dir != nullptr) {
      // Touch each entry; nothing is owned by us to free except the dir handle.
      size_t n = tsk_fs_dir_getsize(dir);
      for (size_t i = 0; i < n; ++i) {
        TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
        if (f != nullptr) {
          // For directory entries, re-open their metadata to drive further
          // catalog traversals through the same header fields.
          if (f->name != nullptr) {
            TSK_INUM_T addr = f->name->meta_addr;
            TSK_FS_FILE *mf = tsk_fs_file_open_meta(fs, nullptr, addr);
            if (mf != nullptr)
              tsk_fs_file_close(mf);
          }
          tsk_fs_file_close(f);
        }
      }
      tsk_fs_dir_close(dir);
    }

    // Also drive the generic recursive lister (reference behaviour) so both the
    // highest-inum path and the dir-walk path get exercised on mutated inputs.
    tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
               TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);

    fs->close(fs);
  }

  img->close(img);
  return 0;
}