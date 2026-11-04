#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H3: drive the recorded PoC bytes through the exact anchor path
// (tsk_fs_open_img -> tsk_fs_open_img_decrypt -> hfs_open ->
//  hfs_find_highest_inum -> hfs_cat_traverse) using TSK_FS_TYPE_DETECT,
// identical to the reference harness's byte-to-API mapping. Then EXPLORE:
// after the open succeeds, enumerate the catalog via hfs_dir_open_meta's
// public wrapper tsk_fs_dir_open_meta (a route not taken by the reference
// harness, which calls tsk_fs_fls instead), re-driving the same catalog
// B-tree walk through a different traversal entry.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // ---- ANCHOR: exact same bytes-to-API mapping as the reference harness ----
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // This is the PoC's own path: autodetect at offset 0 over the whole image.
  // On the vulnerable build this reaches hfs_open -> hfs_find_highest_inum ->
  // hfs_cat_traverse and crashes before anything below runs.
  TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);

  if (fs != nullptr) {
    // ---- EXPLORE: new route the reference harness does not take ----
    // Re-drive the same catalog B-tree through the directory-enumeration
    // entry point (tsk_fs_dir_open_meta -> hfs_dir_open_meta ->
    // hfs_cat_traverse) rather than tsk_fs_fls. Walk the root directory and
    // open each child's metadata, which forces further catalog traversals
    // using the same unvalidated header fields.
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
    if (dir != nullptr) {
      size_t n = tsk_fs_dir_getsize(dir);
      if (n > 4096) n = 4096; // keep per-input work bounded
      for (size_t i = 0; i < n; ++i) {
        TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
        if (f != nullptr) {
          // Re-open each entry's metadata via the catalog, another
          // traversal that trusts the same header fields.
          if (f->meta != nullptr) {
            TSK_FS_FILE *mf =
                tsk_fs_file_open_meta(fs, nullptr, f->meta->addr);
            if (mf != nullptr)
              tsk_fs_file_close(mf);
          }
          tsk_fs_file_close(f);
        }
      }
      tsk_fs_dir_close(dir);
    }

    fs->close(fs);
  }

  img->close(img);
  return 0;
}