#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// Explicitly declare hfs_open; it is a project-internal opener reachable
// through tsk_fs_open_img_decrypt but we invoke it directly here to open a
// route that the generic autodetect reference harness does not take.
extern "C" TSK_FS_INFO *hfs_open(TSK_IMG_INFO *img_info, TSK_OFF_T offset,
                                 TSK_FS_TYPE_ENUM ftype, uint8_t test);

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's byte->API mapping EXACTLY for the anchor:
  // the whole (data, size) becomes the in-memory image, opened at offset 0.
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // ---- NEW ROUTE 1 ----
  // Drive the same raw image bytes into hfs_open DIRECTLY, using the explicit
  // HFS filesystem type instead of autodetect.  This forces the HFS opener
  // (and therefore hfs_find_highest_inum -> hfs_cat_traverse) to run on the
  // PoC bytes without first competing through the autodetect loop, exercising
  // the fallback vs. traverse branch inside hfs_find_highest_inum.  hfs_open
  // populates hfs->catalog_header (nodesize/rootNode/totalNodes) from the
  // on-disk catalog attr and immediately calls hfs_find_highest_inum, so the
  // controlling fields (rootNode==0 vs nonzero, num_rec, per-record offsets)
  // are entirely owned by the fuzzed image content.
  TSK_FS_INFO *fs_hfs = nullptr;
  try {
    fs_hfs = hfs_open(img, 0, TSK_FS_TYPE_HFS_DETECT, 1 /* test */);
  } catch (...) {
    // Library threw; clean up what we own and bail.
    if (img) img->close(img);
    return 0;
  }

  if (fs_hfs != nullptr) {
    // ---- NEW ROUTE 2 ----
    // Drive the opened HFS filesystem through directory enumeration, which
    // reaches hfs_dir_open_meta -> hfs_cat_traverse via a DIFFERENT callback
    // than the find_highest_inum path.  This hits the leaf/index node record
    // walk (num_rec + per-record offset words) on a different caller, the
    // sibling route H3 reuses the same unchecked node-buffer assumption.
    try {
      TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs_hfs, fs_hfs->root_inum);
      if (dir != nullptr) {
        size_t n = tsk_fs_dir_getsize(dir);
        // Bound the walk so each input stays fast.
        if (n > 256) n = 256;
        for (size_t i = 0; i < n; ++i) {
          TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
          if (f != nullptr) {
            tsk_fs_file_close(f);
          }
        }
        tsk_fs_dir_close(dir);
      }
    } catch (...) {
      // fall through to cleanup
    }

    // Also exercise metadata open on the root inum directly, another path
    // into the catalog record machinery.
    try {
      TSK_FS_FILE *mf = tsk_fs_file_open_meta(fs_hfs, nullptr,
                                              fs_hfs->root_inum);
      if (mf != nullptr) {
        tsk_fs_file_close(mf);
      }
    } catch (...) {
      // fall through to cleanup
    }

    fs_hfs->close(fs_hfs);
  }

  img->close(img);
  return 0;
}