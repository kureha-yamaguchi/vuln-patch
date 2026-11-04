#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// Internal HFS structures (hfs.h) are not part of the public include surface
// used by this harness, so we do NOT reference HFS_INFO or hfs_btree_node
// directly. Instead we drive the SAME parsed state through a DIFFERENT entry
// path into the hfs_cat_traverse call graph:
//
//   original set's path:  tsk_fs_open_img -> hfs_open -> hfs_find_highest_inum
//                         -> hfs_cat_traverse
//
//   this harness's path:  tsk_fs_open_img -> hfs_open (opens fs) -> then
//                         tsk_fs_dir_open_meta -> hfs_dir_open_meta
//                         -> hfs_cat_traverse   (route-in: hfs_dir_open_meta)
//
// Reaching hfs_cat_traverse through hfs_dir_open_meta gives a DIFFERENT stack
// to the same faulting code, and also exercises hfs_cat_get_record_offset,
// which is the other caller of hfs_cat_traverse. In addition we add a tagged
// oracle around tsk_fs_dir_get / tsk_fs_dir_getsize that no sanitizer checks:
// an index reported in-range by getsize must return a non-null directory
// entry.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 2)
    return 0;

  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Force the HFS opener directly (the PoC is an HFS image). Using the
  // explicit HFS detect type routes straight through hfs_open without the
  // multi-filesystem auto-detect loop, which is a different call order than
  // the generic reference harness.
  TSK_FS_INFO *fs =
      tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);

  if (fs == nullptr) {
    // Fall back to generic autodetect so mutated inputs that happen to look
    // like another filesystem still exercise their openers.
    fs = tsk_fs_open_img(img, 0, FSTYPE);
  }

  if (fs != nullptr) {
    // EXPLORE BEFORE ANCHOR: drive the parsed filesystem through the
    // directory-metadata path, which reaches hfs_cat_traverse via
    // hfs_dir_open_meta (a different caller than hfs_find_highest_inum).
    //
    // Derive the target inode from the fuzzed bytes so mutations walk
    // different CNIDs through hfs_cat_get_record_offset.
    TSK_INUM_T target =
        fs->root_inum +
        ((TSK_INUM_T)data[0] | ((TSK_INUM_T)data[1] << 8));

    // Primary: open directory metadata -> hfs_dir_open_meta -> hfs_cat_traverse
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, target);
    if (dir != nullptr) {
      size_t n = tsk_fs_dir_getsize(dir);

      // [oracle:dir_getsize_get_consistency]
      // Any correct TSK_FS_DIR implementation must return a valid (non-null)
      // entry for every index strictly less than the reported size. If
      // getsize claims N entries but get(i) returns null for i < N, the
      // directory accounting disagrees with its storage -- a logic bug no
      // sanitizer would catch.
      for (size_t i = 0; i < n; ++i) {
        TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
        if (f == nullptr) {
          fprintf(stderr,
                  "[oracle:dir_getsize_get_consistency] getsize=%zu but "
                  "get(%zu) returned NULL\n",
                  n, i);
          std::abort();
        }
        tsk_fs_file_close(f);
      }
      tsk_fs_dir_close(dir);
    }

    // Also open the root directory metadata to exercise the record-offset
    // search path with a well-formed CNID.
    TSK_FS_DIR *rootdir = tsk_fs_dir_open_meta(fs, fs->root_inum);
    if (rootdir != nullptr) {
      size_t rn = tsk_fs_dir_getsize(rootdir);
      for (size_t i = 0; i < rn; ++i) {
        TSK_FS_FILE *f = tsk_fs_dir_get(rootdir, i);
        if (f != nullptr)
          tsk_fs_file_close(f);
      }
      tsk_fs_dir_close(rootdir);
    }

    // ANCHOR LAST: the original reference-harness path. On the vulnerable
    // build the recorded PoC still crashes here if the above did not; on the
    // fixed build, execution continues and the fuzzer explores from the
    // directory-walk path above.
    TSK_FS_FILE *mf = tsk_fs_file_open_meta(fs, nullptr, fs->root_inum);
    if (mf != nullptr)
      tsk_fs_file_close(mf);

    fs->close(fs);
  }

  img->close(img);
  return 0;
}