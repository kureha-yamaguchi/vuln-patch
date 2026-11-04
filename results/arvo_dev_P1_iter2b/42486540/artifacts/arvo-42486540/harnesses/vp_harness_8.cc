#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// New route into hfs_cat_traverse:
//   hfs_dir_open_meta -> hfs_cat_traverse (via hfs_cat_get_record_offset)
//
// The accepted harnesses all reach hfs_cat_traverse through
// hfs_find_highest_inum (called during hfs_open).  That path walks the
// catalog B-tree to find the highest inum.  Here we instead drive the same
// corrupt catalog header through the DIRECTORY-open path: once the file
// system is open we enumerate directory entries with tsk_fs_dir_open_meta,
// which routes into hfs_dir_open_meta -> hfs_cat_get_record_offset ->
// hfs_cat_traverse.  That exercises the record-offset lookup traversal
// (hfs_cat_get_record_offset frame) rather than the highest-inum callback,
// a distinct entry into the same under-validated node-walking code that
// sizes its node buffer from the on-disk catalog_header.nodesize.
//
// Bytes-to-API mapping is identical to the reference harness: (data, size)
// becomes the raw image via mem_open, no re-encoding, so the recorded PoC
// remains a valid seed.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Open as HFS directly (not via auto-detect) so we commit to the HFS
  // catalog-parsing path that the crash lives in.
  TSK_FS_INFO *fs =
      tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);

  if (fs != nullptr) {
    // Primary new route: drive directory enumeration, which reaches
    // hfs_dir_open_meta -> hfs_cat_get_record_offset -> hfs_cat_traverse.
    // Try a handful of inums so a mutated catalog header exercises the
    // record-offset traversal with different target CNIDs.
    const TSK_INUM_T inums[] = {
        fs->root_inum,
        fs->first_inum,
        fs->last_inum,
        (TSK_INUM_T)2,   // HFS catalog root CNID
        (TSK_INUM_T)3,
        (TSK_INUM_T)4,
    };

    for (unsigned int i = 0; i < sizeof(inums) / sizeof(inums[0]); ++i) {
      TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, inums[i]);
      if (dir != nullptr) {
        size_t n = tsk_fs_dir_getsize(dir);
        // Bound the per-directory work so pathological node counts don't
        // dominate; the traversal into the catalog happens on open/get.
        size_t limit = n < 64 ? n : 64;
        for (size_t j = 0; j < limit; ++j) {
          TSK_FS_FILE *file = tsk_fs_dir_get(dir, j);
          if (file != nullptr) {
            // Opening the metadata re-enters the catalog record lookup
            // (hfs_cat_get_record_offset) for this specific CNID.
            if (file->name != nullptr && file->name->meta_addr != 0) {
              TSK_FS_FILE *mf =
                  tsk_fs_file_open_meta(fs, nullptr, file->name->meta_addr);
              if (mf != nullptr)
                tsk_fs_file_close(mf);
            }
            tsk_fs_file_close(file);
          }
        }
        tsk_fs_dir_close(dir);
      }
    }

    fs->close(fs);
  }

  img->close(img);
  return 0;
}