#include <stddef.h>
#include <stdint.h>
#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H7 route: drive the raw image bytes through the auto-detect open path
// (tsk_fs_open_img_decrypt's FS_OPENERS loop), exactly as the reference
// harness does, but then open the detected filesystem's root directory
// and enumerate it via a different, not-yet-exercised entry path
// (hfs_dir_open_meta / tsk_fs_dir_open_meta on the highest inum) rather
// than tsk_fs_fls. The PoC bytes (same mapping, no re-encoding, no prefix)
// flip the volume magic so a sibling opener may consume them and walk its
// own on-disk structures under the same "trust the header size/count"
// assumption.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  TSK_IMG_INFO *img = nullptr;
  TSK_FS_INFO *fs = nullptr;

  // Keep the reference harness's byte-to-API mapping EXACTLY: raw (data,size)
  // becomes the in-memory image, no length prefix, no copy, no re-encode.
  img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Anchor: same call the reference harness makes, same offset, same detect
  // type. This is what reaches tsk_fs_open_img_decrypt -> hfs_open ->
  // hfs_find_highest_inum -> hfs_cat_traverse for the PoC, and lets mutations
  // flip the magic into another opener (ntfs/fat/ext/iso/...).
  fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);

  if (fs != nullptr) {
    // EXPLORE: diverge from the reference harness. Instead of tsk_fs_fls,
    // drive the parsed filesystem state through the directory-enumeration
    // entry path (tsk_fs_dir_open_meta, a route no accepted harness takes).
    // For HFS this reaches hfs_dir_open_meta -> hfs_cat_traverse with a
    // different callback than find_highest_inum (sibling of H3 reached via
    // the H7 auto-detect door). For other dialects it walks their own
    // record/offset arrays.

    // 1) root directory
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
    if (dir != nullptr) {
      size_t n = tsk_fs_dir_getsize(dir);
      // bound the per-input work so the fuzzer stays fast
      if (n > 4096) n = 4096;
      for (size_t i = 0; i < n; ++i) {
        TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
        if (f != nullptr) {
          tsk_fs_file_close(f);
        }
      }
      tsk_fs_dir_close(dir);
    }

    // 2) also exercise meta open at first/last inums, pushing the catalog
    //    B-tree walk through tsk_fs_file_open_meta -> (hfs) cat lookups,
    //    i.e. hfs_cat_get_record_offset's traverse callback, a different
    //    caller of hfs_cat_traverse than the PoC's.
    TSK_INUM_T probes[3];
    probes[0] = fs->root_inum;
    probes[1] = fs->first_inum;
    probes[2] = fs->last_inum;
    for (int i = 0; i < 3; ++i) {
      TSK_FS_FILE *mf = tsk_fs_file_open_meta(fs, nullptr, probes[i]);
      if (mf != nullptr) {
        TSK_FS_DIR *md = tsk_fs_dir_open_meta(fs, probes[i]);
        if (md != nullptr) {
          tsk_fs_dir_close(md);
        }
        tsk_fs_file_close(mf);
      }
    }

    fs->close(fs);
  }

  img->close(img);
  return 0;
}