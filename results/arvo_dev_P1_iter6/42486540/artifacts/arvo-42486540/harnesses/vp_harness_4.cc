#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H2: hfs_dir_open_meta — reach hfs_cat_traverse via the directory-walk path.
//
// We keep the reference harness's EXACT byte-to-API mapping for the PoC:
//   img = mem_open(data, size);
//   fs  = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
// This is what sizes the catalog node buffer and drives hfs_cat_traverse
// (through hfs_find_highest_inum inside hfs_open, which is where the PoC
// originally crashed). The open itself exercises the crashing site, so the
// recorded PoC still triggers immediately on the vulnerable build.
//
// We then EXPLORE: if the open succeeds, we drive the SAME parsed HFS+ state
// through the directory-walk entry points (tsk_fs_dir_open_meta on the root
// inum and other inums carved from the fuzz input). That route re-enters
// hfs_cat_traverse through hfs_dir_open_meta with the leaf-finding callback,
// trusting the same unvalidated catalog header fields along a path the fix
// at the find_highest_inum call boundary may not harden.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  TSK_IMG_INFO *img;
  TSK_FS_INFO *fs;

  // Same byte-to-API mapping as the reference harness: feed (data, size)
  // straight into the in-memory image, no prefix, no re-encoding.
  img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Autodetect open — identical to the reference harness. This alone drives
  // hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse for HFS+ images,
  // which is the original crash path. Keep it verbatim so the PoC fires.
  fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
  if (fs != nullptr) {
    // --- EXPLORE: directory-walk route into hfs_cat_traverse ---------------

    // 1) Root directory enumeration. hfs_dir_open_meta re-enters
    //    hfs_cat_traverse with the key-search / leaf callback, trusting the
    //    same catalog header fields (nodesize / rootNode / record offsets).
    {
      TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
      if (dir != nullptr) {
        size_t n = tsk_fs_dir_getsize(dir);
        // Bound the amount of per-input work so we stay fast.
        if (n > 4096) n = 4096;
        for (size_t i = 0; i < n; ++i) {
          TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
          if (f != nullptr)
            tsk_fs_file_close(f);
        }
        tsk_fs_dir_close(dir);
      }
    }

    // 2) Carve extra inode numbers from the fuzz bytes and open each as a
    //    directory. This drives hfs_dir_open_meta (and thus hfs_cat_traverse's
    //    B-tree key search) for attacker-chosen CNIDs, so the fuzzer can reach
    //    index/leaf record-offset arithmetic with out-of-range node indices.
    {
      size_t take = size < 64 ? size : 64;
      for (size_t off = 0; off + 4 <= take; off += 4) {
        TSK_INUM_T addr =
            (TSK_INUM_T)data[off] |
            ((TSK_INUM_T)data[off + 1] << 8) |
            ((TSK_INUM_T)data[off + 2] << 16) |
            ((TSK_INUM_T)data[off + 3] << 24);

        if (fs->last_inum != 0)
          addr = fs->first_inum + (addr % (fs->last_inum - fs->first_inum + 1));

        TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, addr);
        if (dir != nullptr) {
          size_t n = tsk_fs_dir_getsize(dir);
          if (n > 256) n = 256;
          for (size_t i = 0; i < n; ++i) {
            TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
            if (f != nullptr)
              tsk_fs_file_close(f);
          }
          tsk_fs_dir_close(dir);
        }
      }
    }

    fs->close(fs);
  }

  img->close(img);
  return 0;
}